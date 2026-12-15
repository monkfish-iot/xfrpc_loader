/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Monkfish
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "config_worker.h"
#include "instance.h"
#include "config_job.h"
#include "config_exec.h"
#include "http_client.h"
#include "skey.h"
#include "log.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

volatile sig_atomic_t g_config_worker_stop = 0;

#define CONFIG_CACHE_MAX	256

struct cache_entry {
	char	uid[CONFIG_JOB_UID_LEN];
	char	state[16];
};

struct job_cache {
	struct cache_entry	e[CONFIG_CACHE_MAX];
	int			n;
	char			path[160];
	int			persist;
};

/* ---- 幂等缓存（仅 worker 线程访问） ---- */

static void cache_load(struct job_cache *c)
{
	FILE *f;
	char uid[CONFIG_JOB_UID_LEN];
	char state[16];

	c->n = 0;
	c->persist = 1;
	f = fopen(c->path, "r");
	if (!f)
		return;
	while (c->n < CONFIG_CACHE_MAX &&
	       fscanf(f, "%64s %15s", uid, state) == 2) {
		snprintf(c->e[c->n].uid, sizeof(c->e[c->n].uid), "%s", uid);
		snprintf(c->e[c->n].state, sizeof(c->e[c->n].state), "%s",
			 state);
		c->n++;
	}
	fclose(f);
}

static void cache_save(struct job_cache *c)
{
	char tmp[180];
	FILE *f;
	int i;

	if (!c->persist)
		return;
	snprintf(tmp, sizeof(tmp), "%s.tmp", c->path);
	f = fopen(tmp, "w");
	if (!f) {
		log_warn("config cache: cannot write %s, in-memory only",
			 tmp);
		c->persist = 0;
		return;
	}
	for (i = 0; i < c->n; i++)
		fprintf(f, "%s %s\n", c->e[i].uid, c->e[i].state);
	fclose(f);
	if (rename(tmp, c->path) != 0) {
		log_warn("config cache: rename %s failed", tmp);
		c->persist = 0;
	}
}

static const char *cache_find(struct job_cache *c, const char *uid)
{
	int i;

	for (i = 0; i < c->n; i++) {
		if (strcmp(c->e[i].uid, uid) == 0)
			return c->e[i].state;
	}
	return NULL;
}

static void cache_mark(struct job_cache *c, const char *uid,
		       const char *state)
{
	int i;

	for (i = 0; i < c->n; i++) {
		if (strcmp(c->e[i].uid, uid) == 0) {
			snprintf(c->e[i].state, sizeof(c->e[i].state), "%s",
				 state);
			cache_save(c);
			return;
		}
	}
	if (c->n == CONFIG_CACHE_MAX) {
		memmove(&c->e[0], &c->e[1],
			(CONFIG_CACHE_MAX - 1) * sizeof(c->e[0]));
		c->n--;
	}
	snprintf(c->e[c->n].uid, sizeof(c->e[c->n].uid), "%s", uid);
	snprintf(c->e[c->n].state, sizeof(c->e[c->n].state), "%s", state);
	c->n++;
	cache_save(c);
}

/* ---- 等待/停止 ---- */

static int should_stop(const inst_t *inst)
{
	return inst->config_stop || g_terminate_requested;
}

static void worker_wait(inst_t *inst, int seconds)
{
	struct timespec ts;

	if (seconds <= 0)
		return;
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += seconds;

	pthread_mutex_lock(&inst->config_mutex);
	if (!inst->config_stop)
		pthread_cond_timedwait(&inst->config_cond,
				       &inst->config_mutex, &ts);
	pthread_mutex_unlock(&inst->config_mutex);
}

static void request_rejoin(inst_t *inst)
{
	unsigned char b = 1;
	ssize_t n;

	inst->config_rejoin_requested = 1;
	n = write(inst->config_wake_pipe[1], &b, 1);
	(void)n;
}

/* ---- 回执 ---- */

static void reject(config_exec_result_t *r, const char *code,
		   const char *msg)
{
	snprintf(r->state, sizeof(r->state), "%s", "failed");
	snprintf(r->error_code, sizeof(r->error_code), "%s", code);
	snprintf(r->error_msg, sizeof(r->error_msg), "%s", msg);
}

/*
 * 上报回执。返回 0 成功，-1 失败，-2 需要 rejoin。
 */
static int post_result(inst_t *inst, const config_job_t *job,
		       const config_exec_result_t *r, int applied_rev)
{
	char canon[1024];
	char nonce[SKEY_NONCE_B64_LEN] = { 0 };
	char sig[SKEY_SIG_LEN] = { 0 };
	char *body;
	long ts;
	int attempt;

	for (attempt = 0; attempt < 3; attempt++) {
		char *resp = NULL;
		int ec = 0;
		char msg[256] = { 0 };
		int ret;

		if (should_stop(inst))
			return -1;

		ts = (long)time(NULL);
		if (skey_gen_nonce(nonce, sizeof(nonce)) < 0)
			return -1;
		if (config_job_canon_result(inst->dev.device_id, job->job_uid,
					    r->state, applied_rev,
					    r->observed_sha[0] ?
					    r->observed_sha : NULL,
					    ts, nonce, canon,
					    sizeof(canon)) < 0)
			return -1;
		if (skey_sign_data(canon, sig, sizeof(sig)) < 0)
			return -1;

		body = config_job_build_result_json(
			job, r->state, job->package, applied_rev,
			r->observed_sha[0] ? r->observed_sha : NULL,
			r->observed_json, r->snapshot_json, r->apply_path,
			r->restart_done, r->error_code, r->error_msg,
			ts, nonce, sig);
		if (!body)
			return -1;

		ret = http_agent_result(&inst->cfg, &inst->session,
					inst->dev.device_id, job->job_uid,
					body, &resp, inst->cfg.join_timeout);
		free(body);

		if (ret < 0) {
			log_warn("config result %s: transport error (%d), retry",
				 job->job_uid, ret);
			free(resp);
			worker_wait(inst, attempt == 0 ? 5 : 10);
			continue;
		}

		if (resp &&
		    config_agent_envelope_parse(resp, &ec, msg,
						sizeof(msg), NULL) < 0) {
			free(resp);
			worker_wait(inst, 5);
			continue;
		}
		free(resp);

		if (ec == 0)
			return 0;
		if (ec == -1002)
			return -2;
		log_warn("config result %s rejected: error_code=%d msg=%s",
			 job->job_uid, ec, msg);
		return -1;
	}
	return -1;
}

/* ---- 任务处理 ---- */

static int type_supported(const char *type)
{
	return strcmp(type, "capture") == 0 ||
	       strcmp(type, "probe") == 0 ||
	       strcmp(type, "readback") == 0 ||
	       strcmp(type, "push") == 0 ||
	       strcmp(type, "restore") == 0;
}

static void handle_job(inst_t *inst, struct job_cache *cache,
		       const config_job_t *job)
{
	config_exec_result_t r;
	int applied_rev = 0;
	int pr;

	if (cache_find(cache, job->job_uid)) {
		log_info("config job %s already handled, skip", job->job_uid);
		return;
	}

	config_exec_result_init(&r);

	log_info("config job %s: type=%s pkg=%s rev=%d sections=%d",
		 job->job_uid, job->type, job->package, job->revision,
		 job->section_count);

	if (!type_supported(job->type)) {
		reject(&r, "JOB_UNSUPPORTED", "unsupported job type");
	} else if (job->whitelist_version != 1) {
		reject(&r, "JOB_UNSUPPORTED", "whitelist_version mismatch");
	} else if (config_job_expired(job, (long)time(NULL))) {
		reject(&r, "JOB_EXPIRED", "job expired");
	} else if (config_job_verify_server(job, inst->dev.device_id,
					     inst->session.server_cert) < 0) {
		reject(&r, "JOB_BAD_SIGNATURE", "server signature invalid");
	} else {
		if (config_exec_apply(job, &r) < 0)
			reject(&r, "UCI_APPLY_FAILED", "exec internal error");
	}

	if (strcmp(job->type, "push") == 0 ||
	    strcmp(job->type, "restore") == 0)
		applied_rev = job->revision;

	/* 已执行即写缓存，避免任务重复下发时再次触碰 UCI */
	cache_mark(cache, job->job_uid, "executed");

	pr = post_result(inst, job, &r, applied_rev);
	if (pr == 0) {
		cache_mark(cache, job->job_uid, "reported");
		log_info("config job %s: result reported state=%s",
			 job->job_uid, r.state);
	} else if (pr == -2) {
		log_warn("config job %s: result rejected, rejoin required",
			 job->job_uid);
		config_exec_result_free(&r);
		request_rejoin(inst);
		return;
	} else {
		log_warn("config job %s: result report failed", job->job_uid);
	}
	config_exec_result_free(&r);
}

/* ---- worker 主循环 ---- */

static void *worker_main(void *arg)
{
	inst_t *inst = arg;
	struct job_cache cache;
	int backoff;

	log_info("config worker started (poll_wait=%ds idle=%ds)",
		 inst->cfg.config_poll_wait, inst->cfg.config_poll_idle);

	memset(&cache, 0, sizeof(cache));
	snprintf(cache.path, sizeof(cache.path), "%s",
		 inst->cfg.config_job_cache_path[0] ?
		 inst->cfg.config_job_cache_path :
		 "/tmp/xfrpc_loader_jobs.json");
	cache_load(&cache);

	backoff = inst->cfg.retry_interval > 0 ?
		  inst->cfg.retry_interval : 5;

	while (!should_stop(inst)) {
		char *body = NULL;
		char *inner = NULL;
		char msg[256] = { 0 };
		config_job_t job;
		long http_code = 0;
		int ec = 0;
		int ret;

		ret = http_agent_poll(&inst->cfg, &inst->session,
				      inst->dev.device_id,
				      inst->cfg.config_poll_wait,
				      &http_code, &body,
				      inst->cfg.config_poll_wait + 10);

		if (should_stop(inst)) {
			free(body);
			break;
		}
		if (ret == -EINTR) {
			free(body);
			break;
		}
		if (ret < 0) {
			free(body);
			log_warn("config poll failed (%d), backoff %ds",
				 ret, backoff);
			worker_wait(inst, backoff);
			backoff *= 2;
			if (backoff > inst->cfg.max_retry_interval)
				backoff = inst->cfg.max_retry_interval;
			continue;
		}
		backoff = 1;

		if (http_code == 204) {
			worker_wait(inst, inst->cfg.config_poll_idle);
			continue;
		}

		if (config_agent_envelope_parse(body, &ec, msg, sizeof(msg),
						&inner) < 0) {
			free(body);
			log_warn("config poll: invalid response envelope");
			worker_wait(inst, inst->cfg.config_poll_idle);
			continue;
		}
		free(body);

		if (ec == -1002) {
			free(inner);
			log_warn("config poll: session invalid, rejoin");
			request_rejoin(inst);
			break;
		}
		if (ec == -2003) {
			free(inner);
			log_info("config channel disabled by server");
			break;
		}
		if (ec != 0) {
			free(inner);
			log_warn("config poll error_code=%d msg=%s", ec, msg);
			worker_wait(inst, inst->cfg.config_poll_idle);
			continue;
		}
		if (!inner) {
			worker_wait(inst, inst->cfg.config_poll_idle);
			continue;
		}

		if (config_job_parse(inner, &job) < 0) {
			free(inner);
			log_warn("config job: invalid payload, discarded");
			worker_wait(inst, inst->cfg.config_poll_idle);
			continue;
		}
		free(inner);

		handle_job(inst, &cache, &job);
	}

	log_info("config worker stopped");
	return NULL;
}

/* ---- 生命周期 ---- */

int config_worker_start(inst_t *inst)
{
	pthread_attr_t attr;
	int rc;

	if (!inst->cfg.config_manage_enabled)
		return 0;
	if (inst->config_thread_started)
		return 0;

	inst->config_stop = 0;
	inst->config_rejoin_requested = 0;
	g_config_worker_stop = 0;

	/* worker_main 栈上持有 config_job_t（约 826KB）与 job_cache（约 21KB），
	 * musl 默认线程栈仅 128KB，直接创建会栈溢出崩溃。显式放大到 2MB。 */
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, 2 * 1024 * 1024);
	rc = pthread_create(&inst->config_thread, &attr, worker_main, inst);
	pthread_attr_destroy(&attr);
	if (rc != 0) {
		log_err("config worker: pthread_create failed");
		return -1;
	}
	inst->config_thread_started = 1;
	log_info("config worker thread created");
	return 0;
}

void config_worker_stop(inst_t *inst)
{
	if (!inst->config_thread_started)
		return;

	pthread_mutex_lock(&inst->config_mutex);
	inst->config_stop = 1;
	pthread_cond_broadcast(&inst->config_cond);
	pthread_mutex_unlock(&inst->config_mutex);

	/* 中断 worker 内阻塞的 curl（进度回调约每秒轮询） */
	g_config_worker_stop = 1;

	pthread_join(inst->config_thread, NULL);
	inst->config_thread_started = 0;
	g_config_worker_stop = 0;
}
