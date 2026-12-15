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
#include "config_exec.h"
#include "config_canon.h"
#include "log.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define UCI_BIN			"uci"
#define UCI_APPLY_TIMEOUT_ENV	"XFRPC_UCI_APPLY_TIMEOUT"
#define CMD_OUT_MAX		(512 * 1024)

struct out_buf {
	char	*data;
	size_t	len;
	size_t	cap;
};

static int ob_append(struct out_buf *b, const char *p, size_t n)
{
	if (b->len + n + 1 > CMD_OUT_MAX)
		n = CMD_OUT_MAX > b->len + 1 ? CMD_OUT_MAX - b->len - 1 : 0;
	if (b->len + n + 1 > b->cap) {
		size_t cap = b->cap ? b->cap * 2 : 4096;
		char *tmp;

		while (cap < b->len + n + 1)
			cap *= 2;
		tmp = realloc(b->data, cap);
		if (!tmp)
			return -1;
		b->data = tmp;
		b->cap = cap;
	}
	if (n) {
		memcpy(b->data + b->len, p, n);
		b->len += n;
	}
	b->data[b->len] = 0;
	return 0;
}

/*
 * 运行命令并捕获 stdout+stderr。返回 0 表示已执行（rc 为退出码），
 * -1 表示 fork/pipe 失败。out 为 malloc 字符串（可为 NULL）。
 */
static int run_cmd(char *const argv[], char **out, int *exit_code)
{
	int fds[2];
	pid_t pid;
	int status;
	char tmp[4096];
	struct out_buf b = { 0 };

	if (out)
		*out = NULL;

	if (pipe(fds) < 0)
		return -1;

	pid = fork();
	if (pid < 0) {
		close(fds[0]);
		close(fds[1]);
		return -1;
	}
	if (pid == 0) {
		close(fds[0]);
		dup2(fds[1], STDOUT_FILENO);
		dup2(fds[1], STDERR_FILENO);
		close(fds[1]);
		execvp(argv[0], argv);
		_exit(127);
	}

	close(fds[1]);
	for (;;) {
		ssize_t n = read(fds[0], tmp, sizeof(tmp));

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		if (ob_append(&b, tmp, (size_t)n) < 0)
			break;
	}
	close(fds[0]);
	waitpid(pid, &status, 0);

	*exit_code = WIFEXITED(status) ? WEXITSTATUS(status) :
		     128 + WTERMSIG(status);
	if (out)
		*out = b.data ? b.data : strdup("");
	else
		free(b.data);
	return 0;
}

static int cmd_simple(char *const argv[])
{
	char *out = NULL;
	int rc = -1;

	if (run_cmd(argv, &out, &rc) < 0)
		return -1;
	free(out);
	return rc;
}

static int cmd_output(char *const argv[], char **out)
{
	int rc = -1;

	if (run_cmd(argv, out, &rc) < 0)
		return -1;
	return rc;
}

/* ---- 结果辅助 ---- */

void config_exec_result_init(config_exec_result_t *r)
{
	memset(r, 0, sizeof(*r));
}

void config_exec_result_free(config_exec_result_t *r)
{
	if (!r)
		return;
	free(r->observed_json);
	free(r->snapshot_json);
	r->observed_json = NULL;
	r->snapshot_json = NULL;
}

static void set_failed(config_exec_result_t *r, const char *code,
		       const char *msg)
{
	snprintf(r->state, sizeof(r->state), "%s", "failed");
	snprintf(r->error_code, sizeof(r->error_code), "%s", code ? code : "");
	snprintf(r->error_msg, sizeof(r->error_msg), "%s", msg ? msg : "");
}

/* ---- plan 校验 ---- */

/* plan 中的 package/类型/option 只允许安全字符，避免注入 uci 表达式 */
static int safe_token(const char *s)
{
	if (!s || !s[0])
		return 0;
	for (; *s; s++) {
		if (!((*s >= 'a' && *s <= 'z') ||
		      (*s >= 'A' && *s <= 'Z') ||
		      (*s >= '0' && *s <= '9') ||
		      *s == '_' || *s == '-'))
			return 0;
	}
	return 1;
}

/* section 名额外允许 UCI 匿名写法 @type[index]。 */
static int safe_section_token(const char *s)
{
	if (!s || !s[0])
		return 0;
	for (; *s; s++) {
		if (!((*s >= 'a' && *s <= 'z') ||
		      (*s >= 'A' && *s <= 'Z') ||
		      (*s >= '0' && *s <= '9') ||
		      *s == '_' || *s == '-' || *s == '@' ||
		      *s == '[' || *s == ']'))
			return 0;
	}
	return 1;
}

static int validate_plan(const config_job_t *job, config_exec_result_t *r)
{
	int i, j;
	int wireless;

	if (!safe_token(job->package)) {
		set_failed(r, "JOB_PAYLOAD_INVALID", "invalid package");
		return -1;
	}
	wireless = strcmp(job->package, CONFIG_MANAGED_PACKAGE) == 0;
	if (job->restart[0] && strcmp(job->restart, "none") != 0 &&
	    strcmp(job->restart, "reload") != 0 &&
	    strcmp(job->restart, "restart") != 0 &&
	    strcmp(job->restart, "reboot") != 0) {
		set_failed(r, "JOB_PAYLOAD_INVALID", "invalid restart mode");
		return -1;
	}
	for (i = 0; i < job->section_count; i++) {
		const config_job_section_t *s = &job->sections[i];

		if (!safe_section_token(s->name)) {
			set_failed(r, "JOB_PAYLOAD_INVALID",
				   "anonymous or invalid section name");
			return -1;
		}
		if (!safe_token(s->type) ||
		    (wireless && !config_section_type_managed(s->type))) {
			set_failed(r, "JOB_PAYLOAD_INVALID",
				   "invalid or unmanaged section type");
			return -1;
		}
		for (j = 0; j < s->set_count; j++) {
			if (!safe_token(s->set[j].key) ||
			    (wireless &&
			     !config_option_managed(s->type, s->set[j].key))) {
				set_failed(r, "JOB_PAYLOAD_INVALID",
					   "invalid set option");
				return -1;
			}
		}
		for (j = 0; j < s->remove_count; j++) {
			if (!safe_token(s->remove[j]) ||
			    (wireless &&
			     !config_option_managed(s->type, s->remove[j]))) {
				set_failed(r, "JOB_PAYLOAD_INVALID",
					   "invalid remove option");
				return -1;
			}
		}
	}
	return 0;
}

/* ---- uci 封装 ---- */

static int uci_changes_nonempty(const char *pkg)
{
	char *argv[] = { UCI_BIN, "changes", (char *)pkg, NULL };
	char *out = NULL;
	int rc;

	if (cmd_output(argv, &out) < 0)
		return -1;
	rc = out && out[0] ? 1 : 0;
	free(out);
	return rc;
}

static int uci_show(const char *pkg, char **out)
{
	char *argv[] = { UCI_BIN, "show", (char *)pkg, NULL };
	int i, rc = -1;

	if (out)
		*out = NULL;
	/* wifi reload 后 UCI 可能短暂不可读，最多重试 3 次。 */
	for (i = 0; i < 3; i++) {
		if (i > 0) {
			if (out) {
				free(*out);
				*out = NULL;
			}
			usleep(300 * 1000);
		}
		rc = cmd_output(argv, out);
		if (rc == 0)
			return 0;
		log_warn("uci show %s failed (attempt %d)", pkg, i + 1);
	}
	return rc;
}

/* `uci show` 全部包（capture 存全量快照）。 */
static int uci_show_all(char **out)
{
	char *argv[] = { UCI_BIN, "show", NULL };
	int i, rc = -1;

	if (out)
		*out = NULL;
	for (i = 0; i < 3; i++) {
		if (i > 0) {
			if (out) {
				free(*out);
				*out = NULL;
			}
			usleep(300 * 1000);
		}
		rc = cmd_output(argv, out);
		if (rc == 0)
			return 0;
		log_warn("uci show failed (attempt %d)", i + 1);
	}
	return rc;
}

/* 设置/创建 section 类型：uci set pkg.section=type（通用包新建 section 用）。 */
static int uci_set_section(const char *pkg, const char *section, const char *type)
{
	char expr[1024];
	char *argv[] = { UCI_BIN, "set", expr, NULL };

	snprintf(expr, sizeof(expr), "%s.%s=%s", pkg, section, type);
	return cmd_simple(argv);
}

static int uci_set(const char *pkg, const char *section, const char *key,
		   const char *val)
{
	char expr[1024];
	char *argv[] = { UCI_BIN, "set", expr, NULL };

	snprintf(expr, sizeof(expr), "%s.%s.%s=%s", pkg, section, key, val);
	return cmd_simple(argv);
}

static int uci_delete(const char *pkg, const char *section, const char *key)
{
	char expr[512];
	char *argv[] = { UCI_BIN, "delete", expr, NULL };

	snprintf(expr, sizeof(expr), "%s.%s.%s", pkg, section, key);
	return cmd_simple(argv);
}

static int uci_commit(const char *pkg)
{
	char *argv[] = { UCI_BIN, "commit", (char *)pkg, NULL };

	return cmd_simple(argv);
}

static int uci_revert(const char *pkg)
{
	char *argv[] = { UCI_BIN, "revert", (char *)pkg, NULL };

	return cmd_simple(argv);
}

static int wifi_reload(void)
{
	char *argv[] = { "wifi", "reload", NULL };

	return cmd_simple(argv);
}

static int network_restart(void)
{
	char *argv[] = { "/etc/init.d/network", "restart", NULL };

	if (access(argv[0], X_OK) == 0)
		return cmd_simple(argv);
	return wifi_reload();
}

/* ---- 文件备份（降级路径） ---- */

static const char *config_dir(void)
{
	const char *d = getenv("UCI_CONFIG_DIR");

	return d && d[0] ? d : "/etc/config";
}

static int copy_file(const char *src, const char *dst)
{
	int in, out;
	char buf[4096];
	ssize_t n;
	int ok = 0;

	in = open(src, O_RDONLY);
	if (in < 0)
		return -1;
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (out < 0) {
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof(buf))) > 0) {
		if (write(out, buf, (size_t)n) != n)
			goto done;
	}
	ok = (n == 0);
done:
	close(in);
	close(out);
	return ok ? 0 : -1;
}

static int backup_config(const char *pkg, char *bak, size_t bak_sz)
{
	char src[512];

	snprintf(bak, bak_sz, "/tmp/xfrpc_loader_%s.bak", pkg);
	snprintf(src, sizeof(src), "%s/%s", config_dir(), pkg);
	if (access(src, R_OK) != 0) {
		bak[0] = 0;
		return 0;	/* 源不存在，无需备份 */
	}
	if (copy_file(src, bak) < 0) {
		log_err("config exec: backup %s failed", src);
		bak[0] = 0;
		return -1;
	}
	return 1;
}

static void restore_config(const char *pkg, const char *bak)
{
	char dst[512];

	if (!bak[0])
		return;
	snprintf(dst, sizeof(dst), "%s/%s", config_dir(), pkg);
	if (copy_file(bak, dst) < 0)
		log_err("config exec: restore %s failed", dst);
	else
		log_warn("config exec: restored backup for %s", pkg);
}

/* ---- 投影/快照 ---- */

static int collect_observed(const char *pkg, const char *show,
			    config_exec_result_t *r)
{
	char *proj = malloc(CONFIG_EXEC_MAX_OBSERVED);

	if (!proj)
		return -1;
	if (config_managed_projection_json(pkg, show, proj,
					   CONFIG_EXEC_MAX_OBSERVED) < 0) {
		free(proj);
		return -1;
	}
	if (config_hash_projected(pkg, proj, r->observed_sha) < 0) {
		free(proj);
		return -1;
	}
	r->observed_json = proj;
	return 0;
}

static int collect_snapshot(const char *show, config_exec_result_t *r)
{
	char *snap = malloc(CONFIG_EXEC_MAX_SNAPSHOT);
	char meta[128];
	int ret;

	if (!snap)
		return -1;
	snprintf(meta, sizeof(meta),
		 "{\"source\":\"agent_uci\",\"captured_at\":%ld}",
		 (long)time(NULL));
	ret = config_build_snapshot_json(meta, show, snap,
					 CONFIG_EXEC_MAX_SNAPSHOT);
	if (ret < 0) {
		free(snap);
		return -1;
	}
	r->snapshot_json = snap;
	return 0;
}

/* ---- apply/confirm 与降级 ---- */

/* 该固件的 uci 是否不支持 apply 子命令（打印 usage/unknown）。 */
static int uci_apply_unsupported(const char *out)
{
	if (!out)
		return 0;
	return strstr(out, "Invalid argument") != NULL ||
	       strstr(out, "Usage: uci") != NULL ||
	       strstr(out, "Unknown command") != NULL ||
	       strstr(out, "unrecognized") != NULL;
}

static int apply_and_confirm(const config_job_t *job, config_exec_result_t *r,
			     int *used_fallback)
{
	char *argv_apply[] = { UCI_BIN, "apply", (char *)job->package, NULL };
	char *argv_confirm[] = { UCI_BIN, "confirm", (char *)job->package, NULL };
	char timeout[16];
	char *out = NULL;
	int rc = -1;

	*used_fallback = 0;

	snprintf(timeout, sizeof(timeout), "%d",
		 job->rollback_timeout > 0 ? job->rollback_timeout : 30);
	setenv(UCI_APPLY_TIMEOUT_ENV, timeout, 1);

	if (run_cmd(argv_apply, &out, &rc) < 0) {
		unsetenv(UCI_APPLY_TIMEOUT_ENV);
		set_failed(r, "UCI_APPLY_FAILED", "spawn uci apply failed");
		return -1;
	}
	unsetenv(UCI_APPLY_TIMEOUT_ENV);

	if (rc != 0) {
		/* 无 apply 子命令的固件会打印 usage（不同版本提示不同）。 */
		if (uci_apply_unsupported(out)) {
			free(out);
			*used_fallback = 1;
			return 0;
		}
		free(out);
		(void)uci_revert(job->package);
		set_failed(r, "UCI_APPLY_FAILED", "uci apply failed");
		return -1;
	}
	free(out);
	out = NULL;

	if (run_cmd(argv_confirm, &out, &rc) < 0) {
		set_failed(r, "UCI_CONFIRM_FAILED", "spawn uci confirm failed");
		return -1;
	}
	free(out);

	if (rc != 0) {
		(void)uci_revert(job->package);
		set_failed(r, "UCI_CONFIRM_FAILED",
			   "uci confirm failed; reverted");
		return -1;
	}

	snprintf(r->apply_path, sizeof(r->apply_path), "%s", "apply+confirm");
	return 0;
}

/*
 * 降级：备份 -> commit -> wifi reload；失败恢复备份。
 * 返回 0 成功，-1 失败。
 */
static int apply_fallback(const config_job_t *job, config_exec_result_t *r,
			  char *bak, size_t bak_sz)
{
	int have_bak;

	have_bak = backup_config(job->package, bak, bak_sz);
	if (have_bak < 0) {
		set_failed(r, "UCI_APPLY_FAILED", "backup failed");
		return -1;
	}
	if (uci_commit(job->package) != 0) {
		if (have_bak)
			restore_config(job->package, bak);
		set_failed(r, "UCI_APPLY_FAILED", "uci commit failed");
		return -1;
	}
	if (strcmp(job->package, CONFIG_MANAGED_PACKAGE) == 0) {
		if (wifi_reload() != 0) {
			if (have_bak)
				restore_config(job->package, bak);
			set_failed(r, "UCI_APPLY_FAILED", "wifi reload failed");
			return -1;
		}
		snprintf(r->apply_path, sizeof(r->apply_path), "%s",
			 "commit+reload");
	} else {
		/* 通用包：commit 后由 restart 字段决定是否重载服务。 */
		snprintf(r->apply_path, sizeof(r->apply_path), "%s", "commit");
	}
	return 0;
}

/* 调用 /etc/init.d/<pkg> <action>；返回 0 成功，1 脚本不存在，-1 失败。 */
static int service_action(const char *pkg, const char *action)
{
	char path[256];
	char *argv[] = { path, (char *)action, NULL };

	if (!safe_token(pkg))
		return -1;
	snprintf(path, sizeof(path), "/etc/init.d/%s", pkg);
	if (access(path, X_OK) != 0)
		return 1;
	return cmd_simple(argv) == 0 ? 0 : -1;
}

static int restart_service(const config_job_t *job, config_exec_result_t *r,
			   int used_fallback, const char *bak)
{
	if (!job->restart[0] || strcmp(job->restart, "none") == 0)
		return 0;

	if (strcmp(job->restart, "reboot") == 0) {
		/* 不主动重启：回 deferred，由 server 复核后触发 */
		snprintf(r->state, sizeof(r->state), "%s", "deferred");
		snprintf(r->apply_path, sizeof(r->apply_path), "%s",
			 "deferred_reboot");
		r->restart_done = 0;
		return 1;
	}

	if (strcmp(job->restart, "reload") == 0) {
		int rc = 0;

		if (strcmp(job->package, CONFIG_MANAGED_PACKAGE) == 0) {
			rc = wifi_reload();
		} else {
			rc = service_action(job->package, "reload");
			if (rc == 1)
				rc = service_action(job->package, "restart");
			if (rc == 1) {
				log_warn("config job %s: no init script for %s, "
					 "reload skipped",
					 job->job_uid, job->package);
				rc = 0;
			}
		}
		if (rc != 0) {
			if (used_fallback)
				restore_config(job->package, bak);
			set_failed(r, "UCI_APPLY_FAILED", "restart reload failed");
			return -1;
		}
	} else if (strcmp(job->restart, "restart") == 0) {
		int rc = 0;

		if (strcmp(job->package, CONFIG_MANAGED_PACKAGE) == 0) {
			rc = network_restart();
		} else {
			rc = service_action(job->package, "restart");
			if (rc == 1)
				rc = service_action(job->package, "reload");
			if (rc == 1) {
				log_warn("config job %s: no init script for %s, "
					 "restart skipped",
					 job->job_uid, job->package);
				rc = 0;
			}
		}
		if (rc != 0) {
			if (used_fallback)
				restore_config(job->package, bak);
			set_failed(r, "UCI_APPLY_FAILED",
				   "restart service failed");
			return -1;
		}
	}
	r->restart_done = 1;
	return 0;
}

/* ---- 主流程 ---- */

int config_exec_apply(const config_job_t *job, config_exec_result_t *out)
{
	char *show = NULL;
	char bak[256] = { 0 };
	int rc, used_fallback = 0;
	int i, j;

	if (!job || !out)
		return -1;

	config_exec_result_free(out);
	config_exec_result_init(out);

	if (job->whitelist_version != 1) {
		set_failed(out, "JOB_UNSUPPORTED", "whitelist_version mismatch");
		return 0;
	}

	if (strcmp(job->type, "capture") == 0 ||
	    strcmp(job->type, "probe") == 0 ||
	    strcmp(job->type, "readback") == 0) {
		int is_capture = strcmp(job->type, "capture") == 0;
		int rcshow = is_capture ?
			uci_show_all(&show) : uci_show(job->package, &show);

		if (rcshow != 0 || !show) {
			free(show);
			set_failed(out, "READBACK_MISMATCH",
				   "uci show failed");
			return 0;
		}
		if (is_capture) {
			if (collect_snapshot(show, out) < 0) {
				free(show);
				set_failed(out, "READBACK_MISMATCH",
					   "snapshot failed");
				return 0;
			}
		} else if (collect_observed(job->package, show, out) < 0) {
			free(show);
			set_failed(out, "READBACK_MISMATCH",
				   "projection failed");
			return 0;
		}
		free(show);
		snprintf(out->state, sizeof(out->state), "%s", "succeeded");
		log_info("config job %s: %s done", job->job_uid, job->type);
		return 0;
	}

	if (strcmp(job->type, "push") != 0 &&
	    strcmp(job->type, "restore") != 0) {
		set_failed(out, "JOB_UNSUPPORTED", "unsupported job type");
		return 0;
	}

	if (validate_plan(job, out) < 0)
		return 0;

	rc = uci_changes_nonempty(job->package);
	if (rc < 0) {
		set_failed(out, "UCI_APPLY_FAILED", "uci changes failed");
		return 0;
	}
	if (rc > 0) {
		set_failed(out, "UCI_STAGED_CONFLICT",
			   "uci has uncommitted changes");
		return 0;
	}

	for (i = 0; i < job->section_count; i++) {
		const config_job_section_t *s = &job->sections[i];

		if (strcmp(job->package, CONFIG_MANAGED_PACKAGE) != 0 &&
		    s->name[0] != '@') {
			if (uci_set_section(job->package, s->name, s->type) != 0) {
				(void)uci_revert(job->package);
				set_failed(out, "UCI_APPLY_FAILED",
					   "uci set section failed");
				return 0;
			}
		}
		for (j = 0; j < s->set_count; j++) {
			log_debug("config job %s: set %s.%s", job->job_uid,
				  s->name, s->set[j].key);
			if (uci_set(job->package, s->name, s->set[j].key,
				    s->set[j].val) != 0) {
				(void)uci_revert(job->package);
				set_failed(out, "UCI_APPLY_FAILED",
					   "uci set failed");
				return 0;
			}
		}
		for (j = 0; j < s->remove_count; j++) {
			log_debug("config job %s: delete %s.%s", job->job_uid,
				  s->name, s->remove[j]);
			if (uci_delete(job->package, s->name,
				       s->remove[j]) != 0) {
				(void)uci_revert(job->package);
				set_failed(out, "UCI_APPLY_FAILED",
					   "uci delete failed");
				return 0;
			}
		}
	}

	if (apply_and_confirm(job, out, &used_fallback) < 0)
		return 0;

	if (used_fallback) {
		if (apply_fallback(job, out, bak, sizeof(bak)) < 0)
			return 0;
	}

	if (uci_show(job->package, &show) != 0 || !show) {
		free(show);
		if (used_fallback) {
			restore_config(job->package, bak);
			(void)wifi_reload();
		}
		set_failed(out, "READBACK_MISMATCH", "readback uci show failed");
		return 0;
	}
	if (collect_observed(job->package, show, out) < 0) {
		free(show);
		if (used_fallback) {
			restore_config(job->package, bak);
			(void)wifi_reload();
		}
		set_failed(out, "READBACK_MISMATCH", "readback projection failed");
		return 0;
	}
	free(show);
	show = NULL;

	/* 下发后实测哈希与期望不一致：说明设备最终状态不是期望配置（典型原因是
	 * 服务端计划基于旧观测，只下发了部分选项）。必须判失败，否则上游会记录
	 * 一次"成功"的假下发，后续复核也只能反复回读。 */
	if (job->content_sha256[0] &&
	    strcmp(job->content_sha256, out->observed_sha) != 0) {
		log_warn("config job %s: observed hash differs from desired",
			 job->job_uid);
		if (used_fallback) {
			restore_config(job->package, bak);
			(void)wifi_reload();
			/* 回滚后重新采集：回执的观测值必须与设备当前真值一致，
			 * 否则上游会缓存一个已经被回滚掉的状态。 */
			config_exec_result_free(out);
			if (uci_show(job->package, &show) == 0 && show)
				(void)collect_observed(job->package, show, out);
		}
		free(show);
		set_failed(out, "READBACK_MISMATCH",
			   "observed hash differs from desired");
		return 0;
	}

	snprintf(out->state, sizeof(out->state), "%s", "succeeded");
	rc = restart_service(job, out, used_fallback, bak);
	if (rc < 0)
		return 0;
	if (rc > 0)
		return 0;	/* deferred */

	log_info("config job %s: push done path=%s", job->job_uid,
		 out->apply_path);
	return 0;
}
