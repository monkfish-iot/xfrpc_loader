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
#include "config_job.h"
#include "skey.h"
#include "log.h"

#include <ctype.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- JSON 字段辅助 ---- */

static int copy_str_field(struct json_object *o, const char *key,
			  char *dst, size_t sz, int required)
{
	struct json_object *v;

	if (!json_object_object_get_ex(o, key, &v)) {
		if (required)
			return -1;
		return 0;
	}
	if (!json_object_is_type(v, json_type_string))
		return -1;
	if (strlen(json_object_get_string(v)) >= sz)
		return -1;
	snprintf(dst, sz, "%s", json_object_get_string(v));
	return 0;
}

static int get_int_field(struct json_object *o, const char *key, int *out)
{
	struct json_object *v;

	if (!json_object_object_get_ex(o, key, &v))
		return -1;
	if (!json_object_is_type(v, json_type_int) &&
	    !json_object_is_type(v, json_type_double))
		return -1;
	*out = json_object_get_int(v);
	return 0;
}

static int is_hex64(const char *s)
{
	size_t i;

	if (strlen(s) != 64)
		return 0;
	for (i = 0; i < 64; i++) {
		if (!isxdigit((unsigned char)s[i]))
			return 0;
	}
	return 1;
}

static int section_key_allowed(const char *key)
{
	return strcmp(key, "name") == 0 || strcmp(key, "type") == 0 ||
	       strcmp(key, "set") == 0 || strcmp(key, "remove") == 0;
}

static int parse_section(struct json_object *jsec, config_job_section_t *sec)
{
	struct json_object *jset, *jrm;
	int i;

	if (!json_object_is_type(jsec, json_type_object))
		return -1;

	json_object_object_foreach(jsec, key, val) {
		(void)val;
		if (!section_key_allowed(key))
			return -1;
	}

	if (copy_str_field(jsec, "name", sec->name, sizeof(sec->name), 1) < 0)
		return -1;
	if (copy_str_field(jsec, "type", sec->type, sizeof(sec->type), 1) < 0)
		return -1;
	if (!sec->name[0] || !sec->type[0])
		return -1;

	if (json_object_object_get_ex(jsec, "set", &jset)) {
		if (!json_object_is_type(jset, json_type_object))
			return -1;
		json_object_object_foreach(jset, k, v) {
			if (!json_object_is_type(v, json_type_string))
				return -1;
			if (sec->set_count >= CONFIG_JOB_MAX_SET)
				return -1;
			if (strlen(k) >= CONFIG_JOB_OPT_LEN)
				return -1;
			if (strlen(json_object_get_string(v)) >= CONFIG_JOB_VAL_LEN)
				return -1;
			snprintf(sec->set[sec->set_count].key,
				 sizeof(sec->set[sec->set_count].key), "%s", k);
			snprintf(sec->set[sec->set_count].val,
				 sizeof(sec->set[sec->set_count].val), "%s",
				 json_object_get_string(v));
			sec->set_count++;
		}
	}

	if (json_object_object_get_ex(jsec, "remove", &jrm)) {
		size_t n;

		if (!json_object_is_type(jrm, json_type_array))
			return -1;
		n = json_object_array_length(jrm);
		if (n > CONFIG_JOB_MAX_REMOVE)
			return -1;
		for (i = 0; i < (int)n; i++) {
			struct json_object *je = json_object_array_get_idx(jrm, i);

			if (!json_object_is_type(je, json_type_string))
				return -1;
			if (strlen(json_object_get_string(je)) >=
			    CONFIG_JOB_OPT_LEN)
				return -1;
			snprintf(sec->remove[sec->remove_count],
				 sizeof(sec->remove[sec->remove_count]), "%s",
				 json_object_get_string(je));
			sec->remove_count++;
		}
	}

	return 0;
}

int config_agent_envelope_parse(const char *body, int *code,
				char *msg, size_t msg_sz,
				char **body_out)
{
	struct json_object *root, *jv, *jbody;

	if (code)
		*code = 0;
	if (msg && msg_sz)
		msg[0] = 0;
	if (body_out)
		*body_out = NULL;

	root = json_tokener_parse(body ? body : "");
	if (!root || !json_object_is_type(root, json_type_object)) {
		if (root)
			json_object_put(root);
		return -1;
	}

	if (code && json_object_object_get_ex(root, "error_code", &jv))
		*code = json_object_get_int(jv);
	if (msg && msg_sz && json_object_object_get_ex(root, "msg", &jv)) {
		const char *s = json_object_get_string(jv);

		snprintf(msg, msg_sz, "%s", s ? s : "");
	}
	if (body_out && json_object_object_get_ex(root, "body", &jbody) &&
	    json_object_is_type(jbody, json_type_object)) {
		const char *s = json_object_to_json_string_ext(
			jbody, JSON_C_TO_STRING_PLAIN);

		*body_out = strdup(s ? s : "{}");
	}

	json_object_put(root);
	return 0;
}

int config_job_parse(const char *body, config_job_t *job)
{
	struct json_object *root, *jplan = NULL, *jsecs;
	int v;

	if (!body || !job)
		return -1;
	memset(job, 0, sizeof(*job));
	snprintf(job->restart, sizeof(job->restart), "%s", "none");

	root = json_tokener_parse(body);
	if (!root)
		return -1;
	if (!json_object_is_type(root, json_type_object))
		goto fail;

	if (copy_str_field(root, "job_uid", job->job_uid,
			   sizeof(job->job_uid), 1) < 0)
		goto fail;
	if (copy_str_field(root, "type", job->type,
			   sizeof(job->type), 1) < 0)
		goto fail;
	if (copy_str_field(root, "package", job->package,
			   sizeof(job->package), 1) < 0)
		goto fail;
	if (copy_str_field(root, "expires_at", job->expires_at,
			   sizeof(job->expires_at), 1) < 0)
		goto fail;
	if (copy_str_field(root, "server_signature", job->server_signature,
			   sizeof(job->server_signature), 1) < 0)
		goto fail;
	if (copy_str_field(root, "key_id", job->key_id,
			   sizeof(job->key_id), 1) < 0)
		goto fail;
	if (copy_str_field(root, "content_sha256", job->content_sha256,
			   sizeof(job->content_sha256), 0) < 0)
		goto fail;
	if (copy_str_field(root, "restart", job->restart,
			   sizeof(job->restart), 0) < 0)
		goto fail;

	if (get_int_field(root, "revision", &job->revision) < 0)
		goto fail;
	if (get_int_field(root, "whitelist_version",
			  &job->whitelist_version) < 0)
		goto fail;

	if (job->content_sha256[0] && !is_hex64(job->content_sha256))
		goto fail;

	if (json_object_object_get_ex(root, "rollback_timeout", &jsecs)) {
		if (get_int_field(root, "rollback_timeout", &v) < 0)
			goto fail;
		if (v < 1 || v > 300)
			goto fail;
		job->rollback_timeout = v;
	}

	if (json_object_object_get_ex(root, "plan", &jplan)) {
		if (!json_object_is_type(jplan, json_type_object))
			goto fail;
		if (json_object_object_get_ex(jplan, "sections", &jsecs)) {
			size_t i, n;

			if (!json_object_is_type(jsecs, json_type_array))
				goto fail;
			n = json_object_array_length(jsecs);
			if (n > CONFIG_JOB_MAX_SECTIONS)
				goto fail;
			for (i = 0; i < n; i++) {
				struct json_object *je =
					json_object_array_get_idx(jsecs, i);

				if (parse_section(je,
						  &job->sections[job->section_count]) < 0)
					goto fail;
				job->section_count++;
			}
		}
	}

	json_object_put(root);
	return 0;

fail:
	json_object_put(root);
	return -1;
}

/* ---- canonical 签名原文 ---- */

int config_job_canon_poll(const char *device_id, const char *session_id,
			  long ts, const char *nonce,
			  char *out, size_t out_sz)
{
	int n;

	if (!device_id || !session_id || !nonce || !out)
		return -1;
	n = snprintf(out, out_sz, "config-job-poll-v1\n%s\n%s\n%ld\n%s",
		     device_id, session_id, ts, nonce);
	if (n < 0 || (size_t)n >= out_sz)
		return -1;
	return 0;
}

int config_job_canon_result(const char *device_id, const char *job_uid,
			    const char *state, int applied_revision,
			    const char *observed_sha256, long ts,
			    const char *nonce, char *out, size_t out_sz)
{
	const char *sha = (observed_sha256 && observed_sha256[0]) ?
			  observed_sha256 : "-";
	int n;

	if (!device_id || !job_uid || !state || !nonce || !out)
		return -1;
	n = snprintf(out, out_sz,
		     "config-job-result-v1\n%s\n%s\n%s\n%d\n%s\n%ld\n%s",
		     device_id, job_uid, state, applied_revision, sha,
		     ts, nonce);
	if (n < 0 || (size_t)n >= out_sz)
		return -1;
	return 0;
}

int config_job_canon_server(const char *device_id, const config_job_t *job,
			    char *out, size_t out_sz)
{
	const char *sha;
	int n;

	if (!device_id || !job || !out)
		return -1;
	sha = job->content_sha256[0] ? job->content_sha256 : "-";

	/* 字段顺序与 server configmgr.CanonServerJob 完全一致 */
	n = snprintf(out, out_sz,
		     "config-job-v1\n%s\n%s\n%s\n%d\n%s\n%d\n%s\n%s",
		     device_id, job->job_uid, job->type, job->revision,
		     job->package, job->whitelist_version, sha,
		     job->expires_at);
	if (n < 0 || (size_t)n >= out_sz)
		return -1;
	return 0;
}

int config_job_verify_server(const config_job_t *job, const char *device_id,
			     const char *server_cert)
{
	char canon[2048];

	if (!job || !server_cert || !server_cert[0] ||
	    !job->server_signature[0])
		return -1;
	if (config_job_canon_server(device_id, job, canon, sizeof(canon)) < 0)
		return -1;
	if (skey_verify_peer(canon, job->server_signature, server_cert) < 0) {
		log_warn("config job %s: server signature verify failed",
			 job->job_uid);
		return -1;
	}
	return 0;
}

/* ---- RFC3339 ---- */

static long long days_from_civil(int y, unsigned m, unsigned d)
{
	long long era;
	unsigned yoe, doy, doe;

	y -= m <= 2;
	era = (y >= 0 ? y : y - 399) / 400;
	yoe = (unsigned)(y - era * 400);
	doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
	doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	return era * 146097 + (long long)doe - 719468;
}

int config_job_parse_rfc3339(const char *s, long *out_epoch)
{
	int yy, mm, dd, hh, mi, ss;
	int off = 0;
	const char *p;
	long long epoch;

	if (!s || !out_epoch || strlen(s) < 20)
		return -1;
	if (sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2d",
		   &yy, &mm, &dd, &hh, &mi, &ss) != 6)
		return -1;
	if (mm < 1 || mm > 12 || dd < 1 || dd > 31 ||
	    hh < 0 || hh > 23 || mi < 0 || mi > 59 || ss < 0 || ss > 60)
		return -1;

	p = s + 19;
	if (*p == '.') {
		p++;
		if (!isdigit((unsigned char)*p))
			return -1;
		while (isdigit((unsigned char)*p))
			p++;
	}

	if (*p == 'Z' && p[1] == 0) {
		off = 0;
	} else if (*p == '+' || *p == '-') {
		int oh = 0, om = 0;

		if (sscanf(p + 1, "%2d:%2d", &oh, &om) != 2)
			return -1;
		if (oh > 23 || om > 59)
			return -1;
		off = (oh * 3600 + om * 60) * (*p == '+' ? 1 : -1);
	} else {
		return -1;
	}

	epoch = days_from_civil(yy, (unsigned)mm, (unsigned)dd) * 86400LL +
		hh * 3600LL + mi * 60LL + ss - off;
	*out_epoch = (long)epoch;
	return 0;
}

int config_job_expired(const config_job_t *job, long now)
{
	long exp;

	if (!job)
		return 1;
	if (config_job_parse_rfc3339(job->expires_at, &exp) < 0)
		return 1;
	return exp <= now ? 1 : 0;
}

/* ---- 回执 JSON ---- */

static void add_str(struct json_object *o, const char *k, const char *v)
{
	json_object_object_add(o, k,
			       json_object_new_string(v ? v : ""));
}

char *config_job_build_result_json(const config_job_t *job,
				   const char *state, const char *package,
				   int applied_revision,
				   const char *observed_sha256,
				   const char *observed_json,
				   const char *snapshot_json,
				   const char *apply_path, int restart_done,
				   const char *error_code,
				   const char *error_msg,
				   long ts, const char *nonce,
				   const char *signature)
{
	struct json_object *root, *jo;
	char *result;

	if (!job || !state)
		return NULL;

	root = json_object_new_object();
	if (!root)
		return NULL;

	add_str(root, "job_uid", job->job_uid);
	add_str(root, "state", state);
	add_str(root, "package", package ? package : job->package);
	json_object_object_add(root, "applied_revision",
			       json_object_new_int(applied_revision));

	if (observed_sha256 && observed_sha256[0])
		add_str(root, "observed_sha256", observed_sha256);

	if (observed_json && observed_json[0]) {
		jo = json_tokener_parse(observed_json);
		if (!jo) {
			json_object_put(root);
			return NULL;
		}
		json_object_object_add(root, "observed", jo);
	}
	if (snapshot_json && snapshot_json[0]) {
		jo = json_tokener_parse(snapshot_json);
		if (!jo) {
			json_object_put(root);
			return NULL;
		}
		json_object_object_add(root, "snapshot", jo);
	}

	if (apply_path && apply_path[0])
		add_str(root, "apply_path", apply_path);
	json_object_object_add(root, "restart_done",
			       json_object_new_boolean(restart_done));

	if (error_code && error_code[0])
		add_str(root, "error_code", error_code);
	if (error_msg && error_msg[0])
		add_str(root, "error_msg", error_msg);

	json_object_object_add(root, "ts", json_object_new_int64(ts));
	add_str(root, "nonce", nonce);
	add_str(root, "signature", signature);

	result = strdup(json_object_to_json_string_ext(
		root, JSON_C_TO_STRING_PLAIN));
	json_object_put(root);
	return result;
}
