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
#ifndef XFRPC_LOADER_CONFIG_JOB_H
#define XFRPC_LOADER_CONFIG_JOB_H

#include <stddef.h>

/* 与 frozen/config-job-v1.schema.json 的数组上限一致 */
#define CONFIG_JOB_MAX_SECTIONS		64
#define CONFIG_JOB_MAX_SET		32
#define CONFIG_JOB_MAX_REMOVE		32

#define CONFIG_JOB_UID_LEN		65
#define CONFIG_JOB_TYPE_LEN		32
#define CONFIG_JOB_PKG_LEN		33
#define CONFIG_JOB_SHA_LEN		65
#define CONFIG_JOB_EXPIRES_LEN		48
#define CONFIG_JOB_SIG_LEN		4097
#define CONFIG_JOB_KEYID_LEN		65
#define CONFIG_JOB_RESTART_LEN		16
#define CONFIG_JOB_NAME_LEN		65
#define CONFIG_JOB_OPT_LEN		65
#define CONFIG_JOB_VAL_LEN		257

typedef struct {
	char	key[CONFIG_JOB_OPT_LEN];
	char	val[CONFIG_JOB_VAL_LEN];
} config_job_set_t;

typedef struct {
	char	name[CONFIG_JOB_NAME_LEN];
	char	type[CONFIG_JOB_TYPE_LEN];
	config_job_set_t	set[CONFIG_JOB_MAX_SET];
	int	set_count;
	char	remove[CONFIG_JOB_MAX_REMOVE][CONFIG_JOB_OPT_LEN];
	int	remove_count;
} config_job_section_t;

typedef struct {
	char	job_uid[CONFIG_JOB_UID_LEN];
	char	type[CONFIG_JOB_TYPE_LEN];
	int	revision;
	char	package[CONFIG_JOB_PKG_LEN];
	int	whitelist_version;
	char	content_sha256[CONFIG_JOB_SHA_LEN];	/* 缺省为空串 */
	char	expires_at[CONFIG_JOB_EXPIRES_LEN];	/* RFC3339 原样字符串 */
	char	server_signature[CONFIG_JOB_SIG_LEN];
	char	key_id[CONFIG_JOB_KEYID_LEN];
	char	restart[CONFIG_JOB_RESTART_LEN];	/* 缺省 "none" */
	int	rollback_timeout;

	config_job_section_t	sections[CONFIG_JOB_MAX_SECTIONS];
	int			section_count;
} config_job_t;

/*
 * 解析设备通道响应信封 {error_code,msg,body}。
 * code/msg 输出业务码与消息；body_out（可为 NULL）输出 body 对象
 * 的 JSON 字符串（malloc），无 body 时为 NULL。
 * 返回 0 解析成功，-1 JSON 解析失败。
 */
int config_agent_envelope_parse(const char *body, int *code,
				char *msg, size_t msg_sz,
				char **body_out);

/*
 * 解析 poll 返回信封中的 body（任务对象，不含 error_code/msg）。
 * 缺失必填字段、类型不符或数组超限时返回 -1。
 */
int config_job_parse(const char *body, config_job_t *job);

/*
 * 签名原文（canonical text，无尾部换行，两端逐字节一致）。
 * 返回 0 成功，-1 失败（缓冲区不足/参数错误）。
 */
int config_job_canon_poll(const char *device_id, const char *session_id,
			  long ts, const char *nonce,
			  char *out, size_t out_sz);

int config_job_canon_result(const char *device_id, const char *job_uid,
			    const char *state, int applied_revision,
			    const char *observed_sha256, long ts,
			    const char *nonce, char *out, size_t out_sz);

int config_job_canon_server(const char *device_id, const config_job_t *job,
			    char *out, size_t out_sz);

/*
 * 用会话缓存的服务器证书链验证任务签名。
 * 返回 0 通过，-1 失败（含签名缺失/不受信）。
 */
int config_job_verify_server(const config_job_t *job, const char *device_id,
			     const char *server_cert);

/*
 * RFC3339 解析（支持 Z / ±HH:MM、可选小数秒）。
 * 返回 0 成功，-1 格式错误。
 */
int config_job_parse_rfc3339(const char *s, long *out_epoch);

/* expires_at <= now 返回 1，否则 0（解析失败按已过期处理返回 1）。 */
int config_job_expired(const config_job_t *job, long now);

/*
 * 构造回执 JSON body（已包含 ts/nonce/signature）。
 * observed_json / snapshot_json 为原始 JSON 文本，空串表示不携带。
 * 返回 malloc 分配字符串，调用方 free。失败返回 NULL。
 */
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
				   const char *signature);

#endif /* XFRPC_LOADER_CONFIG_JOB_H */
