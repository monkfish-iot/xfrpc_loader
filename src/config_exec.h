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
#ifndef XFRPC_LOADER_CONFIG_EXEC_H
#define XFRPC_LOADER_CONFIG_EXEC_H

#include "config_job.h"

/* 回执 observed/snapshot 上限（与 server MaxContentBytes 对齐） */
#define CONFIG_EXEC_MAX_OBSERVED	(256 * 1024)
#define CONFIG_EXEC_MAX_SNAPSHOT	(256 * 1024)

typedef struct {
	char	state[16];		/* succeeded / failed / deferred */
	char	apply_path[24];		/* frozen/enums-v1.json 取值 */
	int	restart_done;
	char	error_code[64];
	char	error_msg[256];

	char	*observed_json;		/* malloc，可为 NULL */
	char	observed_sha[65];
	char	*snapshot_json;		/* malloc，可为 NULL */
} config_exec_result_t;

void config_exec_result_init(config_exec_result_t *r);
void config_exec_result_free(config_exec_result_t *r);

/*
 * 执行任务（capture/probe/readback/push/restore）。
 * 过期、签名、白名单等前置校验由调用方完成。
 * 返回 0 表示已填充结果（成功或失败均通过 state/error_code 表达）；
 * 返回 -1 表示内存/内部错误。
 */
int config_exec_apply(const config_job_t *job, config_exec_result_t *out);

#endif /* XFRPC_LOADER_CONFIG_EXEC_H */
