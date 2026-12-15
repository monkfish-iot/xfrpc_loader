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
#ifndef XFRPC_LOADER_CONFIG_WORKER_H
#define XFRPC_LOADER_CONFIG_WORKER_H

typedef struct inst_t inst_t;

/*
 * 启动配置任务 worker（仅 config_manage_enabled 时真正创建线程）。
 * 返回 0 成功/未启用，-1 线程创建失败。
 */
int config_worker_start(inst_t *inst);

/*
 * 停止并 join worker。可重复调用；worker 内阻塞的 curl 会被
 * g_config_worker_stop 中断，通常在 1 秒内返回。
 */
void config_worker_stop(inst_t *inst);

#endif /* XFRPC_LOADER_CONFIG_WORKER_H */
