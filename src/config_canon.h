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
#ifndef XFRPC_LOADER_CONFIG_CANON_H
#define XFRPC_LOADER_CONFIG_CANON_H

#include <stddef.h>

/* 保持白名单投影的包；其它包使用通用投影 */
#define CONFIG_MANAGED_PACKAGE	"wireless"

/*
 * 受管投影与 canonical JSON（Go encoding/json 兼容）。
 *
 * 输入 uci_show 为 `uci show wireless` 的原始文本（每行
 *   wireless.<section>='<type>'                       section 声明
 *   wireless.<section>.<option>='<value>'              option
 * 匿名 section（@wifi-iface[0]）不进入受管投影。
 *
 * 输出为紧凑 canonical JSON：键按 UTF-8 字节升序、无空格、Go 默认
 * HTML 转义（<>& 与 U+2028/U+2029）。server 的 Project/HashProjected
 * 对同一内容生成的字节必须与这里完全一致。
 */

/*
 * 生成受管投影 JSON（即回执 observed 的 wire 格式）：
 *   {section:{".type":..,".name":..,...}}
 * 仅保留白名单 section/option，剔除 .index，配置含密钥按明文输出。
 * 返回 0 成功，-1 失败（参数错误/缓冲区不足）。
 */
int config_managed_projection_json(const char *package, const char *uci_show,
				   char *out, size_t out_sz);

/*
 * 对受管投影计算 SHA-256：按 {"<package>":<projection_json>} 组装后哈希
 * （与 server configmgr.HashProjected 一致），输出小写 hex（>= 65 字节）。
 * 返回 0 成功，-1 失败。
 */
int config_hash_projected(const char *package, const char *projection_json,
			  char sha_hex[65]);

/*
 * 构造 capture 全量快照 JSON（uci_show 为 `uci show` 全部包）：
 *   {"meta":<meta_json>,"packages":{"<pkg>":{section:{...}}}}
 * section 保留全部 option（剔除 .index，配置含密钥按明文输出）。
 * meta_json 为 NULL/空时按 {} 处理。返回 0 成功，-1 失败。
 */
int config_build_snapshot_json(const char *meta_json, const char *uci_show,
			       char *out, size_t out_sz);

/* 受管 section 类型/option 白名单判断（wireless 专用，供执行器校验 plan） */
int config_section_type_managed(const char *type);
int config_option_managed(const char *type, const char *option);

#endif /* XFRPC_LOADER_CONFIG_CANON_H */
