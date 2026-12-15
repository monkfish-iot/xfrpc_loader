/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Monkfish
 *
 * join/status 能力位与设备通道信封解析测试。
 * 用法：./protocol_caps_test
 */
#include "protocol.h"
#include "config_job.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int skey_verify_peer(const char *input, const char *sig_b64,
		     const char *chain_pem)
{
	(void)input;
	(void)sig_b64;
	(void)chain_pem;
	return -1;
}

static int failed;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "[FAIL] %s\n", msg); \
		failed++; \
	} \
} while (0)

int main(void)
{
	device_info_t dev;
	join_auth_t auth;
	system_status_t st;
	char *body;
	int code = 0;
	char msg[128];
	char *inner = NULL;

	memset(&dev, 0, sizeof(dev));
	memset(&auth, 0, sizeof(auth));
	memset(&st, 0, sizeof(st));
	snprintf(dev.device_id, sizeof(dev.device_id), "dev-1");
	snprintf(dev.pubkey, sizeof(dev.pubkey), "PUBKEY");

	body = protocol_build_join_request(&dev, &auth, 1);
	CHECK(body && strstr(body, "agent_version") &&
	      strstr(body, "xfrpc_loader") &&
	      strstr(body, "0.2.0"), "join agent_version");
	CHECK(body && strstr(body, "\"config_job_v1\"") &&
	      strstr(body, "\"uci_exec_v1\"") &&
	      strstr(body, "\"config_readback_v1\""), "join agent_caps");
	free(body);

	body = protocol_build_join_request(&dev, &auth, 0);
	CHECK(body && strstr(body, "agent_version") != NULL,
	      "join version without caps");
	CHECK(body && strstr(body, "agent_caps") == NULL,
	      "join no caps when disabled");
	free(body);

	body = protocol_build_status_request(&st, "sid", 1, NULL, 1);
	CHECK(body && strstr(body, "\"agent_caps\"") != NULL,
	      "status agent_caps");
	free(body);

	CHECK(config_agent_envelope_parse(
		"{\"error_code\":-1002,\"msg\":\"bad\",\"body\":{\"job_uid\":\"j1\"}}",
		&code, msg, sizeof(msg), &inner) == 0, "envelope parse");
	CHECK(code == -1002, "envelope code");
	CHECK(strcmp(msg, "bad") == 0, "envelope msg");
	CHECK(inner && strstr(inner, "job_uid"), "envelope body");
	free(inner);

	inner = (char *)1;
	code = 0;
	CHECK(config_agent_envelope_parse(
		"{\"error_code\":0,\"msg\":\"ok\"}", &code, msg, sizeof(msg),
		&inner) == 0, "envelope no body");
	CHECK(code == 0 && inner == NULL, "envelope body absent");

	if (failed) {
		fprintf(stderr, "%d check(s) failed\n", failed);
		return 1;
	}
	printf("protocol caps tests passed\n");
	return 0;
}
