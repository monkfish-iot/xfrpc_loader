/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Monkfish
 *
 * M3 实验室冒烟：真实 libcurl + mock server，验证
 * 204 / 200 job / 请求头 / result POST / 信封解析。
 * 用法：./mock_http_test [mock_agent_server.py]
 */
#include "http_client.h"
#include "config_job.h"

#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MOCK_PORT	18080
#define REPORT_PATH	"/tmp/m3_mock_report.json"

/* http_client.c / config_job.c 依赖的全局与 skey/time 桩 */
volatile sig_atomic_t g_terminate_requested = 0;
volatile sig_atomic_t g_config_worker_stop = 0;

int skey_gen_nonce(char *out, size_t out_sz)
{
	snprintf(out, out_sz, "%s", "nonce-test");
	return 0;
}

int skey_sign_data(const char *input, char *sig_b64, size_t sig_sz)
{
	(void)input;
	snprintf(sig_b64, sig_sz, "%s", "sig-test");
	return 0;
}

int skey_verify_peer(const char *input, const char *sig_b64,
		     const char *chain_pem)
{
	(void)input;
	(void)sig_b64;
	(void)chain_pem;
	return 0;
}

int time_sync_apply(const xfrpc_config_t *cfg, const time_info_t *ti)
{
	(void)cfg;
	(void)ti;
	return 0;
}

static int failed;
static config_job_t job;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "[FAIL] %s\n", msg); \
		failed++; \
	} \
} while (0)

static int port_ready(int port)
{
	struct sockaddr_in sa;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	int ok;

	if (fd < 0)
		return 0;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((unsigned short)port);
	inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
	ok = connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0;
	close(fd);
	return ok;
}

static char *read_file(const char *path)
{
	FILE *f = fopen(path, "r");
	char *buf;
	long n;

	if (!f)
		return NULL;
	fseek(f, 0, SEEK_END);
	n = ftell(f);
	fseek(f, 0, SEEK_SET);
	buf = malloc((size_t)n + 1);
	if (buf && fread(buf, 1, (size_t)n, f) == (size_t)n)
		buf[n] = 0;
	else {
		free(buf);
		buf = NULL;
	}
	fclose(f);
	return buf;
}

int main(int argc, char **argv)
{
	const char *script = argc > 1 ? argv[1] : "mock_agent_server.py";
	xfrpc_config_t cfg;
	session_info_t sess;
	pid_t pid;
	char *body = NULL;
	char *inner = NULL;
	char *resp = NULL;
	char *result;
	char *report;
	long http_code = 0;
	int code = 0;
	int i;

	unlink(REPORT_PATH);

	pid = fork();
	if (pid == 0) {
		execlp("python3", "python3", script,
		       "18080", REPORT_PATH, (char *)NULL);
		_exit(127);
	}
	if (pid < 0) {
		fprintf(stderr, "fork failed\n");
		return 2;
	}

	for (i = 0; i < 50 && !port_ready(MOCK_PORT); i++)
		usleep(100 * 1000);
	if (!port_ready(MOCK_PORT)) {
		fprintf(stderr, "mock server not ready\n");
		kill(pid, SIGTERM);
		waitpid(pid, NULL, 0);
		return 2;
	}

	memset(&cfg, 0, sizeof(cfg));
	snprintf(cfg.server_ip, sizeof(cfg.server_ip), "%s", "127.0.0.1");
	cfg.server_port = MOCK_PORT;
	cfg.protocol = PROTO_HTTP;
	cfg.join_timeout = 5;

	memset(&sess, 0, sizeof(sess));
	sess.valid = 1;
	snprintf(sess.session_id, sizeof(sess.session_id), "%s", "sid-1");

	/* 第 1 次：204 无任务 */
	CHECK(http_agent_poll(&cfg, &sess, "dev-1", 1, &http_code, &body, 5) == 0,
	      "poll #1 transport");
	CHECK(http_code == 204, "poll #1 -> 204");
	CHECK(body == NULL, "poll #1 no body");

	/* 第 2 次：200 返回 job */
	CHECK(http_agent_poll(&cfg, &sess, "dev-1", 1, &http_code, &body, 5) == 0,
	      "poll #2 transport");
	CHECK(http_code == 200, "poll #2 -> 200");
	CHECK(body && strstr(body, "job-mock-1"), "poll #2 job body");

	CHECK(config_agent_envelope_parse(body, &code, NULL, 0, &inner) == 0,
	      "envelope parse");
	CHECK(code == 0 && inner != NULL, "envelope ok");
	free(body);
	body = NULL;

	CHECK(config_job_parse(inner, &job) == 0, "job parse");
	CHECK(strcmp(job.job_uid, "job-mock-1") == 0, "job uid");
	free(inner);

	result = config_job_build_result_json(
		&job, "succeeded", "wireless", 0, NULL, "{}", NULL, "", 0,
		"", "", (long)time(NULL), "nonce-test", "sig-test");
	CHECK(result != NULL, "build result json");

	CHECK(http_agent_result(&cfg, &sess, "dev-1", "job-mock-1",
				result, &resp, 5) == 0, "result transport");
	free(result);

	code = -1;
	CHECK(resp && config_agent_envelope_parse(resp, &code, NULL, 0,
						  NULL) == 0, "result envelope");
	CHECK(code == 0, "result code 0");
	free(resp);

	report = read_file(REPORT_PATH);
	CHECK(report != NULL, "report exists");
	CHECK(report && strstr(report, "sig-test"), "report signature header");
	CHECK(report && strstr(report, "nonce-test"), "report nonce header");
	CHECK(report && strstr(report, "job-mock-1"), "report job uid");
	CHECK(report && strstr(report, "\"state\": \"succeeded\""),
	      "report state");
	free(report);

	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);

	if (failed) {
		fprintf(stderr, "%d check(s) failed\n", failed);
		return 1;
	}
	printf("mock http tests passed\n");
	return 0;
}
