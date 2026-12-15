/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Monkfish
 *
 * config_exec + fake uci 场景测试。
 * 用法：在 xfrpc_loader/tests 目录下运行 ./config_exec_test
 */
#include "config_exec.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failed;
static char fake_dir[512];

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "[FAIL] %s\n", msg); \
		failed++; \
	} \
} while (0)

static const char *initial_cfg =
	"radio0=wifi-device\n"
	"radio0.band=2g\n"
	"radio0.channel=11\n"
	"radio0.htmode=HT20\n"
	"wifi_2g=wifi-iface\n"
	"wifi_2g.device=radio0\n"
	"wifi_2g.mode=ap\n"
	"wifi_2g.ssid=Office\n"
	"wifi_2g.encryption=psk2\n"
	"wifi_2g.key=supersecret\n";

static void write_text(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");

	if (!f) {
		fprintf(stderr, "cannot write %s\n", path);
		exit(2);
	}
	fputs(text, f);
	fclose(f);
}

static char *read_text(const char *path)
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

static int setup(void)
{
	char tmpl[] = "/tmp/xfexecXXXXXX";
	char *dir;
	char path[600];
	char newpath[1024];
	const char *oldpath;
	char cwd[400];

	unsetenv("UCI_TEST_STAGED");
	unsetenv("UCI_TEST_CONFIRM_FAIL");
	unsetenv("UCI_TEST_NO_APPLY");
	unsetenv("UCI_TEST_APPLY_FAIL");
	unsetenv("WIFI_TEST_FAIL");

	dir = mkdtemp(tmpl);
	if (!dir)
		return -1;
	setenv("UCI_CONFIG_DIR", dir, 1);
	snprintf(path, sizeof(path), "%s/wireless", dir);
	write_text(path, initial_cfg);

	if (!fake_dir[0]) {
		if (!getcwd(cwd, sizeof(cwd)))
			return -1;
		snprintf(fake_dir, sizeof(fake_dir), "%s/fake-uci", cwd);
	}
	oldpath = getenv("PATH");
	snprintf(newpath, sizeof(newpath), "%s:%s", fake_dir,
		 oldpath ? oldpath : "/usr/bin:/bin");
	setenv("PATH", newpath, 1);
	return 0;
}

static void mk_job(config_job_t *j, const char *type, const char *pkg)
{
	memset(j, 0, sizeof(*j));
	snprintf(j->job_uid, sizeof(j->job_uid), "job-test-0001");
	snprintf(j->type, sizeof(j->type), "%s", type);
	j->revision = 3;
	snprintf(j->package, sizeof(j->package), "%s", pkg);
	j->whitelist_version = 1;
	snprintf(j->expires_at, sizeof(j->expires_at),
		 "2099-01-01T00:00:00Z");
	snprintf(j->restart, sizeof(j->restart), "%s", "none");
	j->rollback_timeout = 30;
}

static config_job_section_t *add_section(config_job_t *j, const char *name,
					 const char *type)
{
	config_job_section_t *s = &j->sections[j->section_count++];

	memset(s, 0, sizeof(*s));
	snprintf(s->name, sizeof(s->name), "%s", name);
	snprintf(s->type, sizeof(s->type), "%s", type);
	return s;
}

static void add_set(config_job_section_t *s, const char *k, const char *v)
{
	snprintf(s->set[s->set_count].key,
		 sizeof(s->set[s->set_count].key), "%s", k);
	snprintf(s->set[s->set_count].val,
		 sizeof(s->set[s->set_count].val), "%s", v);
	s->set_count++;
}

static char *cfg_text(const char *file)
{
	char path[600];

	snprintf(path, sizeof(path), "%s/%s", getenv("UCI_CONFIG_DIR"), file);
	return read_text(path);
}

static void test_readback(void)
{
	config_job_t job;
	config_exec_result_t r;

	setup();
	mk_job(&job, "readback", "wireless");
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "readback exec");
	CHECK(strcmp(r.state, "succeeded") == 0, "readback succeeded");
	CHECK(r.observed_json &&
	      strstr(r.observed_json, "\"channel\":\"11\"") != NULL,
	      "readback channel");
	CHECK(r.observed_json &&
	      strstr(r.observed_json, "\"key\":\"******\"") != NULL,
	      "readback key masked");
	CHECK(strlen(r.observed_sha) == 64, "readback sha length");
	config_exec_result_free(&r);
}

static void test_capture(void)
{
	config_job_t job;
	config_exec_result_t r;

	setup();
	mk_job(&job, "capture", "wireless");
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "capture exec");
	CHECK(strcmp(r.state, "succeeded") == 0, "capture succeeded");
	CHECK(r.snapshot_json &&
	      strstr(r.snapshot_json, "\"packages\":{\"wireless\":") != NULL,
	      "capture snapshot packages");
	CHECK(r.snapshot_json &&
	      strstr(r.snapshot_json, "\"key\":\"******\"") != NULL,
	      "capture key masked");
	config_exec_result_free(&r);
}

static void fill_push(config_job_t *job)
{
	config_job_section_t *s;

	mk_job(job, "push", "wireless");
	s = add_section(job, "radio0", "wifi-device");
	add_set(s, "channel", "6");
	s = add_section(job, "wifi_2g", "wifi-iface");
	add_set(s, "ssid", "Office2");
}

static void test_push_success(void)
{
	config_job_t job;
	config_exec_result_t r;
	char *text;

	setup();
	fill_push(&job);
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "push exec");
	CHECK(strcmp(r.state, "succeeded") == 0, "push succeeded");
	CHECK(strcmp(r.apply_path, "apply+confirm") == 0, "push apply path");
	CHECK(r.restart_done == 0, "push restart_done");
	CHECK(r.observed_json && strstr(r.observed_json, "\"channel\":\"6\""),
	      "push observed channel");
	text = cfg_text("wireless");
	CHECK(text && strstr(text, "radio0.channel=6"), "push wrote channel");
	CHECK(text && strstr(text, "wifi_2g.ssid=Office2"), "push wrote ssid");
	free(text);
	config_exec_result_free(&r);
}

static void test_staged_conflict(void)
{
	config_job_t job;
	config_exec_result_t r;
	char *text;

	setup();
	setenv("UCI_TEST_STAGED", "1", 1);
	fill_push(&job);
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "staged exec");
	CHECK(strcmp(r.state, "failed") == 0, "staged failed");
	CHECK(strcmp(r.error_code, "UCI_STAGED_CONFLICT") == 0,
	      "staged error code");
	text = cfg_text("wireless");
	CHECK(text && strstr(text, "radio0.channel=11"), "staged untouched");
	free(text);
	config_exec_result_free(&r);
}

static void test_confirm_fail(void)
{
	config_job_t job;
	config_exec_result_t r;
	char *text;

	setup();
	setenv("UCI_TEST_CONFIRM_FAIL", "1", 1);
	fill_push(&job);
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "confirm fail exec");
	CHECK(strcmp(r.state, "failed") == 0, "confirm fail state");
	CHECK(strcmp(r.error_code, "UCI_CONFIRM_FAILED") == 0,
	      "confirm fail code");
	text = cfg_text("wireless");
	CHECK(text && strstr(text, "radio0.channel=11"),
	      "confirm fail reverted");
	free(text);
	config_exec_result_free(&r);
}

static void test_fallback(void)
{
	config_job_t job;
	config_exec_result_t r;
	char *text;

	setup();
	setenv("UCI_TEST_NO_APPLY", "1", 1);
	fill_push(&job);
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "fallback exec");
	CHECK(strcmp(r.state, "succeeded") == 0, "fallback succeeded");
	CHECK(strcmp(r.apply_path, "commit+reload") == 0, "fallback path");
	text = cfg_text("wireless");
	CHECK(text && strstr(text, "radio0.channel=6"), "fallback wrote");
	free(text);
	config_exec_result_free(&r);
}

static void test_restart_modes(void)
{
	config_job_t job;
	config_exec_result_t r;

	setup();
	fill_push(&job);
	snprintf(job.restart, sizeof(job.restart), "reload");
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "reload exec");
	CHECK(strcmp(r.state, "succeeded") == 0, "reload state");
	CHECK(r.restart_done == 1, "reload restart_done");
	config_exec_result_free(&r);

	setup();
	fill_push(&job);
	snprintf(job.restart, sizeof(job.restart), "reboot");
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "reboot exec");
	CHECK(strcmp(r.state, "deferred") == 0, "reboot deferred");
	CHECK(strcmp(r.apply_path, "deferred_reboot") == 0, "reboot path");
	CHECK(r.restart_done == 0, "reboot restart_done");
	config_exec_result_free(&r);
}

static void test_invalid_plan(void)
{
	config_job_t job;
	config_exec_result_t r;

	setup();
	mk_job(&job, "push", "wireless");
	add_section(&job, "radio0", "wifi-bogus");
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "invalid exec");
	CHECK(strcmp(r.state, "failed") == 0, "invalid state");
	CHECK(strcmp(r.error_code, "JOB_PAYLOAD_INVALID") == 0,
	      "invalid code");
	config_exec_result_free(&r);

}

/* 通用包：network.lan 改为 static，验证非 wireless 包可下发与回读。 */
static void test_generic_push(void)
{
	config_job_t job;
	config_job_section_t *s;
	config_exec_result_t r;
	char path[600];

	setup();
	snprintf(path, sizeof(path), "%s/network", getenv("UCI_CONFIG_DIR"));
	write_text(path, "lan=interface\nlan.proto=dhcp\n");

	mk_job(&job, "push", "network");
	s = add_section(&job, "lan", "interface");
	add_set(s, "proto", "static");
	config_exec_result_init(&r);
	CHECK(config_exec_apply(&job, &r) == 0, "generic exec");
	CHECK(strcmp(r.state, "succeeded") == 0, "generic succeeded");
	CHECK(r.observed_json &&
	      strstr(r.observed_json, "\"proto\":\"static\"") != NULL,
	      "generic observed proto");
	config_exec_result_free(&r);
}

int main(void)
{
	test_readback();
	test_capture();
	test_push_success();
	test_staged_conflict();
	test_confirm_fail();
	test_fallback();
	test_restart_modes();
	test_invalid_plan();
	test_generic_push();

	if (failed) {
		fprintf(stderr, "%d check(s) failed\n", failed);
		return 1;
	}
	printf("config_exec tests passed\n");
	return 0;
}
