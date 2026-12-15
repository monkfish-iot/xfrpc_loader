/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Monkfish
 *
 * config_job canonical/解析/过期测试。
 * 用法：./config_job_test
 */
#include "config_job.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* config_job.c 的验签路径需要该符号；本测试不验签，只提供桩。 */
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

static void test_canonical(void)
{
	char buf[1024];

	CHECK(config_job_canon_poll("dev-1", "sid-1", 1765000000, "nonce-1",
				    buf, sizeof(buf)) == 0 &&
	      strcmp(buf,
		     "config-job-poll-v1\ndev-1\nsid-1\n1765000000\nnonce-1") == 0,
	      "poll canonical");

	CHECK(config_job_canon_result("dev-1", "job-abc", "succeeded", 3,
				      "abc123", 1765000000, "nonce-2",
				      buf, sizeof(buf)) == 0 &&
	      strcmp(buf,
		     "config-job-result-v1\ndev-1\njob-abc\nsucceeded\n3\nabc123\n1765000000\nnonce-2") == 0,
	      "result canonical");

	/* 缺省 observed_sha256 用 "-" */
	CHECK(config_job_canon_result("dev-1", "job-abc", "failed", 0,
				      NULL, 1765000000, "n",
				      buf, sizeof(buf)) == 0 &&
	      strstr(buf, "\nfailed\n0\n-\n") != NULL,
	      "result canonical dash");

	{
		config_job_t job;

		memset(&job, 0, sizeof(job));
		snprintf(job.job_uid, sizeof(job.job_uid), "job-abc");
		snprintf(job.type, sizeof(job.type), "push");
		job.revision = 3;
		snprintf(job.package, sizeof(job.package), "wireless");
		job.whitelist_version = 1;
		snprintf(job.content_sha256, sizeof(job.content_sha256), "abc123");
		snprintf(job.expires_at, sizeof(job.expires_at),
			 "2026-12-09T10:10:00+08:00");

		CHECK(config_job_canon_server("dev-1", &job,
					      buf, sizeof(buf)) == 0 &&
		      strcmp(buf,
			     "config-job-v1\ndev-1\njob-abc\npush\n3\nwireless\n1\nabc123\n2026-12-09T10:10:00+08:00") == 0,
		      "server job canonical");
	}
}

static const char *sample_job =
	"{"
	"\"job_uid\":\"job-7f2c-abc\","
	"\"type\":\"push\","
	"\"revision\":3,"
	"\"package\":\"wireless\","
	"\"whitelist_version\":1,"
	"\"content_sha256\":\"9f2c000000000000000000000000000000000000000000000000000000000000\","
	"\"expires_at\":\"2026-12-09T10:10:00+08:00\","
	"\"server_signature\":\"c2ln\","
	"\"key_id\":\"server-auth-v1\","
	"\"restart\":\"reload\","
	"\"rollback_timeout\":30,"
	"\"plan\":{\"package\":\"wireless\",\"sections\":["
	"{\"name\":\"radio0\",\"type\":\"wifi-device\",\"set\":{\"channel\":\"11\"}},"
	"{\"name\":\"wifi_2g\",\"type\":\"wifi-iface\","
	"\"set\":{\"ssid\":\"Office\"},\"remove\":[\"ocv\"]}"
	"]}}";

static void test_parse(void)
{
	config_job_t job;

	CHECK(config_job_parse(sample_job, &job) == 0, "parse sample");
	CHECK(strcmp(job.job_uid, "job-7f2c-abc") == 0, "parse job_uid");
	CHECK(strcmp(job.type, "push") == 0, "parse type");
	CHECK(job.revision == 3, "parse revision");
	CHECK(strcmp(job.package, "wireless") == 0, "parse package");
	CHECK(job.whitelist_version == 1, "parse whitelist");
	CHECK(strcmp(job.expires_at, "2026-12-09T10:10:00+08:00") == 0,
	      "parse expires_at original");
	CHECK(strcmp(job.restart, "reload") == 0, "parse restart");
	CHECK(job.rollback_timeout == 30, "parse rollback");
	CHECK(job.section_count == 2, "parse section count");
	CHECK(strcmp(job.sections[0].name, "radio0") == 0, "parse section name");
	CHECK(strcmp(job.sections[0].type, "wifi-device") == 0, "parse type 0");
	CHECK(job.sections[0].set_count == 1 &&
	      strcmp(job.sections[0].set[0].key, "channel") == 0 &&
	      strcmp(job.sections[0].set[0].val, "11") == 0,
	      "parse set");
	CHECK(job.sections[1].remove_count == 1 &&
	      strcmp(job.sections[1].remove[0], "ocv") == 0, "parse remove");

	CHECK(config_job_parse("{}", &job) < 0, "parse empty rejected");
	CHECK(config_job_parse("not json", &job) < 0, "parse invalid rejected");

	/* 未知 section 字段必须拒绝 */
	CHECK(config_job_parse(
		"{\"job_uid\":\"job-1\",\"type\":\"probe\",\"revision\":0,"
		"\"package\":\"wireless\",\"whitelist_version\":1,"
		"\"expires_at\":\"2026-12-09T10:10:00Z\","
		"\"server_signature\":\"x\",\"key_id\":\"k\","
		"\"plan\":{\"sections\":[{\"name\":\"r\",\"type\":\"wifi-device\","
		"\"bogus\":1}]}}", &job) < 0, "unknown section field rejected");
}

static void test_time(void)
{
	long got, want;
	struct tm tm;
	config_job_t job;

	CHECK(config_job_parse_rfc3339("2026-12-09T10:10:00+08:00", &got) == 0,
	      "rfc3339 parse offset");
	memset(&tm, 0, sizeof(tm));
	tm.tm_year = 2026 - 1900;
	tm.tm_mon = 12 - 1;
	tm.tm_mday = 9;
	tm.tm_hour = 2;
	tm.tm_min = 10;
	tm.tm_sec = 0;
	want = (long)timegm(&tm);
	CHECK(got == want, "rfc3339 offset value");

	CHECK(config_job_parse_rfc3339("2026-12-09T10:10:00Z", &got) == 0 &&
	      got == want + 8 * 3600, "rfc3339 Z value");

	CHECK(config_job_parse_rfc3339("2026-12-09T10:10:00.123Z", &got) == 0,
	      "rfc3339 fractional");
	CHECK(config_job_parse_rfc3339("bad", &got) < 0, "rfc3339 invalid");

	memset(&job, 0, sizeof(job));
	snprintf(job.expires_at, sizeof(job.expires_at),
		 "2026-12-09T10:10:00+08:00");
	CHECK(config_job_expired(&job, want - 1) == 0, "not expired");
	CHECK(config_job_expired(&job, want) == 1, "expired at boundary");
	CHECK(config_job_expired(&job, want + 1) == 1, "expired after");
}

int main(void)
{
	test_canonical();
	test_parse();
	test_time();

	if (failed) {
		fprintf(stderr, "%d check(s) failed\n", failed);
		return 1;
	}
	printf("config_job tests passed\n");
	return 0;
}
