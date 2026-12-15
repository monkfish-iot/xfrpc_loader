/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Monkfish
 *
 * config_canon 与 server configmgr 的逐字节一致性测试。
 * 用法：./config_canon_test [vectors/hash-v1.json]
 */
#include "config_canon.h"

#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUF_SZ	(256 * 1024)

static int check_case(struct json_object *jc, int idx)
{
	struct json_object *jv;
	const char *name = "";
	const char *uci = "";
	const char *want = "";
	const char *want_sha = "";
	char *got = NULL;
	char sha[65];
	int ret = -1;

	(void)idx;

	if (json_object_object_get_ex(jc, "name", &jv))
		name = json_object_get_string(jv);
	if (json_object_object_get_ex(jc, "uci_show", &jv))
		uci = json_object_get_string(jv);
	if (json_object_object_get_ex(jc, "projected", &jv))
		want = json_object_get_string(jv);
	if (json_object_object_get_ex(jc, "sha256", &jv))
		want_sha = json_object_get_string(jv);

	got = malloc(BUF_SZ);
	if (!got) {
		fprintf(stderr, "OOM\n");
		return -1;
	}

	if (config_managed_projection_json("wireless", uci, got, BUF_SZ) < 0) {
		fprintf(stderr, "[FAIL] %s: projection returned error\n", name);
		goto out;
	}
	if (strcmp(got, want) != 0) {
		fprintf(stderr, "[FAIL] %s: projection mismatch\n  got:  %s\n  want: %s\n",
			name, got, want);
		goto out;
	}
	if (config_hash_projected("wireless", got, sha) < 0) {
		fprintf(stderr, "[FAIL] %s: hash error\n", name);
		goto out;
	}
	if (strcmp(sha, want_sha) != 0) {
		fprintf(stderr, "[FAIL] %s: sha mismatch\n  got:  %s\n  want: %s\n",
			name, sha, want_sha);
		goto out;
	}

	printf("[ OK ] %s\n", name);
	ret = 0;
out:
	free(got);
	return ret;
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "vectors/hash-v1.json";
	struct json_object *root, *cases, *jc;
	size_t i, n;
	int failed = 0;

	root = json_object_from_file(path);
	if (!root) {
		fprintf(stderr, "cannot load %s\n", path);
		return 2;
	}
	if (!json_object_object_get_ex(root, "cases", &cases) ||
	    !json_object_is_type(cases, json_type_array)) {
		fprintf(stderr, "invalid vectors\n");
		json_object_put(root);
		return 2;
	}

	n = json_object_array_length(cases);
	for (i = 0; i < n; i++) {
		jc = json_object_array_get_idx(cases, i);
		if (check_case(jc, (int)i) < 0)
			failed++;
	}

	json_object_put(root);
	if (failed) {
		fprintf(stderr, "%d case(s) failed\n", failed);
		return 1;
	}
	printf("all %zu case(s) passed\n", n);
	return 0;
}
