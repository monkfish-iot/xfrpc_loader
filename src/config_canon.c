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
#include "config_canon.h"
#include "protocol.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * 受管白名单必须与 server configmgr/enums.go 以及
 * design/config-management/frozen/managed-whitelist-v1.json 保持一致。
 */
static const char *const wifi_device_options[] = {
	"band", "channel", "htmode", "country", "txpower", "disabled", NULL
};

static const char *const wifi_iface_options[] = {
	"device", "mode", "ssid", "encryption", "key", "network",
	"hidden", "isolate", "disabled", "macfilter", "maclist",
	"maxsta", "ocv", NULL
};

static int str_in_list(const char *s, const char *const *list)
{
	for (; *list; list++) {
		if (strcmp(s, *list) == 0)
			return 1;
	}
	return 0;
}

int config_section_type_managed(const char *type)
{
	return type && (strcmp(type, "wifi-device") == 0 ||
			strcmp(type, "wifi-iface") == 0);
}

int config_option_managed(const char *type, const char *option)
{
	if (!type || !option)
		return 0;
	if (strcmp(type, "wifi-device") == 0)
		return str_in_list(option, wifi_device_options);
	if (strcmp(type, "wifi-iface") == 0)
		return str_in_list(option, wifi_iface_options);
	return 0;
}

/* ---- `uci show` 解析模型 ---- */

struct canon_kv {
	char	*key;
	char	*val;
};

struct canon_section {
	char			*pkg;
	char			*name;
	char			*type;
	struct canon_kv		*opts;
	size_t			nopts;
	size_t			cap;
};

struct canon_doc {
	struct canon_section	*secs;
	size_t			nsecs;
	size_t			cap;
};

static char *xstrdup(const char *s)
{
	size_t n = strlen(s ? s : "") + 1;
	char *p = malloc(n);

	if (!p)
		return NULL;
	memcpy(p, s ? s : "", n);
	return p;
}

static void doc_free(struct canon_doc *doc)
{
	size_t i, j;

	for (i = 0; i < doc->nsecs; i++) {
		for (j = 0; j < doc->secs[i].nopts; j++) {
			free(doc->secs[i].opts[j].key);
			free(doc->secs[i].opts[j].val);
		}
		free(doc->secs[i].opts);
		free(doc->secs[i].pkg);
		free(doc->secs[i].name);
		free(doc->secs[i].type);
	}
	free(doc->secs);
	memset(doc, 0, sizeof(*doc));
}

static struct canon_section *doc_find(struct canon_doc *doc, const char *name)
{
	size_t i;

	for (i = 0; i < doc->nsecs; i++) {
		if (strcmp(doc->secs[i].name, name) == 0)
			return &doc->secs[i];
	}
	return NULL;
}

static struct canon_section *doc_get(struct canon_doc *doc, const char *pkg,
				     const char *name)
{
	struct canon_section *sec = doc_find(doc, name);

	if (sec)
		return sec;

	if (doc->nsecs == doc->cap) {
		size_t cap = doc->cap ? doc->cap * 2 : 8;
		struct canon_section *tmp =
			realloc(doc->secs, cap * sizeof(*tmp));

		if (!tmp)
			return NULL;
		doc->secs = tmp;
		doc->cap = cap;
	}

	sec = &doc->secs[doc->nsecs];
	memset(sec, 0, sizeof(*sec));
	sec->pkg = xstrdup(pkg);
	sec->name = xstrdup(name);
	if (!sec->pkg || !sec->name)
		return NULL;
	doc->nsecs++;
	return sec;
}

static int section_add_opt(struct canon_section *sec, const char *key,
			   const char *val)
{
	size_t i;

	for (i = 0; i < sec->nopts; i++) {
		if (strcmp(sec->opts[i].key, key) == 0) {
			char *nv = xstrdup(val);

			if (!nv)
				return -1;
			free(sec->opts[i].val);
			sec->opts[i].val = nv;
			return 0;
		}
	}

	if (sec->nopts == sec->cap) {
		size_t cap = sec->cap ? sec->cap * 2 : 8;
		struct canon_kv *tmp = realloc(sec->opts, cap * sizeof(*tmp));

		if (!tmp)
			return -1;
		sec->opts = tmp;
		sec->cap = cap;
	}

	sec->opts[sec->nopts].key = xstrdup(key);
	sec->opts[sec->nopts].val = xstrdup(val);
	if (!sec->opts[sec->nopts].key || !sec->opts[sec->nopts].val)
		return -1;
	sec->nopts++;
	return 0;
}

/*
 * uci show 的字符串使用单引号包裹，内部单引号写作 '\''。
 * 返回 malloc 分配的字符串。
 */
static char *uci_unquote(const char *in)
{
	size_t n = strlen(in);
	char *out;
	size_t i, j;

	if (n >= 2 && in[0] == '\'' && in[n - 1] == '\'') {
		out = malloc(n);	/* 内层长度一定小于 n */
		if (!out)
			return NULL;
		j = 0;
		for (i = 1; i + 1 < n; ) {
			if (in[i] == '\'' && i + 3 < n &&
			    in[i + 1] == '\\' && in[i + 2] == '\'' &&
			    in[i + 3] == '\'') {
				out[j++] = '\'';
				i += 4;
			} else {
				out[j++] = in[i++];
			}
		}
		out[j] = 0;
		return out;
	}
	return xstrdup(in);
}

static char *trim_inplace(char *s)
{
	char *end;

	while (*s == ' ' || *s == '\t')
		s++;
	end = s + strlen(s);
	while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
			   end[-1] == '\r' || end[-1] == '\n'))
		*--end = 0;
	return s;
}

/*
 * 逐行解析 `uci show <package>`：
 *   <pkg>.<section>=<type>
 *   <pkg>.<section>.<option>=<value>
 */
static int doc_parse_show(struct canon_doc *doc, const char *text)
{
	char *copy = xstrdup(text ? text : "");
	char *line, *next;

	if (!copy)
		return -1;

	for (line = copy; line && *line; line = next) {
		char *eq, *lhs, *rhs, *dot, *pkg, *rest, *dot2;
		struct canon_section *sec;

		next = strchr(line, '\n');
		if (next)
			*next++ = 0;

		line = trim_inplace(line);
		if (!*line)
			continue;

		eq = strchr(line, '=');
		if (!eq)
			continue;
		*eq = 0;

		lhs = trim_inplace(line);
		rhs = uci_unquote(trim_inplace(eq + 1));
		if (!rhs)
			goto fail;

		dot = strchr(lhs, '.');
		if (!dot) {
			free(rhs);
			continue;
		}
		*dot = 0;
		pkg = trim_inplace(lhs);
		if (!*pkg) {
			free(rhs);
			continue;
		}
		rest = dot + 1;
		dot2 = strchr(rest, '.');

		if (!dot2) {
			sec = doc_get(doc, pkg, rest);
			if (!sec) {
				free(rhs);
				goto fail;
			}
			free(sec->type);
			sec->type = rhs;
		} else {
			*dot2 = 0;
			sec = doc_get(doc, pkg, rest);
			if (!sec) {
				free(rhs);
				goto fail;
			}
			if (section_add_opt(sec, dot2 + 1, rhs) < 0) {
				free(rhs);
				goto fail;
			}
			free(rhs);
		}
	}

	free(copy);
	return 0;

fail:
	free(copy);
	doc_free(doc);
	return -1;
}

/* ---- canonical JSON 输出（复刻 Go encoding/json） ---- */

struct jw {
	char	*buf;
	size_t	cap;
	size_t	len;
	int	err;
};

static void jw_raw(struct jw *w, const char *s, size_t n)
{
	if (w->err)
		return;
	if (w->len + n + 1 > w->cap) {
		w->err = 1;
		return;
	}
	memcpy(w->buf + w->len, s, n);
	w->len += n;
	w->buf[w->len] = 0;
}

static void jw_lit(struct jw *w, const char *s)
{
	jw_raw(w, s, strlen(s));
}

static void jw_ch(struct jw *w, char c)
{
	jw_raw(w, &c, 1);
}

/* Go encoding/json 默认（escapeHTML=true）的字符串转义 */
static void jw_str(struct jw *w, const char *s)
{
	static const char hex[] = "0123456789abcdef";
	const unsigned char *p = (const unsigned char *)(s ? s : "");

	jw_ch(w, '"');
	while (*p) {
		unsigned char c = *p;

		switch (c) {
		case '"':	jw_lit(w, "\\\""); p++; continue;
		case '\\':	jw_lit(w, "\\\\"); p++; continue;
		case '\n':	jw_lit(w, "\\n");  p++; continue;
		case '\r':	jw_lit(w, "\\r");  p++; continue;
		case '\t':	jw_lit(w, "\\t");  p++; continue;
		case '<':	jw_lit(w, "\\u003c"); p++; continue;
		case '>':	jw_lit(w, "\\u003e"); p++; continue;
		case '&':	jw_lit(w, "\\u0026"); p++; continue;
		default:
			break;
		}

		if (c < 0x20) {
			char esc[6] = { '\\', 'u', '0', '0',
					hex[(c >> 4) & 0xF], hex[c & 0xF] };

			jw_raw(w, esc, sizeof(esc));
			p++;
			continue;
		}

		/* U+2028 / U+2029 在 Go 中始终转义 */
		if (c == 0xE2 && p[1] == 0x80 &&
		    (p[2] == 0xA8 || p[2] == 0xA9)) {
			jw_lit(w, p[2] == 0xA8 ? "\\u2028" : "\\u2029");
			p += 3;
			continue;
		}

		jw_ch(w, (char)c);
		p++;
	}
	jw_ch(w, '"');
}

static int kv_cmp(const void *a, const void *b)
{
	const struct canon_kv *const *ka = a;
	const struct canon_kv *const *kb = b;

	return strcmp((*ka)->key, (*kb)->key);
}

static int sec_cmp(const void *a, const void *b)
{
	const struct canon_section *sa = a;
	const struct canon_section *sb = b;

	return strcmp(sa->name, sb->name);
}

static int pkg_cmp(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

static int opt_selected(const char *type, const char *key)
{
	return config_option_managed(type, key);
}

/*
 * 输出指定包的投影内容（不含外层 pkg）。
 * wireless 保持白名单投影；其它包为通用投影（全部 section/option）。
 */
static void emit_sections_projected(struct jw *w, struct canon_doc *doc,
				    const char *package, int generic)
{
	size_t i;
	int first_sec = 1;

	jw_ch(w, '{');
	for (i = 0; i < doc->nsecs; i++) {
		struct canon_section *sec = &doc->secs[i];
		struct canon_kv **sel = NULL;
		size_t nsel = 0, j;

		if (strcmp(sec->pkg, package) != 0)
			continue;
		if (!sec->name[0])
			continue;
		if (!generic) {
			if (sec->name[0] == '@')
				continue;
			if (!config_section_type_managed(sec->type))
				continue;
		}

		if (sec->nopts) {
			sel = malloc(sec->nopts * sizeof(*sel));
			if (!sel) {
				w->err = 1;
				return;
			}
			for (j = 0; j < sec->nopts; j++) {
				const char *key = sec->opts[j].key;

				if (strcmp(key, ".index") == 0)
					continue;
				if (strcmp(key, ".type") == 0 ||
				    strcmp(key, ".name") == 0)
					continue;
				if (!generic && !opt_selected(sec->type, key))
					continue;
				sel[nsel++] = &sec->opts[j];
			}
			if (nsel > 1)
				qsort(sel, nsel, sizeof(*sel), kv_cmp);
		}

		if (!first_sec)
			jw_ch(w, ',');
		first_sec = 0;

		jw_str(w, sec->name);
		jw_ch(w, ':');
		jw_ch(w, '{');
		jw_str(w, ".name");
		jw_ch(w, ':');
		jw_str(w, sec->name);
		jw_ch(w, ',');
		jw_str(w, ".type");
		jw_ch(w, ':');
		jw_str(w, sec->type ? sec->type : "");
		for (j = 0; j < nsel; j++) {
			jw_ch(w, ',');
			jw_str(w, sel[j]->key);
			jw_ch(w, ':');
			jw_str(w, sel[j]->val);
		}
		jw_ch(w, '}');
		free(sel);
	}
	jw_ch(w, '}');
}

/* 输出快照中指定包的内容：全部 section/option（明文保存） */
static void emit_sections_snapshot(struct jw *w, struct canon_doc *doc,
				   const char *package)
{
	size_t i;
	int first_sec = 1;

	jw_ch(w, '{');
	for (i = 0; i < doc->nsecs; i++) {
		struct canon_section *sec = &doc->secs[i];
		struct canon_kv **sel = NULL;
		size_t nsel = 0, j;

		if (strcmp(sec->pkg, package) != 0 || !sec->name[0])
			continue;

		if (sec->nopts) {
			sel = malloc(sec->nopts * sizeof(*sel));
			if (!sel) {
				w->err = 1;
				return;
			}
			for (j = 0; j < sec->nopts; j++) {
				if (strcmp(sec->opts[j].key, ".index") == 0)
					continue;
				if (strcmp(sec->opts[j].key, ".type") == 0 ||
				    strcmp(sec->opts[j].key, ".name") == 0)
					continue;
				sel[nsel++] = &sec->opts[j];
			}
			if (nsel > 1)
				qsort(sel, nsel, sizeof(*sel), kv_cmp);
		}

		if (!first_sec)
			jw_ch(w, ',');
		first_sec = 0;

		jw_str(w, sec->name);
		jw_ch(w, ':');
		jw_ch(w, '{');
		jw_str(w, ".name");
		jw_ch(w, ':');
		jw_str(w, sec->name);
		jw_ch(w, ',');
		jw_str(w, ".type");
		jw_ch(w, ':');
		jw_str(w, sec->type ? sec->type : "");
		for (j = 0; j < nsel; j++) {
			jw_ch(w, ',');
			jw_str(w, sel[j]->key);
			jw_ch(w, ':');
			jw_str(w, sel[j]->val);
		}
		jw_ch(w, '}');
		free(sel);
	}
	jw_ch(w, '}');
}

int config_managed_projection_json(const char *package, const char *uci_show,
				   char *out, size_t out_sz)
{
	struct canon_doc doc;
	struct jw w;

	if (!package || !out || out_sz == 0)
		return -1;

	memset(&doc, 0, sizeof(doc));
	w.buf = out;
	w.cap = out_sz;
	w.len = 0;
	w.err = 0;
	out[0] = 0;

	if (doc_parse_show(&doc, uci_show) < 0)
		return -1;

	if (doc.nsecs > 1)
		qsort(doc.secs, doc.nsecs, sizeof(*doc.secs), sec_cmp);

	emit_sections_projected(&w, &doc, package,
				strcmp(package, CONFIG_MANAGED_PACKAGE) != 0);

	doc_free(&doc);
	return w.err ? -1 : 0;
}

int config_hash_projected(const char *package, const char *projection_json,
			  char sha_hex[65])
{
	char *wrapped;
	size_t n;
	int ret;

	if (!package || !projection_json || !sha_hex)
		return -1;

	/* 与 server HashProjected 一致：{"<pkg>":<content>} */
	n = strlen(package) + strlen(projection_json) + 8;
	wrapped = malloc(n);
	if (!wrapped)
		return -1;
	snprintf(wrapped, n, "{\"%s\":%s}", package, projection_json);

	ret = protocol_sha256_hex(wrapped, sha_hex);
	free(wrapped);
	return ret;
}

int config_build_snapshot_json(const char *meta_json, const char *uci_show,
			       char *out, size_t out_sz)
{
	struct canon_doc doc;
	struct jw w;

	if (!out || out_sz == 0)
		return -1;

	memset(&doc, 0, sizeof(doc));
	w.buf = out;
	w.cap = out_sz;
	w.len = 0;
	w.err = 0;
	out[0] = 0;

	if (doc_parse_show(&doc, uci_show) < 0)
		return -1;

	if (doc.nsecs > 1)
		qsort(doc.secs, doc.nsecs, sizeof(*doc.secs), sec_cmp);

	jw_lit(&w, "{\"meta\":");
	if (meta_json && meta_json[0])
		jw_lit(&w, meta_json);
	else
		jw_lit(&w, "{}");
	jw_lit(&w, ",\"packages\":{");

	/* 按包名分组输出；包名去重后排序，保证与 server 侧 canonical 一致。 */
	if (doc.nsecs) {
		char **pkgs = malloc(doc.nsecs * sizeof(*pkgs));
		size_t npkg = 0, i;

		if (!pkgs) {
			doc_free(&doc);
			return -1;
		}
		for (i = 0; i < doc.nsecs; i++) {
			size_t k;
			int seen = 0;

			for (k = 0; k < npkg; k++) {
				if (strcmp(pkgs[k], doc.secs[i].pkg) == 0) {
					seen = 1;
					break;
				}
			}
			if (!seen)
				pkgs[npkg++] = doc.secs[i].pkg;
		}
		if (npkg > 1)
			qsort(pkgs, npkg, sizeof(*pkgs), pkg_cmp);
		for (i = 0; i < npkg; i++) {
			if (i)
				jw_ch(&w, ',');
			jw_str(&w, pkgs[i]);
			jw_ch(&w, ':');
			emit_sections_snapshot(&w, &doc, pkgs[i]);
		}
		free(pkgs);
	}
	jw_lit(&w, "}}");

	doc_free(&doc);
	return w.err ? -1 : 0;
}
