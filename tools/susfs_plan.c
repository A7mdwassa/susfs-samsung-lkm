// SPDX-License-Identifier: GPL-2.0-only
// susfs_plan.c -- turn an archive revision into device operations, then apply, verify and recover
// them.
//
// The panel edits one JSON document (the archive) and asks for a plan.  A plan is the diff between
// the revision that is on the device and the revision the user just saved: one item per rule that
// has to be created, changed or removed, plus one per switch that has to be flipped.  Applying a
// plan writes to the SUSFS control nodes, and every item carries a probe that says whether the
// kernel now reports the state we asked for -- a write returning success only means the kernel
// accepted the command, not that the effect is visible.
//
// This is a separate binary instead of more shell in bin/susfs-ctl because the plan has to parse
// two JSON documents, compare them by rule identity and rewrite its own state after every item.
// Doing that with sed and grep would be a parser that happens to work on today's documents.
//
// Layout (under $SUSFS_STATE, default /data/adb/susfs-samsung-lkm):
//   operations/<planId>/plan.json     the plan, rewritten after every item transition
//   operations/<planId>/journal       append-only: "<unix-ms> <event> <itemId> [detail]"
//   operations/<planId>/report.json   the last report produced by apply/verify/retry/recover
//
// A crash between the write and the journal entry is what the journal exists for: an item whose
// last event is "begin" is in an unknown state, and `recover-plan` resolves it by running the item's
// probe and, when the effect is absent, its inverse.
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_STATE "/data/adb/susfs-samsung-lkm"
#define DEFAULT_CMD "/data/adb/modules/susfs_samsung_lkm/bin/susfs-cmd"
#define DEFAULT_PROC "/proc"
#define MAX_ITEMS 256
#define MAX_TEXT 8192
#define JOURNAL_LINE 512

/* --------------------------------------------------------------------------------------------- */
/* SHA-256, used for revisions, plan ids and item ids.                                            */
/* --------------------------------------------------------------------------------------------- */

struct sha256 {
	uint32_t h[8];
	uint64_t bits;
	unsigned char block[64];
	size_t used;
};

static const uint32_t sha256_k[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static uint32_t ror32(uint32_t value, unsigned bits)
{
	return (value >> bits) | (value << (32 - bits));
}

static void sha256_block(struct sha256 *ctx, const unsigned char *block)
{
	uint32_t w[64], a, b, c, d, e, f, g, h;
	unsigned i;

	for (i = 0; i < 16; i++)
		w[i] = (uint32_t)block[i * 4] << 24 | (uint32_t)block[i * 4 + 1] << 16 |
		       (uint32_t)block[i * 4 + 2] << 8 | block[i * 4 + 3];
	for (; i < 64; i++) {
		uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);

		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
	e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
	for (i = 0; i < 64; i++) {
		uint32_t s1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = h + s1 + ch + sha256_k[i] + w[i];
		uint32_t s0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = s0 + maj;

		h = g, g = f, f = e, e = d + t1;
		d = c, c = b, b = a, a = t1 + t2;
	}
	ctx->h[0] += a, ctx->h[1] += b, ctx->h[2] += c, ctx->h[3] += d;
	ctx->h[4] += e, ctx->h[5] += f, ctx->h[6] += g, ctx->h[7] += h;
}

static void sha256_init(struct sha256 *ctx)
{
	static const uint32_t init[8] = {
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	};

	memcpy(ctx->h, init, sizeof(init));
	ctx->bits = 0;
	ctx->used = 0;
}

static void sha256_update(struct sha256 *ctx, const void *data, size_t len)
{
	const unsigned char *p = data;

	while (len) {
		size_t take = 64 - ctx->used;

		if (take > len)
			take = len;
		memcpy(ctx->block + ctx->used, p, take);
		ctx->used += take, p += take, len -= take, ctx->bits += (uint64_t)take * 8;
		if (ctx->used == 64) {
			sha256_block(ctx, ctx->block);
			ctx->used = 0;
		}
	}
}

static void sha256_hex(struct sha256 *ctx, char out[65])
{
	unsigned char pad[72];
	size_t padlen;
	uint64_t bits = ctx->bits;	/* the length word is the message length, not the padded one */
	unsigned i;

	padlen = ctx->used < 56 ? 56 - ctx->used : 120 - ctx->used;
	memset(pad, 0, sizeof(pad));
	pad[0] = 0x80;
	sha256_update(ctx, pad, padlen);
	for (i = 0; i < 8; i++)
		pad[i] = (unsigned char)(bits >> (56 - i * 8));
	sha256_update(ctx, pad, 8);
	for (i = 0; i < 8; i++)
		snprintf(out + i * 8, 9, "%08x", ctx->h[i]);
	out[64] = '\0';
}

static void sha256_buf(const void *data, size_t len, char out[65])
{
	struct sha256 ctx;

	sha256_init(&ctx);
	sha256_update(&ctx, data, len);
	sha256_hex(&ctx, out);
}

/* --------------------------------------------------------------------------------------------- */
/* JSON.  The documents this program reads are written by our own panel, but they are also the     */
/* user's archive file, so the parser is strict (no trailing garbage, bounded depth) and never     */
/* trusts a field to have the right type.  A short-lived process leaking its parse tree is fine;   */
/* every allocation below lives until exit.                                                        */
/* --------------------------------------------------------------------------------------------- */

enum jtype { J_NULL, J_FALSE, J_TRUE, J_NUM, J_STR, J_ARR, J_OBJ };

struct jval {
	enum jtype type;
	double num;
	char *str;
	char **keys;
	struct jval **items;
	size_t n;
};

struct jparser {
	const char *p;
	const char *end;
	int depth;
	char err[160];
};

static void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));

/* The verb the caller asked for, echoed in every response and in validation failures. */
static const char *g_request = "plan";

static void *xmalloc(size_t size)
{
	void *p = malloc(size);

	if (!p)
		die("out of memory");
	return p;
}

static char *xstrdup(const char *s)
{
	size_t n = strlen(s) + 1;
	char *copy = xmalloc(n);

	memcpy(copy, s, n);
	return copy;
}

static char *xasprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static char *xasprintf(const char *fmt, ...)
{
	va_list ap;
	char *buf;
	int len;

	va_start(ap, fmt);
	len = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	if (len < 0)
		die("formatting failed");
	buf = xmalloc((size_t)len + 1);
	va_start(ap, fmt);
	vsnprintf(buf, (size_t)len + 1, fmt, ap);
	va_end(ap);
	return buf;
}

/* A validation failure has to reach the panel as an error envelope, not as a stack trace on stderr:
 * the panel only reads stdout, and "the document said something impossible" is a document error it
 * can show next to the editor.
 */
static void die(const char *fmt, ...)
{
	va_list ap;
	char detail[512];
	char escaped[1024];
	size_t i, w = 0;

	va_start(ap, fmt);
	vsnprintf(detail, sizeof(detail), fmt, ap);
	va_end(ap);
	for (i = 0; detail[i] && w + 7 < sizeof(escaped); i++) {
		unsigned char ch = (unsigned char)detail[i];

		if (ch == '"' || ch == '\\') {
			escaped[w++] = '\\';
			escaped[w++] = (char)ch;
		} else if (ch < 0x20) {
			w += (size_t)snprintf(escaped + w, sizeof(escaped) - w, "\\u%04x", ch);
		} else {
			escaped[w++] = (char)ch;
		}
	}
	escaped[w] = '\0';
	printf("{\"requestId\":\"%s\",\"ok\":false,\"protocol\":1,\"error\":"
	       "{\"code\":\"DOCUMENT_INVALID\",\"retryable\":false,\"detail\":\"%s\"}}\n",
	       g_request ? g_request : "plan", escaped);
	fflush(stdout);
	exit(0);
}

static struct jval *jnew(enum jtype type)
{
	struct jval *v = xmalloc(sizeof(*v));

	memset(v, 0, sizeof(*v));
	v->type = type;
	return v;
}

static void jfail(struct jparser *ps, const char *what)
{
	if (!ps->err[0])
		snprintf(ps->err, sizeof(ps->err), "%s at offset %ld", what, (long)(ps->p - (ps->end - 0)));
}

static void jskip_ws(struct jparser *ps)
{
	while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r'))
		ps->p++;
}

static int hex_digit(char ch)
{
	if (ch >= '0' && ch <= '9')
		return ch - '0';
	if (ch >= 'a' && ch <= 'f')
		return ch - 'a' + 10;
	if (ch >= 'A' && ch <= 'F')
		return ch - 'A' + 10;
	return -1;
}

/* \uXXXX -> UTF-8.  Surrogate pairs are not merged: a lone surrogate becomes U+FFFD rather than
 * invalid UTF-8 in the plan file.  Paths on a phone never contain one.
 */
static size_t utf8_encode(unsigned cp, char *out)
{
	if (cp < 0x80) {
		out[0] = (char)cp;
		return 1;
	}
	if (cp < 0x800) {
		out[0] = (char)(0xc0 | (cp >> 6));
		out[1] = (char)(0x80 | (cp & 0x3f));
		return 2;
	}
	if (cp >= 0xd800 && cp <= 0xdfff)
		cp = 0xfffd;
	out[0] = (char)(0xe0 | (cp >> 12));
	out[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
	out[2] = (char)(0x80 | (cp & 0x3f));
	return 3;
}

static char *jparse_string(struct jparser *ps)
{
	char *out, *w;
	const char *p = ps->p;

	if (p >= ps->end || *p != '"') {
		jfail(ps, "expected a string");
		return NULL;
	}
	p++;
	/* The decoded string is never longer than the encoded one. */
	out = w = xmalloc((size_t)(ps->end - p) + 1);
	while (true) {
		unsigned char ch;

		if (p >= ps->end) {
			jfail(ps, "unterminated string");
			free(out);
			return NULL;
		}
		ch = (unsigned char)*p++;
		if (ch == '"')
			break;
		if (ch < 0x20) {
			jfail(ps, "control character in string");
			free(out);
			return NULL;
		}
		if (ch != '\\') {
			*w++ = (char)ch;
			continue;
		}
		if (p >= ps->end) {
			jfail(ps, "unterminated escape");
			free(out);
			return NULL;
		}
		ch = (unsigned char)*p++;
		switch (ch) {
		case '"': *w++ = '"'; break;
		case '\\': *w++ = '\\'; break;
		case '/': *w++ = '/'; break;
		case 'b': *w++ = '\b'; break;
		case 'f': *w++ = '\f'; break;
		case 'n': *w++ = '\n'; break;
		case 'r': *w++ = '\r'; break;
		case 't': *w++ = '\t'; break;
		case 'u': {
			unsigned cp = 0;
			int i;

			if (ps->end - p < 4) {
				jfail(ps, "truncated \\u escape");
				free(out);
				return NULL;
			}
			for (i = 0; i < 4; i++) {
				int digit = hex_digit(p[i]);

				if (digit < 0) {
					jfail(ps, "bad \\u escape");
					free(out);
					return NULL;
				}
				cp = (cp << 4) | (unsigned)digit;
			}
			p += 4;
			w += utf8_encode(cp, w);
			break;
		}
		default:
			jfail(ps, "unknown escape");
			free(out);
			return NULL;
		}
	}
	*w = '\0';
	ps->p = p;
	return out;
}

static struct jval *jparse_value(struct jparser *ps);

static struct jval *jparse_object(struct jparser *ps)
{
	struct jval *v = jnew(J_OBJ);
	struct jval **items = NULL;
	char **keys = NULL;
	size_t n = 0, cap = 0;

	ps->p++;	/* '{' */
	jskip_ws(ps);
	if (ps->p < ps->end && *ps->p == '}') {
		ps->p++;
		return v;
	}
	while (true) {
		char *key;
		struct jval *item;

		jskip_ws(ps);
		key = jparse_string(ps);
		if (!key)
			return NULL;
		jskip_ws(ps);
		if (ps->p >= ps->end || *ps->p != ':') {
			jfail(ps, "expected ':'");
			return NULL;
		}
		ps->p++;
		jskip_ws(ps);
		item = jparse_value(ps);
		if (!item)
			return NULL;
		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			keys = realloc(keys, cap * sizeof(*keys));
			items = realloc(items, cap * sizeof(*items));
			if (!keys || !items)
				die("out of memory");
		}
		keys[n] = key;
		items[n] = item;
		n++;
		jskip_ws(ps);
		if (ps->p < ps->end && *ps->p == ',') {
			ps->p++;
			continue;
		}
		if (ps->p < ps->end && *ps->p == '}') {
			ps->p++;
			break;
		}
		jfail(ps, "expected ',' or '}'");
		return NULL;
	}
	v->keys = keys;
	v->items = items;
	v->n = n;
	return v;
}

static struct jval *jparse_array(struct jparser *ps)
{
	struct jval *v = jnew(J_ARR);
	struct jval **items = NULL;
	size_t n = 0, cap = 0;

	ps->p++;	/* '[' */
	jskip_ws(ps);
	if (ps->p < ps->end && *ps->p == ']') {
		ps->p++;
		return v;
	}
	while (true) {
		struct jval *item;

		jskip_ws(ps);
		item = jparse_value(ps);
		if (!item)
			return NULL;
		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			items = realloc(items, cap * sizeof(*items));
			if (!items)
				die("out of memory");
		}
		items[n++] = item;
		jskip_ws(ps);
		if (ps->p < ps->end && *ps->p == ',') {
			ps->p++;
			continue;
		}
		if (ps->p < ps->end && *ps->p == ']') {
			ps->p++;
			break;
		}
		jfail(ps, "expected ',' or ']'");
		return NULL;
	}
	v->items = items;
	v->n = n;
	return v;
}

static struct jval *jparse_value(struct jparser *ps)
{
	struct jval *v;

	if (++ps->depth > 64) {
		jfail(ps, "document nested too deep");
		return NULL;
	}
	jskip_ws(ps);
	if (ps->p >= ps->end) {
		jfail(ps, "unexpected end of document");
		return NULL;
	}
	switch (*ps->p) {
	case '{':
		v = jparse_object(ps);
		break;
	case '[':
		v = jparse_array(ps);
		break;
	case '"':
		v = jnew(J_STR);
		v->str = jparse_string(ps);
		if (!v->str)
			return NULL;
		break;
	case 't':
		if (ps->end - ps->p < 4 || memcmp(ps->p, "true", 4))
			return jfail(ps, "bad literal"), NULL;
		ps->p += 4;
		v = jnew(J_TRUE);
		break;
	case 'f':
		if (ps->end - ps->p < 5 || memcmp(ps->p, "false", 5))
			return jfail(ps, "bad literal"), NULL;
		ps->p += 5;
		v = jnew(J_FALSE);
		break;
	case 'n':
		if (ps->end - ps->p < 4 || memcmp(ps->p, "null", 4))
			return jfail(ps, "bad literal"), NULL;
		ps->p += 4;
		v = jnew(J_NULL);
		break;
	default: {
		char *endptr = NULL;
		char *copy;
		size_t len;

		if (*ps->p != '-' && !isdigit((unsigned char)*ps->p))
			return jfail(ps, "unexpected character"), NULL;
		for (len = 0; ps->p + len < ps->end; len++) {
			char ch = ps->p[len];

			if (!isdigit((unsigned char)ch) && ch != '-' && ch != '+' && ch != '.' &&
			    ch != 'e' && ch != 'E')
				break;
		}
		copy = xmalloc(len + 1);
		memcpy(copy, ps->p, len);
		copy[len] = '\0';
		v = jnew(J_NUM);
		v->num = strtod(copy, &endptr);
		if (!endptr || *endptr) {
			free(copy);
			return jfail(ps, "bad number"), NULL;
		}
		free(copy);
		ps->p += len;
		break;
	}
	}
	ps->depth--;
	return v;
}

static struct jval *jparse_document(const char *text, size_t len, char *err, size_t errlen)
{
	struct jparser ps = { .p = text, .end = text + len, .depth = 0, .err = "" };
	struct jval *root = jparse_value(&ps);

	if (!root) {
		snprintf(err, errlen, "%s", ps.err);
		return NULL;
	}
	jskip_ws(&ps);
	if (ps.p != ps.end) {
		snprintf(err, errlen, "trailing data after the document");
		return NULL;
	}
	return root;
}

static struct jval *jget(struct jval *obj, const char *key)
{
	size_t i;

	if (!obj || obj->type != J_OBJ)
		return NULL;
	for (i = 0; i < obj->n; i++)
		if (!strcmp(obj->keys[i], key))
			return obj->items[i];
	return NULL;
}

static const char *jstr(struct jval *obj, const char *key)
{
	struct jval *v = jget(obj, key);

	return v && v->type == J_STR ? v->str : NULL;
}

static bool jhas(struct jval *obj, const char *key)
{
	return jget(obj, key) != NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* The archive document.  Field names and value shapes are fixed by the panel's interchange module */
/* (webui/src/features/config/interchange.ts); settings.* may be null, which means "this document */
/* does not manage that switch" and must not produce an item.                                      */
/* --------------------------------------------------------------------------------------------- */

struct strlist {
	char **v;
	size_t n;
};

enum kstat_mode { KSTAT_NORMAL, KSTAT_FULLCLONE, KSTAT_STATIC };

struct path_rule {
	char *id;
	char *path;
	bool looping;
};

struct map_rule {
	char *id;
	char *path;
};

struct kstat_rule {
	char *id;
	char *path;
	enum kstat_mode mode;
	char *field[12];	/* ino,dev,nlink,size,atime*,mtime*,ctime*,blocks,blksize or "default" */
};

struct redirect_rule {
	char *id;
	char *path;
	char *destination;
	int uid_scheme;
};

struct doc {
	bool have_hide_mounts, hide_mounts;
	bool have_logging, logging;
	bool have_avc, avc;
	bool have_puid;
	struct strlist puid;
	bool have_uname;
	char *uname_release;
	char *uname_version;
	bool have_cmdline;
	char *cmdline;
	bool have_mods;
	struct strlist mods;
	bool have_prefixes;
	struct strlist prefixes;
	struct path_rule *paths;
	size_t npaths;
	struct map_rule *maps;
	size_t nmaps;
	struct kstat_rule *kstats;
	size_t nkstats;
	struct redirect_rule *redirects;
	size_t nredirects;
};

static const char *const kstat_fields[12] = {
	"ino", "dev", "nlink", "size", "atime_sec", "atime_nsec",
	"mtime_sec", "mtime_nsec", "ctime_sec", "ctime_nsec", "blocks", "blksize",
};

static char *read_file(const char *path, size_t *len_out)
{
	FILE *fp = fopen(path, "rb");
	char *buf;
	long size;

	if (!fp)
		return NULL;
	if (fseek(fp, 0, SEEK_END) || (size = ftell(fp)) < 0 || fseek(fp, 0, SEEK_SET)) {
		fclose(fp);
		return NULL;
	}
	buf = xmalloc((size_t)size + 1);
	if (size && fread(buf, 1, (size_t)size, fp) != (size_t)size) {
		fclose(fp);
		free(buf);
		return NULL;
	}
	fclose(fp);
	buf[size] = '\0';
	if (len_out)
		*len_out = (size_t)size;
	return buf;
}

/* A string list is either absent (no opinion) or a list of strings; anything else is a document
 * the panel would not have produced, and guessing what the user meant is worse than refusing.
 */
static bool load_strlist(struct jval *parent, const char *key, struct strlist *out)
{
	struct jval *v = jget(parent, key);
	size_t i;

	memset(out, 0, sizeof(*out));
	if (!v || v->type == J_NULL)
		return false;
	if (v->type != J_ARR)
		die("%s: expected an array", key);
	out->n = v->n;
	out->v = xmalloc((v->n ? v->n : 1) * sizeof(*out->v));
	for (i = 0; i < v->n; i++) {
		if (!v->items[i] || v->items[i]->type != J_STR)
			die("%s[%zu]: expected a string", key, i);
		out->v[i] = v->items[i]->str;
	}
	return true;
}

static bool load_bool(struct jval *parent, const char *key, bool *out)
{
	struct jval *v = jget(parent, key);

	if (!v || v->type == J_NULL)
		return false;
	if (v->type == J_TRUE) {
		*out = true;
		return true;
	}
	if (v->type == J_FALSE) {
		*out = false;
		return true;
	}
	die("%s: expected true, false or null", key);
}

static char *load_string(struct jval *parent, const char *key)
{
	struct jval *v = jget(parent, key);

	if (!v || v->type == J_NULL)
		return NULL;
	if (v->type != J_STR)
		die("%s: expected a string", key);
	return v->str;
}

/* The panel writes the twelve static fields as decimal strings, and a negative value means "not
 * spoofed" (that is how the kernel CLI spells "default" too).  Values are passed through verbatim:
 * the kernel parses them, and re-formatting an integer here could change a value it accepts.
 */
static void load_kstat_static(struct jval *rule, struct kstat_rule *out)
{
	struct jval *stat = jget(rule, "static");
	size_t i;

	for (i = 0; i < 12; i++)
		out->field[i] = "default";
	if (!stat || stat->type == J_NULL)
		return;
	if (stat->type != J_OBJ)
		die("kstats[].static: expected an object");
	for (i = 0; i < 12; i++) {
		struct jval *v = jget(stat, kstat_fields[i]);

		if (!v)
			continue;
		if (v->type == J_STR)
			out->field[i] = v->str;
		else if (v->type == J_NUM)
			out->field[i] = xasprintf("%.0f", v->num);
		else
			die("kstats[].static.%s: expected a number or a string", kstat_fields[i]);
	}
}

static bool doc_load(const char *path, struct doc *out, char *err, size_t errlen)
{
	size_t len = 0;
	char *text = read_file(path, &len);
	struct jval *root, *settings, *lkm, *rules;
	const char *format;
	struct jval *schema;

	memset(out, 0, sizeof(*out));
	if (!text) {
		snprintf(err, errlen, "cannot read %s: %s", path, strerror(errno));
		return false;
	}
	root = jparse_document(text, len, err, errlen);
	if (!root)
		return false;
	if (root->type != J_OBJ) {
		snprintf(err, errlen, "the document is not an object");
		return false;
	}
	format = jstr(root, "format");
	if (!format || strcmp(format, "susfs-studio")) {
		snprintf(err, errlen, "format is not susfs-studio");
		return false;
	}
	schema = jget(root, "schema");
	if (!schema || schema->type != J_NUM || (schema->num != 1 && schema->num != 2)) {
		snprintf(err, errlen, "schema must be 1 or 2");
		return false;
	}
	settings = jget(root, "settings");
	if (!settings || settings->type != J_OBJ) {
		snprintf(err, errlen, "settings is missing");
		return false;
	}
	out->have_hide_mounts = load_bool(settings, "hideMounts", &out->hide_mounts);
	out->have_logging = load_bool(settings, "logging", &out->logging);
	out->have_avc = load_bool(settings, "avcSpoof", &out->avc);
	out->have_puid = load_strlist(settings, "priorityUidFilter", &out->puid);

	/* Schema 2 keeps uname and cmdline at the document root (that is what the panel writes);
	 * schema 1 kept them under settings.  Read the root first and fall back, so a document from
	 * either generation produces the same plan instead of silently dropping those items.
	 */
	{
		struct jval *uname = jget(root, "uname");

		if (!uname || uname->type == J_NULL)
			uname = jget(settings, "uname");
		if (uname && uname->type == J_OBJ) {
			out->uname_release = load_string(uname, "release");
			out->uname_version = load_string(uname, "version");
			out->have_uname = out->uname_release != NULL;
		} else if (uname && uname->type != J_NULL) {
			snprintf(err, errlen, "uname must be an object or null");
			return false;
		}
	}
	out->cmdline = load_string(root, "cmdline");
	if (!out->cmdline)
		out->cmdline = load_string(settings, "cmdline");
	out->have_cmdline = out->cmdline != NULL;

	lkm = jget(root, "lkm");
	if (lkm && lkm->type == J_OBJ) {
		out->have_mods = load_strlist(lkm, "hiddenModules", &out->mods);
		out->have_prefixes = load_strlist(lkm, "mountPrefixes", &out->prefixes);
	}

	rules = jget(root, "rules");
	if (!rules || rules->type != J_OBJ) {
		snprintf(err, errlen, "rules is missing");
		return false;
	}
	{
		struct jval *arr = jget(rules, "paths");
		size_t i;

		if (arr && arr->type == J_ARR) {
			out->npaths = arr->n;
			out->paths = xmalloc((arr->n ? arr->n : 1) * sizeof(*out->paths));
			for (i = 0; i < arr->n; i++) {
				struct jval *r = arr->items[i];
				const char *p = jstr(r, "path");

				if (!p || !*p)
					die("rules.paths[%zu].path is missing", i);
				out->paths[i].id = (char *)jstr(r, "id");
				out->paths[i].path = (char *)p;
				{
					struct jval *looping = jget(r, "looping");

					out->paths[i].looping = looping && looping->type == J_TRUE;
				}
			}
		}
	}
	{
		struct jval *arr = jget(rules, "maps");
		size_t i;

		if (arr && arr->type == J_ARR) {
			out->nmaps = arr->n;
			out->maps = xmalloc((arr->n ? arr->n : 1) * sizeof(*out->maps));
			for (i = 0; i < arr->n; i++) {
				const char *p = jstr(arr->items[i], "path");

				if (!p || !*p)
					die("rules.maps[%zu].path is missing", i);
				out->maps[i].id = (char *)jstr(arr->items[i], "id");
				out->maps[i].path = (char *)p;
			}
		}
	}
	{
		struct jval *arr = jget(rules, "kstats");
		size_t i;

		if (arr && arr->type == J_ARR) {
			out->nkstats = arr->n;
			out->kstats = xmalloc((arr->n ? arr->n : 1) * sizeof(*out->kstats));
			for (i = 0; i < arr->n; i++) {
				struct jval *r = arr->items[i];
				const char *p = jstr(r, "path");
				const char *mode = jstr(r, "mode");

				if (!p || !*p)
					die("rules.kstats[%zu].path is missing", i);
				out->kstats[i].id = (char *)jstr(r, "id");
				out->kstats[i].path = (char *)p;
				if (!mode || !strcmp(mode, "normal"))
					out->kstats[i].mode = KSTAT_NORMAL;
				else if (!strcmp(mode, "fullClone"))
					out->kstats[i].mode = KSTAT_FULLCLONE;
				else if (!strcmp(mode, "static"))
					out->kstats[i].mode = KSTAT_STATIC;
				else
					die("rules.kstats[%zu].mode is not normal, fullClone or static", i);
				load_kstat_static(r, &out->kstats[i]);
			}
		}
	}
	{
		struct jval *arr = jget(rules, "redirects");
		size_t i;

		if (arr && arr->type == J_ARR) {
			out->nredirects = arr->n;
			out->redirects = xmalloc((arr->n ? arr->n : 1) * sizeof(*out->redirects));
			for (i = 0; i < arr->n; i++) {
				struct jval *r = arr->items[i];
				const char *p = jstr(r, "path");
				const char *d = jstr(r, "destination");
				struct jval *scheme = jget(r, "uidScheme");

				if (!p || !*p)
					die("rules.redirects[%zu].path is missing", i);
				if (!d || !*d)
					die("rules.redirects[%zu].destination is missing", i);
				out->redirects[i].id = (char *)jstr(r, "id");
				out->redirects[i].path = (char *)p;
				out->redirects[i].destination = (char *)d;
				out->redirects[i].uid_scheme = scheme && scheme->type == J_NUM ? (int)scheme->num : 0;
			}
		}
	}
	return true;
}

/* Identity is what makes two rules "the same rule": the path (or the redirect target).  Its digest
 * goes into the plan so the panel can match an item against the rule the user edited, and so a
 * second plan over the same document produces the same ids.
 */
static char *digest_of_text(const char *text)
{
	char hex[65];

	sha256_buf(text, strlen(text), hex);
	return xstrdup(hex);
}

static char *identity_digest(const char *category, const char *key)
{
	char *text = xasprintf("susfs|%s|%s", category, key);
	char *digest = digest_of_text(text);

	free(text);
	return digest;
}

/* --------------------------------------------------------------------------------------------- */
/* Talking to the kernel.  Every control node is written with one write(2) and answers the negative */
/* errno as the return value, so a write that returns 4 bytes but sets errno is not a success.     */
/* --------------------------------------------------------------------------------------------- */

enum op_kind { OP_NODE_WRITE, OP_ARGV };

struct spec {
	enum op_kind kind;
	char *node;
	char *cmd;
	char **argv;
	size_t argc;
};

enum probe_kind {
	PROBE_NONE,
	PROBE_NODE_CONTAINS,
	PROBE_NODE_ABSENT,
	PROBE_NODE_EQUALS,
	PROBE_NODE_COUNT,
	PROBE_NODE_NAMES,
	PROBE_UNAME,
	PROBE_BOOTCONFIG,
};

struct probe {
	enum probe_kind kind;
	char *node;
	char *needle;
	char **names;
	size_t nnames;
	long count;
	char *text;
	char *text2;
};

struct item {
	char *id;
	char *idem;
	char *category;
	char *intent;
	char *stage;
	char *reason;
	char *probe_name;
	char *recovery;
	char *identity;
	char *value_digest;
	char *payload;		/* human readable, also the rollback source */
	char status[32];
	int attempts;
	bool blocked;
	bool pending_reboot;
	bool effect_known;
	bool effect_observed;
	char *effect_code;
	struct spec ops[2];	/* a removed-then-added rule needs both, in this order */
	size_t nops;
	struct spec undo[2];
	size_t nundo;
	struct probe probe;
};

struct plan {
	char *id;
	char *baseline;
	char *candidate;
	char *created_at;
	char *updated_at;
	char *status;
	char *effect_status;
	bool saved;
	struct item *items;
	size_t nitems;
};

static const char *procdir(void)
{
	const char *proc = getenv("SUSFS_PROC");

	return proc && *proc ? proc : DEFAULT_PROC;
}

static char *proc_path(const char *name)
{
	return xasprintf("%s/%s", procdir(), name);
}

static const char *errno_name(int err)
{
	switch (err) {
	case 0: return "";
	case EPERM: return "EPERM";
	case ENOENT: return "ENOENT";
	case EINVAL: return "EINVAL";
	case EEXIST: return "EEXIST";
	case ENOSPC: return "ENOSPC";
	case ENOMEM: return "ENOMEM";
	case EACCES: return "EACCES";
	case EOVERFLOW: return "EOVERFLOW";
	case EOPNOTSUPP: return "EOPNOTSUPP";
	case ENOTTY: return "ENOTTY";
	case ENODEV: return "ENODEV";
	case EIO: return "EIO";
	default: return "EIO";
	}
}

/* The state directory is root-only, and a node that answers EPERM here usually means the caller is
 * not root rather than that the kernel refused the command; both end up as a failed item with the
 * errno as the reason, which is what the panel shows.
 */
static int node_write(const char *node, const char *cmd, char *err, size_t errlen)
{
	ssize_t written;
	int fd = open(node, O_WRONLY);

	if (fd < 0) {
		snprintf(err, errlen, "%s", errno_name(errno));
		return -errno;
	}
	written = write(fd, cmd, strlen(cmd));
	if (written < 0) {
		int saved = errno;

		close(fd);
		snprintf(err, errlen, "%s", errno_name(saved));
		return -saved;
	}
	if (close(fd) < 0) {
		snprintf(err, errlen, "%s", errno_name(errno));
		return -errno;
	}
	return (int)written;
}

static char *node_read(const char *node, size_t *len_out)
{
	size_t cap = MAX_TEXT, len = 0;
	char *buf = xmalloc(cap);
	int fd = open(node, O_RDONLY);

	if (fd < 0) {
		free(buf);
		return NULL;
	}
	while (len + 1 < cap) {
		ssize_t got = read(fd, buf + len, cap - 1 - len);

		if (got < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (!got)
			break;
		len += (size_t)got;
	}
	close(fd);
	buf[len] = '\0';
	if (len_out)
		*len_out = len;
	return buf;
}

/* susfs-cmd carries the commands that have no /proc node (the supercall ones).  It prints the same
 * envelope as susfs-ctl, so a non-zero exit is the only failure signal we need.
 */
static int run_argv(char *const argv[], char *err, size_t errlen)
{
	pid_t pid = fork();
	int status = 0;

	if (pid < 0) {
		snprintf(err, errlen, "EIO");
		return -1;
	}
	if (!pid) {
		int devnull = open("/dev/null", O_RDWR);

		if (devnull >= 0) {
			dup2(devnull, STDOUT_FILENO);
			dup2(devnull, STDERR_FILENO);
			close(devnull);
		}
		execv(argv[0], argv);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) < 0) {
		snprintf(err, errlen, "EIO");
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		snprintf(err, errlen, "%s", WIFEXITED(status) ? "EIO" : "EIO");
		return -1;
	}
	return 0;
}

static const char *susfs_cmd_path(void)
{
	const char *path = getenv("SUSFS_CMD");

	return path && *path ? path : DEFAULT_CMD;
}

static struct spec spec_node(const char *node, const char *cmd)
{
	struct spec spec = { .kind = OP_NODE_WRITE };

	spec.node = xstrdup(node);
	spec.cmd = xstrdup(cmd);
	return spec;
}

static struct spec spec_argv(const char *const *args, size_t n)
{
	struct spec spec = { .kind = OP_ARGV };
	size_t i;

	/* argv needs room for the executable, the arguments and the NULL execv stops at: allocating
	 * n + 1 leaves the last slot uninitialised and execv walks past it.
	 */
	spec.argv = xmalloc((n + 2) * sizeof(*spec.argv));
	spec.argv[0] = xstrdup(susfs_cmd_path());
	for (i = 0; i < n; i++)
		spec.argv[i + 1] = xstrdup(args[i]);
	spec.argv[n + 1] = NULL;
	spec.argc = n + 1;
	return spec;
}

static int spec_apply(const struct spec *spec, char *err, size_t errlen)
{
	if (spec->kind == OP_NODE_WRITE)
		return node_write(spec->node, spec->cmd, err, errlen);
	return run_argv(spec->argv, err, errlen);
}

/* --------------------------------------------------------------------------------------------- */
/* Probes.  A probe answers "does the kernel now show the state this item asked for", which is a   */
/* different question from "did the write return success".                                        */
/* --------------------------------------------------------------------------------------------- */

static bool text_contains(const char *haystack, const char *needle)
{
	return haystack && needle && *needle && strstr(haystack, needle) != NULL;
}

/* A name list printed by the kernel is whitespace separated, so "abc" must not match "abcd". */
static bool text_contains_token(const char *haystack, const char *token)
{
	size_t len = strlen(token);
	const char *p = haystack;

	while (p && *p) {
		const char *start;

		while (*p && isspace((unsigned char)*p))
			p++;
		start = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if ((size_t)(p - start) == len && !strncmp(start, token, len))
			return true;
	}
	return false;
}

static struct probe probe_make(enum probe_kind kind, const char *name, const char *node)
{
	struct probe probe;

	memset(&probe, 0, sizeof(probe));
	probe.kind = kind;
	probe.node = node ? xstrdup(node) : NULL;
	/* CONTAINS / ABSENT / EQUALS read probe->needle, so the needle has to be set here; the callers
	 * pass it as the probe's name and several of them pass nothing at all.
	 */
	/* Both are duplicated: the callers pass strings that belong to the candidate document,
	 * which is freed once the plan is built.
	 */
	probe.text = name ? xstrdup(name) : NULL;
	probe.needle = name ? xstrdup(name) : NULL;
	return probe;
}

static bool probe_eval(struct probe *probe, bool *observed, const char **code)
{
	char *content;

	*observed = false;
	switch (probe->kind) {
	case PROBE_NONE:
		*code = "NO_PROBE";
		return true;
	case PROBE_UNAME: {
		struct utsname uts;

		if (uname(&uts))
			return false;
		*observed = probe->text && !strcmp(uts.release, probe->text) &&
			    (!probe->text2 || !strcmp(uts.version, probe->text2));
		break;
	}
	case PROBE_BOOTCONFIG: {
		char *path = proc_path("bootconfig");

		content = read_file(path, NULL);
		free(path);
		if (!content)
			return false;
		*observed = text_contains(content, probe->needle ? probe->needle : probe->text);
		free(content);
		break;
	}
	default:
		content = node_read(probe->node, NULL);
		if (!content)
			return false;
		switch (probe->kind) {
		case PROBE_NODE_CONTAINS:
			*observed = text_contains(content, probe->needle);
			break;
		case PROBE_NODE_ABSENT:
			*observed = !text_contains(content, probe->needle);
			break;
		case PROBE_NODE_EQUALS: {
			/* Compare the first token: some nodes append diagnostics after the value
			 * (\`1 (su_sid=...)\`), and the value is what the switch wrote.
			 */
			char *trimmed = content + strspn(content, " \t\r\n");
			size_t len = strcspn(trimmed, " \t\r\n");
			const char *want = probe->needle ? probe->needle : "";

			*observed = strlen(want) == len && !strncmp(trimmed, want, len);
			break;
		}
		case PROBE_NODE_COUNT: {
			const char *line = strstr(content, "rules: ");
			long have = -1;

			if (line)
				have = strtol(line + strlen("rules: "), NULL, 10);
			*observed = have >= probe->count;
			break;
		}
		case PROBE_NODE_NAMES: {
			size_t i;
			bool all = true;

			for (i = 0; i < probe->nnames && all; i++)
				all = text_contains_token(content, probe->names[i]);
			*observed = all;
			break;
		}
		default:
			free(content);
			return false;
		}
		free(content);
		break;
	}
	*code = *observed ? "OBSERVED" : "ABSENT";
	return true;
}

/* --------------------------------------------------------------------------------------------- */
/* The diff.  Every item is one rule or one switch whose value differs between the revision on the */
/* device (baseline) and the revision the user saved (candidate).  A rule whose value did not       */
/* change produces no item at all, which is what makes re-applying a saved document a no-op.       */
/* --------------------------------------------------------------------------------------------- */

struct builder {
	struct item items[MAX_ITEMS];
	size_t n;
};

static char *first32(const char *hex64)
{
	char *out = xmalloc(33);

	memcpy(out, hex64, 32);
	out[32] = '\0';
	return out;
}

static struct item *item_new(struct builder *b, const char *category, const char *intent,
			     const char *key, const char *payload, const char *stage)
{
	struct item *item;
	char hex[65];
	char *idem_text;

	if (b->n >= MAX_ITEMS)
		die("the document produces more than %d operations", MAX_ITEMS);
	item = &b->items[b->n++];
	memset(item, 0, sizeof(*item));
	item->category = xstrdup(category);
	item->intent = xstrdup(intent);
	item->stage = xstrdup(stage);
	/* The panel validates both as non-empty printable text; they are optional metadata, but an
	 * empty string is what made it reject the whole plan.
	 */
	item->reason = xstrdup("NONE");
	item->recovery = xstrdup("NONE");
	item->payload = xstrdup(payload);
	item->identity = identity_digest(category, key);
	item->value_digest = digest_of_text(payload);
	snprintf(item->status, sizeof(item->status), "saved");

	idem_text = xasprintf("item|%s|%s", category, key);
	sha256_buf(idem_text, strlen(idem_text), hex);
	item->id = first32(hex);
	free(idem_text);
	idem_text = xasprintf("idem|%s|%s|%s", category, key, intent);
	sha256_buf(idem_text, strlen(idem_text), hex);
	item->idem = first32(hex);
	free(idem_text);
	return item;
}

static void item_probe(struct item *item, struct probe probe, const char *label)
{
	item->probe = probe;
	item->probe_name = xstrdup(label);
}

static const struct path_rule *doc_path(const struct doc *doc, const char *path)
{
	size_t i;

	for (i = 0; i < doc->npaths; i++)
		if (!strcmp(doc->paths[i].path, path))
			return &doc->paths[i];
	return NULL;
}

static const struct map_rule *doc_map(const struct doc *doc, const char *path)
{
	size_t i;

	for (i = 0; i < doc->nmaps; i++)
		if (!strcmp(doc->maps[i].path, path))
			return &doc->maps[i];
	return NULL;
}

static const struct kstat_rule *doc_kstat(const struct doc *doc, const char *path)
{
	size_t i;

	for (i = 0; i < doc->nkstats; i++)
		if (!strcmp(doc->kstats[i].path, path))
			return &doc->kstats[i];
	return NULL;
}

static const struct redirect_rule *doc_redirect(const struct doc *doc, const char *path)
{
	size_t i;

	for (i = 0; i < doc->nredirects; i++)
		if (!strcmp(doc->redirects[i].path, path))
			return &doc->redirects[i];
	return NULL;
}

static bool strlist_equal(const struct strlist *a, const struct strlist *b)
{
	size_t i;

	if (a->n != b->n)
		return false;
	for (i = 0; i < a->n; i++)
		if (strcmp(a->v[i], b->v[i]))
			return false;
	return true;
}

static char *join_list(const struct strlist *list, char sep)
{
	char *out;
	size_t i, len = 1;

	for (i = 0; i < list->n; i++)
		len += strlen(list->v[i]) + 1;
	out = xmalloc(len);
	out[0] = '\0';
	for (i = 0; i < list->n; i++) {
		size_t used = strlen(out);

		if (i)
			out[used++] = sep;
		memcpy(out + used, list->v[i], strlen(list->v[i]) + 1);
	}
	return out;
}

/* The kernel prints the twelve static fields only for a static kstat; a mode change therefore has
 * to re-add the rule, and re-adding re-captures stat() from a path that is very likely already
 * bind-mounted.  That is why a kstat update is planned as pending_reboot instead of executed.
 */
static bool kstat_equal(const struct kstat_rule *a, const struct kstat_rule *b)
{
	size_t i;

	if (a->mode != b->mode)
		return false;
	if (a->mode != KSTAT_STATIC)
		return true;
	for (i = 0; i < 12; i++)
		if (strcmp(a->field[i], b->field[i]))
			return false;
	return true;
}

static void plan_paths(struct builder *b, const struct doc *base, const struct doc *cand)
{
	size_t i;
	char *node = proc_path("susfs_path");

	for (i = 0; i < cand->npaths; i++) {
		const struct path_rule *rule = &cand->paths[i];
		const struct path_rule *old = doc_path(base, rule->path);
		char *payload = xasprintf("path=%s|looping=%d", rule->path, rule->looping ? 1 : 0);
		struct item *item;
		char *needle;

		if (old && old->looping == rule->looping) {
			free(payload);
			continue;
		}
		item = item_new(b, "paths", old ? "update" : "add", rule->path, payload, "live");
		if (old) {
			item->ops[item->nops++] = spec_node(node, xasprintf("del %s", rule->path));
			item->recovery = xstrdup("re-add the rule");
		}
		item->ops[item->nops++] = spec_node(node, xasprintf("add %s", rule->path));
		item->undo[item->nundo++] = spec_node(node, xasprintf("del %s", rule->path));
		needle = xasprintf("path=%s ", rule->path);
		item_probe(item, probe_make(PROBE_NODE_CONTAINS, needle, node), "proc.susfs_path");
		free(needle);
		free(payload);
	}
	for (i = 0; i < base->npaths; i++) {
		const struct path_rule *rule = &base->paths[i];
		struct item *item;
		char *payload, *needle;

		if (doc_path(cand, rule->path))
			continue;
		payload = xasprintf("path=%s|looping=%d", rule->path, rule->looping ? 1 : 0);
		item = item_new(b, "paths", "remove", rule->path, payload, "live");
		item->ops[item->nops++] = spec_node(node, xasprintf("del %s", rule->path));
		item->undo[item->nundo++] = spec_node(node, xasprintf("add %s", rule->path));
		needle = xasprintf("path=%s ", rule->path);
		item_probe(item, probe_make(PROBE_NODE_ABSENT, needle, node), "proc.susfs_path");
		free(needle);
		free(payload);
	}
}

static void plan_maps(struct builder *b, const struct doc *base, const struct doc *cand)
{
	size_t i;
	char *node = proc_path("susfs_map");

	for (i = 0; i < cand->nmaps; i++) {
		const struct map_rule *rule = &cand->maps[i];
		struct item *item;

		if (doc_map(base, rule->path))
			continue;
		item = item_new(b, "maps", "add", rule->path,
				xasprintf("path=%s", rule->path), "live");
		item->ops[item->nops++] = spec_node(node, xasprintf("add %s", rule->path));
		item->undo[item->nundo++] = spec_node(node, xasprintf("del %s", rule->path));
		item->recovery = xstrdup("del the rule");
		/* The map listing carries no path, only "rules: <n>/<max>", so the best a probe can say is
		 * that the table holds as many rules as the document asks for.  That answer only becomes
		 * true once every map item has run, which is why verify re-checks it and apply does not.
		 */
		item_probe(item, probe_make(PROBE_NODE_COUNT, NULL, node), "proc.susfs_map");
		item->probe.count = (long)cand->nmaps;
	}
	for (i = 0; i < base->nmaps; i++) {
		const struct map_rule *rule = &base->maps[i];
		struct item *item;

		if (doc_map(cand, rule->path))
			continue;
		item = item_new(b, "maps", "remove", rule->path,
				xasprintf("path=%s", rule->path), "live");
		item->ops[item->nops++] = spec_node(node, xasprintf("del %s", rule->path));
		item->undo[item->nundo++] = spec_node(node, xasprintf("add %s", rule->path));
		item_probe(item, probe_make(PROBE_NODE_COUNT, NULL, node), "proc.susfs_map");
		item->probe.count = (long)cand->nmaps;
	}
}

static void plan_kstats(struct builder *b, const struct doc *base, const struct doc *cand)
{
	size_t i;
	char *node = proc_path("susfs_kstat");

	for (i = 0; i < cand->nkstats; i++) {
		const struct kstat_rule *rule = &cand->kstats[i];
		const struct kstat_rule *old = doc_kstat(base, rule->path);
		char *payload, *needle, *cmd;
		struct item *item;

		if (old && kstat_equal(old, rule))
			continue;
		if (rule->mode == KSTAT_STATIC)
			payload = xasprintf("path=%s|mode=static|ino=%s|dev=%s|nlink=%s|size=%s", rule->path,
					    rule->field[0], rule->field[1], rule->field[2], rule->field[3]);
		else
			payload = xasprintf("path=%s|mode=%s", rule->path,
					    rule->mode == KSTAT_FULLCLONE ? "fullClone" : "normal");
		item = item_new(b, "kstats", old ? "update" : "add", rule->path, payload, "pre_mount");
		if (old) {
			item->pending_reboot = true;
			snprintf(item->status, sizeof(item->status), "pending_reboot");
			free(item->reason);
			item->reason = xstrdup("RULE_REPLACEMENT_REQUIRES_REBOOT");
			item->recovery = xstrdup("");
		} else {
			if (rule->mode == KSTAT_STATIC)
				cmd = xasprintf("add_sus_kstat_statically %s %s %s %s %s %s %s %s %s %s %s %s %s",
						rule->path, rule->field[0], rule->field[1], rule->field[2],
						rule->field[3], rule->field[4], rule->field[5], rule->field[6],
						rule->field[7], rule->field[8], rule->field[9], rule->field[10],
						rule->field[11]);
			else
				cmd = xasprintf("add_sus_kstat %s", rule->path);
			item->ops[item->nops++] = spec_node(node, cmd);
			item->undo[item->nundo++] = spec_node(node, xasprintf("del %s", rule->path));
			item->recovery = xstrdup("del the rule");
		}
		needle = xasprintf("%s ino=", rule->path);
		item_probe(item, probe_make(PROBE_NODE_CONTAINS, needle, node), "proc.susfs_kstat");
		free(needle);
		free(payload);
	}
	for (i = 0; i < base->nkstats; i++) {
		const struct kstat_rule *rule = &base->kstats[i];
		struct item *item;
		char *needle;

		if (doc_kstat(cand, rule->path))
			continue;
		item = item_new(b, "kstats", "remove", rule->path,
				xasprintf("path=%s", rule->path), "pre_mount");
		item->ops[item->nops++] = spec_node(node, xasprintf("del %s", rule->path));
		needle = xasprintf("%s ino=", rule->path);
		item_probe(item, probe_make(PROBE_NODE_ABSENT, needle, node), "proc.susfs_kstat");
		free(needle);
	}
}

static void plan_redirects(struct builder *b, const struct doc *base, const struct doc *cand)
{
	size_t i;
	char *node = proc_path("susfs_open_redirect");

	for (i = 0; i < cand->nredirects; i++) {
		const struct redirect_rule *rule = &cand->redirects[i];
		const struct redirect_rule *old = doc_redirect(base, rule->path);
		char *payload, *needle;
		struct item *item;

		if (old && old->uid_scheme == rule->uid_scheme && !strcmp(old->destination, rule->destination))
			continue;
		payload = xasprintf("target=%s|destination=%s|uidScheme=%d", rule->path, rule->destination,
				    rule->uid_scheme);
		item = item_new(b, "redirects", old ? "update" : "add", rule->path, payload, "live");
		if (old)
			item->ops[item->nops++] = spec_node(node, xasprintf("del %s", rule->path));
		item->ops[item->nops++] = spec_node(node, xasprintf("add_open_redirect %s %s %d", rule->path,
								   rule->destination, rule->uid_scheme));
		item->undo[item->nundo++] = spec_node(node, xasprintf("del %s", rule->path));
		item->recovery = xstrdup("del the rule");
		needle = xasprintf("%s -> %s", rule->path, rule->destination);
		item_probe(item, probe_make(PROBE_NODE_CONTAINS, needle, node), "proc.susfs_open_redirect");
		free(needle);
		free(payload);
	}
	for (i = 0; i < base->nredirects; i++) {
		const struct redirect_rule *rule = &base->redirects[i];
		struct item *item;
		char *needle;

		if (doc_redirect(cand, rule->path))
			continue;
		item = item_new(b, "redirects", "remove", rule->path,
				xasprintf("target=%s", rule->path), "live");
		item->ops[item->nops++] = spec_node(node, xasprintf("del %s", rule->path));
		needle = xasprintf("%s -> ", rule->path);
		item_probe(item, probe_make(PROBE_NODE_ABSENT, needle, node), "proc.susfs_open_redirect");
		free(needle);
	}
}

static void plan_switch(struct builder *b, const struct doc *base, const char *category, bool changed,
			bool value, bool base_value, const char *node_name, const char *needle_on,
			const char *needle_off, const char *label)
{
	struct item *item;
	char *node = proc_path(node_name);
	char *payload = xasprintf("value=%d", value ? 1 : 0);

	(void)base;
	if (!changed) {
		free(payload);
		return;
	}
	item = item_new(b, category, "update", category, payload, "live");
	item->ops[item->nops++] = spec_node(node, value ? "1" : "0");
	item->undo[item->nundo++] = spec_node(node, base_value ? "1" : "0");
	item->recovery = xstrdup("write the previous value");
	item_probe(item, probe_make(PROBE_NODE_EQUALS, value ? needle_on : needle_off, node), label);
	free(payload);
}

static void plan_documents(struct builder *b, const struct doc *base, const struct doc *cand)
{
	char *node;
	struct item *item;
	size_t j;

	plan_paths(b, base, cand);
	plan_maps(b, base, cand);
	plan_kstats(b, base, cand);
	plan_redirects(b, base, cand);

	if (cand->have_hide_mounts &&
	    (!base->have_hide_mounts || base->hide_mounts != cand->hide_mounts)) {
		const char *args[3] = { "hide-mounts", cand->hide_mounts ? "on" : "off", NULL };
		struct spec spec = spec_argv(args, 2);

		item = item_new(b, "hideMounts", "update", "hideMounts",
				cand->hide_mounts ? "value=1" : "value=0", "live");
		item->ops[item->nops++] = spec;
		item->recovery = xstrdup("flip the switch back");
		/* The kernel keeps no readable "are mounts hidden" state, so this item stays unprobed and
		 * the report says so instead of claiming an effect it never saw.
		 */
		item_probe(item, probe_make(PROBE_NONE, "NO_PROBE", NULL), "none");
	}

	plan_switch(b, base, "logging", cand->have_logging &&
		    (!base->have_logging || base->logging != cand->logging), cand->logging,
		    base->logging, "susfs_enable_log", "1", "0", "proc.susfs_enable_log");
	plan_switch(b, base, "avcSpoof", cand->have_avc &&
		    (!base->have_avc || base->avc != cand->avc), cand->avc,
		    base->avc, "susfs_avc_spoof", "1", "0", "proc.susfs_avc_spoof");

	if (cand->have_puid && (!base->have_puid || !strlist_equal(&base->puid, &cand->puid))) {
		char *joined = join_list(&cand->puid, ',');
		char *cmd = cand->puid.n ? xasprintf("set %s", joined) : xstrdup("clear");
		char *needle = cand->puid.n ? xasprintf("names=%s", joined) : xstrdup("names=(none)");

		node = proc_path("susfs_priority_uid_filter");
		item = item_new(b, "priorityUidFilter", "update", "priorityUidFilter",
				xasprintf("names=%s", joined), "live");
		item->ops[item->nops++] = spec_node(node, cmd);
		item->recovery = xstrdup("restore the previous list");
		item_probe(item, probe_make(PROBE_NODE_CONTAINS, needle, node),
			   "proc.susfs_priority_uid_filter");
		free(joined);
		free(cmd);
		free(needle);
	}

	if (cand->have_uname && (!base->have_uname || !base->uname_release ||
	    strcmp(base->uname_release, cand->uname_release) ||
	    (cand->uname_version && (!base->uname_version || strcmp(base->uname_version, cand->uname_version))))) {
		const char *args[3] = { "uname", "set", cand->uname_release };

		item = item_new(b, "uname", "update", "uname", cand->uname_release, "live");
		if (cand->uname_version && *cand->uname_version) {
			const char *full[4] = { "uname", "set", cand->uname_release, cand->uname_version };

			item->ops[item->nops++] = spec_argv(full, 4);
		} else {
			item->ops[item->nops++] = spec_argv(args, 3);
		}
		item->recovery = xstrdup("uname reset");
		item_probe(item, probe_make(PROBE_UNAME, cand->uname_release, NULL), "uname.syscall");
		item->probe.text2 = xstrdup(cand->uname_version);
	}

	if (cand->have_cmdline && cand->cmdline &&
	    (!base->have_cmdline || !base->cmdline || strcmp(base->cmdline, cand->cmdline))) {
		const char *args[3] = { "cmdline", "set", cand->cmdline };

		item = item_new(b, "cmdline", "update", "cmdline", cand->cmdline, "live");
		item->ops[item->nops++] = spec_argv(args, 3);
		item->recovery = xstrdup("restore the previous cmdline");
		item_probe(item, probe_make(PROBE_BOOTCONFIG, cand->cmdline, NULL), "proc.bootconfig");
	}

	if (cand->have_mods && (!base->have_mods || !strlist_equal(&base->mods, &cand->mods))) {
		char *joined = join_list(&cand->mods, ' ');
		char *cmd = cand->mods.n ? xasprintf("set %s", joined) : xstrdup("clear");

		node = proc_path("susfs_hide_modules");
		item = item_new(b, "hiddenModules", "update", "hiddenModules",
				xasprintf("names=%s", joined), "live");
		item->ops[item->nops++] = spec_node(node, cmd);
		item->recovery = xstrdup("restore the previous list");
		{
			struct probe probe = probe_make(PROBE_NODE_NAMES, NULL, node);

			probe.names = xmalloc((cand->mods.n + 1) * sizeof(*probe.names));
			for (j = 0; j < cand->mods.n; j++)
				probe.names[j] = xstrdup(cand->mods.v[j]);
			probe.nnames = cand->mods.n;
			if (!cand->mods.n)
				probe.kind = PROBE_NONE;
			item_probe(item, probe, "proc.susfs_hide_modules");
		}
		free(joined);
		free(cmd);
	}

	if (cand->have_prefixes && (!base->have_prefixes || !strlist_equal(&base->prefixes, &cand->prefixes))) {
		char *joined = join_list(&cand->prefixes, ' ');
		char *cmd = cand->prefixes.n ? xasprintf("set %s", joined) : xstrdup("clear");

		node = proc_path("susfs_hide_mounts");
		item = item_new(b, "mountPrefixes", "update", "mountPrefixes",
				xasprintf("prefixes=%s", joined), "live");
		item->ops[item->nops++] = spec_node(node, cmd);
		item->recovery = xstrdup("restore the previous list");
		{
			struct probe probe = probe_make(PROBE_NODE_NAMES, NULL, node);

			probe.names = xmalloc((cand->prefixes.n + 1) * sizeof(*probe.names));
			for (j = 0; j < cand->prefixes.n; j++)
				probe.names[j] = xstrdup(cand->prefixes.v[j]);
			probe.nnames = cand->prefixes.n;
			if (!cand->prefixes.n)
				probe.kind = PROBE_NONE;
			item_probe(item, probe, "proc.susfs_hide_mounts");
		}
		free(joined);
		free(cmd);
	}
}

/* --------------------------------------------------------------------------------------------- */
/* JSON output.  The panel validates every field, so the writer emits exactly the shape in          */
/* webui/src/transport/operations.ts: numbers as numbers, timestamps as digit strings.             */
/* --------------------------------------------------------------------------------------------- */

struct buf {
	char *p;
	size_t len;
	size_t cap;
};

static void bput(struct buf *b, const char *s, size_t n)
{
	if (b->len + n + 1 > b->cap) {
		while (b->len + n + 1 > b->cap)
			b->cap = b->cap ? b->cap * 2 : 1024;
		b->p = realloc(b->p, b->cap);
		if (!b->p)
			die("out of memory");
	}
	memcpy(b->p + b->len, s, n);
	b->len += n;
	b->p[b->len] = '\0';
}

static void bputs(struct buf *b, const char *s)
{
	bput(b, s, strlen(s));
}

static void bprintf(struct buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void bprintf(struct buf *b, const char *fmt, ...)
{
	va_list ap;
	char stack[512];
	int len;

	va_start(ap, fmt);
	len = vsnprintf(stack, sizeof(stack), fmt, ap);
	va_end(ap);
	if (len < 0)
		die("formatting failed");
	if ((size_t)len < sizeof(stack)) {
		bput(b, stack, (size_t)len);
		return;
	}
	{
		char *heap = xmalloc((size_t)len + 1);

		va_start(ap, fmt);
		vsnprintf(heap, (size_t)len + 1, fmt, ap);
		va_end(ap);
		bput(b, heap, (size_t)len);
		free(heap);
	}
}

static void bjson(struct buf *b, const char *s)
{
	const unsigned char *p = (const unsigned char *)(s ? s : "");

	bput(b, "\"", 1);
	for (; *p; p++) {
		switch (*p) {
		case '"': bput(b, "\\\"", 2); break;
		case '\\': bput(b, "\\\\", 2); break;
		case '\n': bput(b, "\\n", 2); break;
		case '\r': bput(b, "\\r", 2); break;
		case '\t': bput(b, "\\t", 2); break;
		default:
			if (*p < 0x20) {
				bprintf(b, "\\u%04x", *p);
			} else {
				bput(b, (const char *)p, 1);
			}
		}
	}
	bput(b, "\"", 1);
}

static void emit_item(struct buf *b, const struct item *item)
{
	bputs(b, "{\"id\":");
	bjson(b, item->id);
	bputs(b, ",\"idempotencyKey\":");
	bjson(b, item->idem);
	bputs(b, ",\"category\":");
	bjson(b, item->category);
	bputs(b, ",\"intent\":");
	bjson(b, item->intent);
	bputs(b, ",\"stage\":");
	bjson(b, item->stage);
	bprintf(b, ",\"eligibility\":\"%s\"", item->blocked ? "blocked" : item->pending_reboot ? "pending_reboot" : "eligible");
	bputs(b, ",\"reason\":");
	bjson(b, item->reason);
	bputs(b, ",\"effectProbe\":");
	bjson(b, item->probe_name ? item->probe_name : "none");
	bputs(b, ",\"recovery\":");
	bjson(b, item->recovery);
	bputs(b, ",\"identityDigest\":");
	bjson(b, item->identity);
	bprintf(b, ",\"executionUid\":%u,\"status\":", (unsigned)getuid());
	bjson(b, item->status);
	bprintf(b, ",\"attempts\":%d", item->attempts);
	if (item->effect_known) {
		bputs(b, ",\"effect\":{\"observed\":");
		bputs(b, item->effect_observed ? "true" : "false");
		bputs(b, ",\"source\":");
		bjson(b, item->probe_name ? item->probe_name : "none");
		bputs(b, ",\"code\":");
		bjson(b, item->effect_code ? item->effect_code : "ABSENT");
		bputs(b, ",\"valueDigest\":");
		bjson(b, item->value_digest);
		bputs(b, "}");
	}
	bputs(b, "}");
}

static char *status_node(const char *name)
{
	char *path = proc_path("susfs_status");
	char *text = read_file(path, NULL);
	char *found = NULL;
	const char *p;

	free(path);
	if (!text)
		return NULL;
	p = text;
	while (p && *p) {
		if (!strncmp(p, name, strlen(name))) {
			const char *value = p + strlen(name);
			const char *end;

			if (*value != '=') {
				p = strchr(p, '\n');
				p = p ? p + 1 : NULL;
				continue;
			}
			size_t len;

			value++;
			end = strchr(value, '\n');
			len = end ? (size_t)(end - value) : strlen(value);
			found = xmalloc(len + 1);
			memcpy(found, value, len);
			found[len] = '\0';
			break;
		}
		p = strchr(p, '\n');
		p = p ? p + 1 : NULL;
	}
	free(text);
	return found;
}

static void emit_provider(struct buf *b, const char *plan_id)
{
	struct utsname uts;
	char boot_id[37] = "";
	char *path = xasprintf("%s/sys/kernel/random/boot_id", procdir());
	char *text = read_file(path, NULL);
	char *impl = status_node("susfs_implementation");
	char *version = status_node("susfs_version");
	char *variant = status_node("susfs_variant");
	const char *nodes[] = { "susfs_path", "susfs_map", "susfs_kstat", "susfs_open_redirect",
				"susfs_enable_log", "susfs_avc_spoof", "susfs_hide_modules",
				"susfs_hide_mounts", "susfs_priority_uid_filter" };
	size_t i;

	(void)plan_id;
	free(path);
	if (text) {
		size_t len = strcspn(text, "\r\n");

		if (len > 36)
			len = 36;
		memcpy(boot_id, text, len);
		boot_id[len] = '\0';
		free(text);
	}
	if (!boot_id[0])
		snprintf(boot_id, sizeof(boot_id), "%d-%d", (int)getpid(), (int)time(NULL));
	if (uname(&uts)) {
		uts.sysname[0] = '\0';
		uts.release[0] = '\0';
	}
	bputs(b, "{\"implementation\":");
	bjson(b, impl && *impl ? impl : "lkm");
	bputs(b, ",\"version\":");
	bjson(b, version && *version ? version : "unknown");
	bputs(b, ",\"variant\":");
	bjson(b, variant && *variant ? variant : "GKI-LKM");
	bprintf(b, ",\"audited\":false,\"features\":[");
	{
		bool first = true;

		for (i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
			char *node = proc_path(nodes[i]);
			bool present = access(node, R_OK | W_OK) == 0;

			free(node);
			if (!present)
				continue;
			if (!first)
				bputs(b, ",");
			bjson(b, nodes[i]);
			first = false;
		}
	}
	bputs(b, "],\"bootId\":");
	bjson(b, boot_id);
	bprintf(b, ",\"uid\":%u,\"procNodes\":[", (unsigned)getuid());
	{
		bool first = true;

		for (i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
			char *node = proc_path(nodes[i]);
			bool present = access(node, R_OK) == 0;
			char *full = xasprintf("%s/%s", procdir(), nodes[i]);

			free(node);
			if (!present) {
				free(full);
				continue;
			}
			if (!first)
				bputs(b, ",");
			bjson(b, full);
			free(full);
			first = false;
		}
	}
	bputs(b, "],\"redirectUidSchemes\":[0,1,2,3,4]}");
	free(impl);
	free(version);
	free(variant);
}

static char *emit_plan_json(const struct plan *plan)
{
	struct buf b = { 0 };
	size_t i;

	bputs(&b, "{\"planVersion\":2,\"id\":");
	bjson(&b, plan->id);
	bputs(&b, ",\"baselineRevision\":");
	bjson(&b, plan->baseline);
	bputs(&b, ",\"candidateRevision\":");
	bjson(&b, plan->candidate);
	bputs(&b, ",\"createdAt\":");
	bjson(&b, plan->created_at);
	bputs(&b, ",\"updatedAt\":");
	bjson(&b, plan->updated_at);
	bputs(&b, ",\"status\":");
	bjson(&b, plan->status);
	bputs(&b, ",\"effectStatus\":");
	bjson(&b, plan->effect_status);
	bprintf(&b, ",\"saved\":%s,\"provider\":", plan->saved ? "true" : "false");
	emit_provider(&b, plan->id);
	bputs(&b, ",\"items\":[");
	for (i = 0; i < plan->nitems; i++) {
		if (i)
			bputs(&b, ",");
		emit_item(&b, &plan->items[i]);
	}
	bputs(&b, "]}");
	return b.p;
}

/* --------------------------------------------------------------------------------------------- */
/* Persistence.  plan.json is what the panel reads; state is the same plan in a line format this    */
/* program can reload without a JSON parser on the way back in (and without keeping the documents   */
/* around).  Both are rewritten atomically: a plan that is half written after a crash would be      */
/* indistinguishable from one whose items really ran.                                             */
/* --------------------------------------------------------------------------------------------- */

static long long now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_REALTIME, &ts))
		return (long long)time(NULL) * 1000;
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static char *state_root(void)
{
	const char *root = getenv("SUSFS_STATE");

	return xstrdup(root && *root ? root : DEFAULT_STATE);
}

static bool mkdir_p(const char *path)
{
	char *copy = xstrdup(path);
	char *p;
	bool ok = true;

	for (p = copy + 1; *p; p++) {
		if (*p != '/')
			continue;
		*p = '\0';
		if (mkdir(copy, 0700) && errno != EEXIST)
			ok = false;
		*p = '/';
	}
	if (mkdir(copy, 0700) && errno != EEXIST)
		ok = false;
	free(copy);
	return ok;
}

static char *op_dir(const char *plan_id)
{
	char *root = state_root();
	char *path = xasprintf("%s/operations/%s", root, plan_id);

	free(root);
	return path;
}

static bool write_atomic(const char *path, const char *data, size_t len)
{
	char *tmp = xasprintf("%s.new", path);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	size_t done = 0;

	if (fd < 0) {
		free(tmp);
		return false;
	}
	while (done < len) {
		ssize_t wrote = write(fd, data + done, len - done);

		if (wrote <= 0) {
			close(fd);
			unlink(tmp);
			free(tmp);
			return false;
		}
		done += (size_t)wrote;
	}
	if (fsync(fd) || close(fd)) {
		unlink(tmp);
		free(tmp);
		return false;
	}
	if (rename(tmp, path)) {
		unlink(tmp);
		free(tmp);
		return false;
	}
	free(tmp);
	return true;
}

static void journal_append(const struct plan *plan, const char *event, const struct item *item,
			   const char *detail)
{
	char *dir = op_dir(plan->id);
	char *path = xasprintf("%s/journal", dir);
	char *line = xasprintf("%lld %s %s%s%s\n", now_ms(), event, item ? item->id : "-",
			       detail && *detail ? " " : "", detail ? detail : "");
	FILE *fp = fopen(path, "a");

	if (fp) {
		fputs(line, fp);
		fclose(fp);
	}
	free(path);
	free(line);
	free(dir);
}

/* The separator inside an argv line is not printable and cannot appear in a path or a cmdline the
 * panel would produce, so the reader can split without a quoting rules.
 */
#define ARGV_SEP '\x1f'

static void emit_spec_lines(struct buf *b, const char *tag, const struct spec *spec)
{
	size_t i;

	if (spec->kind == OP_NODE_WRITE) {
		bprintf(b, "%s-n\t%s\t%s\n", tag, spec->node, spec->cmd);
		return;
	}
	bprintf(b, "%s-a\t", tag);
	for (i = 0; i < spec->argc; i++) {
		if (i)
			bput(b, "\x1f", 1);
		bputs(b, spec->argv[i]);
	}
	bputs(b, "\n");
}

static char *state_text(const struct plan *plan)
{
	struct buf b = { 0 };
	size_t i;

	bprintf(&b, "id\t%s\nbaseline\t%s\ncandidate\t%s\ncreated\t%s\nupdated\t%s\n"
		    "status\t%s\neffect\t%s\nsaved\t%d\nitems\t%zu\n",
		plan->id, plan->baseline, plan->candidate, plan->created_at, plan->updated_at,
		plan->status, plan->effect_status, plan->saved ? 1 : 0, plan->nitems);
	for (i = 0; i < plan->nitems; i++) {
		const struct item *item = &plan->items[i];
		size_t j;

		bputs(&b, "item\n");
		bprintf(&b, "id\t%s\nidem\t%s\ncategory\t%s\nintent\t%s\nstage\t%s\nreason\t%s\n"
			    "probe\t%s\nrecovery\t%s\nidentity\t%s\nvalue\t%s\npayload\t%s\n"
			    "status\t%s\nattempts\t%d\nblocked\t%d\npending\t%d\neffect_known\t%d\n"
			    "effect_observed\t%d\neffect_code\t%s\nnops\t%zu\nnundo\t%zu\n",
			item->id, item->idem, item->category, item->intent, item->stage, item->reason,
			item->probe_name ? item->probe_name : "none", item->recovery, item->identity,
			item->value_digest, item->payload, item->status, item->attempts,
			item->blocked ? 1 : 0, item->pending_reboot ? 1 : 0, item->effect_known ? 1 : 0,
			item->effect_observed ? 1 : 0, item->effect_code ? item->effect_code : "",
			item->nops, item->nundo);
		for (j = 0; j < item->nops; j++)
			emit_spec_lines(&b, "op", &item->ops[j]);
		for (j = 0; j < item->nundo; j++)
			emit_spec_lines(&b, "undo", &item->undo[j]);
		/* The probe needs its parameters back too; they are written last so a truncated state file
		 * loses the probe before it loses the item.
		 */
		bprintf(&b, "probe-kind\t%d\nprobe-node\t%s\nprobe-needle\t%s\nprobe-count\t%ld\n",
			(int)item->probe.kind, item->probe.node ? item->probe.node : "",
			item->probe.needle ? item->probe.needle : "", item->probe.count);
		bprintf(&b, "probe-text\t%s\nprobe-text2\t%s\n", item->probe.text ? item->probe.text : "",
			item->probe.text2 ? item->probe.text2 : "");
		bprintf(&b, "probe-names\t%zu", item->probe.nnames);
		for (j = 0; j < item->probe.nnames; j++)
			bprintf(&b, "\x1f%s", item->probe.names[j]);
		bputs(&b, "\nenditem\n");
	}
	return b.p;
}

static char *report_json(const struct plan *plan, const char *status)
{
	struct buf b = { 0 };
	size_t i;
	bool first;

	bputs(&b, "{\"planId\":");
	bjson(&b, plan->id);
	bputs(&b, ",\"status\":");
	bjson(&b, status);
	bputs(&b, ",\"effectStatus\":");
	bjson(&b, plan->effect_status);
	bprintf(&b, ",\"saved\":%s", plan->saved ? "true" : "false");

	bputs(&b, ",\"applied\":[");
	first = true;
	for (i = 0; i < plan->nitems; i++) {
		if (strcmp(plan->items[i].status, "applied") && strcmp(plan->items[i].status, "verified"))
			continue;
		if (!first)
			bputs(&b, ",");
		bjson(&b, plan->items[i].id);
		first = false;
	}
	bputs(&b, "],\"failed\":{");
	first = true;
	for (i = 0; i < plan->nitems; i++) {
		if (strcmp(plan->items[i].status, "failed"))
			continue;
		if (!first)
			bputs(&b, ",");
		bjson(&b, plan->items[i].id);
		bputs(&b, ":");
		bjson(&b, plan->items[i].reason);
		first = false;
	}
	bputs(&b, "},\"pendingReboot\":[");
	first = true;
	for (i = 0; i < plan->nitems; i++) {
		if (strcmp(plan->items[i].status, "pending_reboot"))
			continue;
		if (!first)
			bputs(&b, ",");
		bjson(&b, plan->items[i].id);
		first = false;
	}
	bputs(&b, "],\"deferred\":[],\"blocked\":{");
	first = true;
	for (i = 0; i < plan->nitems; i++) {
		if (strcmp(plan->items[i].status, "blocked"))
			continue;
		if (!first)
			bputs(&b, ",");
		bjson(&b, plan->items[i].id);
		bputs(&b, ":");
		bjson(&b, plan->items[i].reason);
		first = false;
	}
	bputs(&b, "},\"unknown\":[");
	first = true;
	for (i = 0; i < plan->nitems; i++) {
		if (strcmp(plan->items[i].status, "unknown") && strcmp(plan->items[i].status, "applying"))
			continue;
		if (!first)
			bputs(&b, ",");
		bjson(&b, plan->items[i].id);
		first = false;
	}
	bputs(&b, "],\"items\":[");
	for (i = 0; i < plan->nitems; i++) {
		if (i)
			bputs(&b, ",");
		emit_item(&b, &plan->items[i]);
	}
	bputs(&b, "]}");
	return b.p;
}

static bool save_plan(const struct plan *plan)
{
	char *dir = op_dir(plan->id);
	char *state_path = xasprintf("%s/state", dir);
	char *plan_path = xasprintf("%s/plan.json", dir);
	char *state = state_text(plan);
	char *json = emit_plan_json(plan);
	bool ok;

	mkdir_p(dir);
	ok = write_atomic(state_path, state, strlen(state)) &&
	     write_atomic(plan_path, json, strlen(json));
	free(state_path);
	free(plan_path);
	free(state);
	free(json);
	free(dir);
	return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Reloading a plan.  The state file is written by state_text() above; the reader is deliberately  */
/* strict about unknown keys (they are ignored) and about missing ones (an item without an id or a  */
/* status is a corrupt plan, not one to guess at).                                                */
/* --------------------------------------------------------------------------------------------- */

static struct spec spec_from_line(const char *kind, char *payload)
{
	struct spec spec;
	char *sep;

	memset(&spec, 0, sizeof(spec));
	if (!strcmp(kind, "op-n") || !strcmp(kind, "undo-n")) {
		char *tab = strchr(payload, '\t');

		spec.kind = OP_NODE_WRITE;
		if (!tab)
			die("corrupt state: node write without a command");
		*tab = '\0';
		spec.node = xstrdup(payload);
		spec.cmd = xstrdup(tab + 1);
		return spec;
	}
	spec.kind = OP_ARGV;
	spec.argc = 1;
	for (sep = payload; *sep; sep++)
		if (*sep == ARGV_SEP)
			spec.argc++;
	/* execv needs a NULL after the last argument; argc slots alone leave it uninitialised. */
	spec.argv = xmalloc((spec.argc + 1) * sizeof(*spec.argv));
	{
		size_t i = 0;
		char *start = payload;

		while (i < spec.argc) {
			char *next = strchr(start, ARGV_SEP);

			if (next)
				*next = '\0';
			spec.argv[i++] = xstrdup(start);
			if (!next)
				break;
			start = next + 1;
		}
		spec.argc = i;
	}
	spec.argv[spec.argc] = NULL;
	return spec;
}

static char *take_value(char *line, const char *key)
{
	size_t len = strlen(key);

	if (strncmp(line, key, len) || line[len] != '\t')
		return NULL;
	return line + len + 1;
}

static void parse_probe_names(struct item *item, const char *value)
{
	/* The line is "<count>\x1f<name>\x1f<name>..."; the count is redundant (it is the number of
	 * separators that follow) and must be skipped, or it becomes the first name and grows the list
	 * by one on every load.
	 */
	const char *p = strchr(value, ARGV_SEP);
	size_t n = 0;
	size_t i = 0;

	if (!p)
		return;
	p++;
	for (; *p; p++)
		if (*p == ARGV_SEP)
			n++;
	item->probe.names = xmalloc((n + 2) * sizeof(*item->probe.names));
	{
		char *copy = xstrdup(p);
		char *start = copy;
		char *sep;

		while (i <= n) {
			sep = strchr(start, ARGV_SEP);
			if (sep)
				*sep = '\0';
			item->probe.names[i++] = xstrdup(start);
			if (!sep)
				break;
			start = sep + 1;
		}
		item->probe.nnames = i;
		free(copy);
	}
}

static bool load_plan(const char *plan_id, struct plan *plan, char *err, size_t errlen)
{
	char *dir = op_dir(plan_id);
	char *path = xasprintf("%s/state", dir);
	char *text = read_file(path, NULL);
	char *line, *next;
	struct item *item = NULL;
	bool ok = true;

	memset(plan, 0, sizeof(*plan));
	free(path);
	free(dir);
	if (!text) {
		snprintf(err, errlen, "no such plan: %s", plan_id);
		return false;
	}
	/* struct plan carries a pointer, not an array: the builder hands one over during planning and
	 * this is the only other place that fills it in.  Without the allocation the item loop would
	 * write through NULL.
	 */
	plan->items = calloc(MAX_ITEMS, sizeof(*plan->items));
	if (!plan->items) {
		snprintf(err, errlen, "out of memory");
		free(text);
		return false;
	}
	for (line = text; line && *line; line = next) {
		char *value;

		next = strchr(line, '\n');
		if (next)
			*next++ = '\0';
		if (!strcmp(line, "item")) {
			if (plan->nitems >= MAX_ITEMS) {
				ok = false;
				break;
			}
			item = &plan->items[plan->nitems++];
			memset(item, 0, sizeof(*item));
			continue;
		}
		if (!strcmp(line, "enditem")) {
			item = NULL;
			continue;
		}
		if (item) {
			if ((value = take_value(line, "id"))) item->id = xstrdup(value);
			else if ((value = take_value(line, "idem"))) item->idem = xstrdup(value);
			else if ((value = take_value(line, "category"))) item->category = xstrdup(value);
			else if ((value = take_value(line, "intent"))) item->intent = xstrdup(value);
			else if ((value = take_value(line, "stage"))) item->stage = xstrdup(value);
			else if ((value = take_value(line, "reason"))) item->reason = xstrdup(value);
			else if ((value = take_value(line, "probe"))) item->probe_name = xstrdup(value);
			else if ((value = take_value(line, "recovery"))) item->recovery = xstrdup(value);
			else if ((value = take_value(line, "identity"))) item->identity = xstrdup(value);
			else if ((value = take_value(line, "value"))) item->value_digest = xstrdup(value);
			else if ((value = take_value(line, "payload"))) item->payload = xstrdup(value);
			else if ((value = take_value(line, "status")))
				snprintf(item->status, sizeof(item->status), "%s", value);
			else if ((value = take_value(line, "attempts"))) item->attempts = atoi(value);
			else if ((value = take_value(line, "blocked"))) item->blocked = atoi(value) != 0;
			else if ((value = take_value(line, "pending"))) item->pending_reboot = atoi(value) != 0;
			else if ((value = take_value(line, "effect_known"))) item->effect_known = atoi(value) != 0;
			else if ((value = take_value(line, "effect_observed"))) item->effect_observed = atoi(value) != 0;
			else if ((value = take_value(line, "effect_code"))) item->effect_code = xstrdup(value);
			else if ((value = take_value(line, "nops"))) { /* count is implied by the op lines */ }
			else if ((value = take_value(line, "nundo"))) { }
			else if ((value = take_value(line, "op-n"))) {
				struct spec spec = spec_from_line("op-n", value);

				if (item->nops < 2)
					item->ops[item->nops++] = spec;
			} else if ((value = take_value(line, "undo-n"))) {
				struct spec spec = spec_from_line("undo-n", value);

				if (item->nundo < 2)
					item->undo[item->nundo++] = spec;
			} else if ((value = take_value(line, "op-a"))) {
				struct spec spec = spec_from_line("op-a", value);

				if (item->nops < 2)
					item->ops[item->nops++] = spec;
			} else if ((value = take_value(line, "undo-a"))) {
				struct spec spec = spec_from_line("undo-a", value);

				if (item->nundo < 2)
					item->undo[item->nundo++] = spec;
			} else if ((value = take_value(line, "probe-kind")))
				item->probe.kind = (enum probe_kind)atoi(value);
			else if ((value = take_value(line, "probe-node")))
				item->probe.node = *value ? xstrdup(value) : NULL;
			else if ((value = take_value(line, "probe-needle")))
				item->probe.needle = *value ? xstrdup(value) : NULL;
			else if ((value = take_value(line, "probe-count")))
				item->probe.count = strtol(value, NULL, 10);
			else if ((value = take_value(line, "probe-text")))
				item->probe.text = *value ? xstrdup(value) : NULL;
			else if ((value = take_value(line, "probe-text2")))
				item->probe.text2 = *value ? xstrdup(value) : NULL;
			else if ((value = take_value(line, "probe-names")))
				parse_probe_names(item, value);
			continue;
		}
		if ((value = take_value(line, "id"))) plan->id = xstrdup(value);
		else if ((value = take_value(line, "baseline"))) plan->baseline = xstrdup(value);
		else if ((value = take_value(line, "candidate"))) plan->candidate = xstrdup(value);
		else if ((value = take_value(line, "created"))) plan->created_at = xstrdup(value);
		else if ((value = take_value(line, "updated"))) plan->updated_at = xstrdup(value);
		else if ((value = take_value(line, "status"))) plan->status = xstrdup(value);
		else if ((value = take_value(line, "effect"))) plan->effect_status = xstrdup(value);
		else if ((value = take_value(line, "saved"))) plan->saved = atoi(value) != 0;
	}
	free(text);
	if (!ok || !plan->id || !plan->status) {
		snprintf(err, errlen, "corrupt plan state for %s", plan_id);
		return false;
	}
	return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Responses, and what "saved" means.  The panel refuses to apply a plan whose candidateRevision is */
/* not the revision on the device: applying a plan computed against an older document would write   */
/* rules the user already edited away.                                                            */
/* --------------------------------------------------------------------------------------------- */

static void respond_data(const char *request, const char *data)
{
	printf("{\"requestId\":\"%s\",\"ok\":true,\"protocol\":1,\"data\":%s}\n", request, data);
	fflush(stdout);
}

static void respond_error(const char *request, const char *code, bool retryable, const char *detail)
{
	printf("{\"requestId\":\"%s\",\"ok\":false,\"protocol\":1,\"error\":"
	       "{\"code\":\"%s\",\"retryable\":%s,\"detail\":\"%s\"}}\n",
	       request, code, retryable ? "true" : "false", detail ? detail : "");
	fflush(stdout);
}

static char *archive_path(void)
{
	char *root = state_root();
	char *path = xasprintf("%s/archive/current.json", root);

	free(root);
	return path;
}

static void refresh_saved(struct plan *plan)
{
	char *path = archive_path();
	size_t len = 0;
	char *text = read_file(path, &len);

	free(path);
	if (!text) {
		plan->saved = false;
		return;
	}
	{
		char hex[65];

		sha256_buf(text, len, hex);
		plan->saved = !strcmp(hex, plan->candidate);
	}
	free(text);
}

/* An item's ops run in order; the first failure stops the item, because the second op (a re-add
 * after a delete) would otherwise run against a state the first one failed to reach.
 */
static bool item_apply(struct item *item, char *err, size_t errlen)
{
	size_t i;

	for (i = 0; i < item->nops; i++) {
		int rc = spec_apply(&item->ops[i], err, errlen);

		if (rc < 0 && !strcmp(err, "EEXIST"))
			continue;	/* the kernel already holds this rule: the item is idempotent */
		if (rc < 0)
			return false;
	}
	return true;
}

static bool item_undo(struct item *item, char *err, size_t errlen)
{
	size_t i;

	if (!item->nundo)
		return false;
	for (i = 0; i < item->nundo; i++) {
		if (spec_apply(&item->undo[i], err, errlen) < 0)
			return false;
	}
	return true;
}

static void item_probe_now(struct item *item)
{
	bool observed = false;
	const char *code = NULL;

	if (!item->probe.kind)
		return;
	if (!probe_eval(&item->probe, &observed, &code))
		return;		/* the node could not be read: leave the effect unknown */
	item->effect_known = true;
	item->effect_observed = observed;
	item->effect_code = xstrdup(code ? code : "");
}

/* Only count- and none-probes are excluded during apply: a count probe ("rules: <n>/") can only be
 * judged after every map item ran, and a none-probe has nothing to observe at all.  Verify re-runs
 * the count probes for exactly that reason.
 */
static void item_probe_after_op(struct item *item, bool aggregate_ok)
{
	if (item->probe.kind == PROBE_NONE) {
		item->effect_known = true;
		item->effect_observed = false;
		item->effect_code = xstrdup("NO_PROBE");
		return;
	}
	if (item->probe.kind == PROBE_NODE_COUNT && !aggregate_ok)
		return;
	item_probe_now(item);
}

static void plan_refresh_status(struct plan *plan)
{
	bool failed = false, applied = false, pending = false, blocked = false, unknown = false;
	bool saved = false, unobserved = false, observed = false;
	size_t i;

	for (i = 0; i < plan->nitems; i++) {
		const struct item *item = &plan->items[i];

		if (!strcmp(item->status, "failed"))
			failed = true;
		else if (!strcmp(item->status, "applied") || !strcmp(item->status, "verified"))
			applied = true;
		else if (!strcmp(item->status, "pending_reboot"))
			pending = true;
		else if (!strcmp(item->status, "blocked"))
			blocked = true;
		else if (!strcmp(item->status, "unknown") || !strcmp(item->status, "applying"))
			unknown = true;
		else if (!strcmp(item->status, "saved"))
			saved = true;
		if (item->effect_known) {
			if (item->effect_observed)
				observed = true;
			else
				unobserved = true;
		}
	}
	free(plan->status);
	if (unknown)
		plan->status = xstrdup("unknown");
	else if (failed)
		plan->status = xstrdup(applied ? "partial" : "failed");
	else if (pending)
		plan->status = xstrdup("pending_reboot");
	else if (blocked)
		plan->status = xstrdup("blocked");
	else if (saved)
		plan->status = xstrdup("ready");
	else if (applied)
		plan->status = xstrdup(unobserved ? "applied" : "verified");
	else
		plan->status = xstrdup("idle");

	free(plan->effect_status);
	if (observed && !unobserved)
		plan->effect_status = xstrdup("verified");
	else if (observed || unobserved)
		plan->effect_status = xstrdup("partial");
	else
		plan->effect_status = xstrdup("unverified");
}

static void plan_touch(struct plan *plan)
{
	free(plan->updated_at);
	plan->updated_at = xasprintf("%lld", now_ms());
}

static bool plan_commit(const struct plan *plan, char *err, size_t errlen)
{
	char *dir = op_dir(plan->id);
	char *report_path = xasprintf("%s/report.json", dir);
	char *report;
	bool ok;

	(void)err;
	(void)errlen;
	if (!save_plan(plan)) {
		snprintf(err, errlen, "state directory is not writable");
		free(report_path);
		free(dir);
		return false;
	}
	report = report_json(plan, plan->status);
	ok = write_atomic(report_path, report, strlen(report));
	free(report);
	free(report_path);
	free(dir);
	return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Verbs.  Each one answers with the envelope bin/susfs-ctl would have answered for a plain command:*/
/* {"requestId","ok","protocol","data"} or {"requestId","ok":false,"protocol","error"}.            */
/* --------------------------------------------------------------------------------------------- */

static bool valid_token(const char *token)
{
	size_t i;

	if (!token || strlen(token) != 32)
		return false;
	for (i = 0; i < 32; i++)
		if (!isxdigit((unsigned char)token[i]) || isupper((unsigned char)token[i]))
			return false;
	return true;
}

static void cmd_plan(const char *request, const char *token)
{
	char *root = state_root();
	char *stage, *archive, *data;
	size_t cand_len = 0, base_len = 0;
	char *cand_text, *base_text = NULL;
	char cand_hex[65], base_hex[65];
	struct doc baseline, candidate;
	struct builder builder;
	struct plan plan;
	char err[256];

	if (!valid_token(token)) {
		respond_error(request, "INVALID_TOKEN", false, "the token is not 32 lowercase hex");
		free(root);
		return;
	}
	stage = xasprintf("%s/.staging/%s.input", root, token);
	archive = xasprintf("%s/archive/current.json", root);
	cand_text = read_file(stage, &cand_len);
	if (!cand_text) {
		respond_error(request, "NOT_STAGED", false, "the staged document is missing");
		goto out;
	}
	sha256_buf(cand_text, cand_len, cand_hex);
	if (!doc_load(stage, &candidate, err, sizeof(err))) {
		respond_error(request, "DOCUMENT_INVALID", false, err);
		goto out;
	}

	/* No archive on the device yet is not an error: the first save has nothing to diff against,
	 * and the zero revision says exactly that.
	 */
	memset(&baseline, 0, sizeof(baseline));
	snprintf(base_hex, sizeof(base_hex), "%064d", 0);
	if (access(archive, R_OK) == 0) {
		base_text = read_file(archive, &base_len);
		if (!base_text || !doc_load(archive, &baseline, err, sizeof(err))) {
			respond_error(request, "BASELINE_INVALID", false,
				      base_text ? err : "cannot read the device archive");
			goto out;
		}
		sha256_buf(base_text, base_len, base_hex);
	}

	memset(&builder, 0, sizeof(builder));
	plan_documents(&builder, &baseline, &candidate);

	memset(&plan, 0, sizeof(plan));
	plan.baseline = xstrdup(base_hex);
	plan.candidate = xstrdup(cand_hex);
	plan.created_at = xasprintf("%lld", now_ms());
	plan.updated_at = xstrdup(plan.created_at);
	plan.status = xstrdup("ready");
	plan.effect_status = xstrdup("unverified");
	plan.items = builder.items;
	plan.nitems = builder.n;
	{
		char *id_text = xasprintf("plan|%s", plan.candidate);
		char id_hex[65];

		sha256_buf(id_text, strlen(id_text), id_hex);
		plan.id = first32(id_hex);
		free(id_text);
	}
	{
		char *dir = op_dir(plan.id);

		mkdir_p(dir);
		free(dir);
	}
	refresh_saved(&plan);
	journal_append(&plan, "planned", NULL, plan.candidate);
	if (!plan_commit(&plan, err, sizeof(err))) {
		respond_error(request, "IO_ERROR", true, err);
		goto out;
	}
	data = emit_plan_json(&plan);
	respond_data(request, data);
	free(data);
out:
	free(cand_text);
	free(base_text);
	free(stage);
	free(archive);
	free(root);
}

/* Applies the items that are still in "saved".  The state is committed before each write, so a
 * crash leaves the item in "applying" and `recover-plan` knows exactly which one to resolve.
 */
static void run_items(struct plan *plan, bool only_failed)
{
	size_t i;

	for (i = 0; i < plan->nitems; i++) {
		struct item *item = &plan->items[i];
		char err[64] = "";

		if (item->pending_reboot || item->blocked)
			continue;
		if (only_failed) {
			if (strcmp(item->status, "failed"))
				continue;
		} else if (strcmp(item->status, "saved")) {
			continue;
		}
		if (!item->nops) {
			/* Nothing to run (a plan item that only records state); leave it applied. */
			snprintf(item->status, sizeof(item->status), "applied");
			continue;
		}
		snprintf(item->status, sizeof(item->status), "applying");
		item->attempts++;
		plan_touch(plan);
		plan_commit(plan, err, sizeof(err));
		journal_append(plan, "begin", item, NULL);
		if (item_apply(item, err, sizeof(err))) {
			item_probe_after_op(item, false);
			snprintf(item->status, sizeof(item->status), "applied");
			journal_append(plan, "done", item, "applied");
		} else {
			free(item->reason);
			item->reason = xstrdup(err[0] ? err : "EIO");
			snprintf(item->status, sizeof(item->status), "failed");
			journal_append(plan, "done", item, item->reason);
		}
		plan_touch(plan);
		plan_commit(plan, err, sizeof(err));
	}
}

static void cmd_apply(const char *request, const char *plan_id)
{
	struct plan plan;
	char err[256];
	char *data;

	if (!load_plan(plan_id, &plan, err, sizeof(err))) {
		respond_error(request, "UNKNOWN_PLAN", false, err);
		return;
	}
	refresh_saved(&plan);
	if (!plan.saved) {
		respond_error(request, "REVISION_CONFLICT", true,
			      "the device archive is not the revision this plan was computed from");
		return;
	}
	run_items(&plan, false);
	refresh_saved(&plan);
	plan_refresh_status(&plan);
	plan_touch(&plan);
	if (!plan_commit(&plan, err, sizeof(err))) {
		respond_error(request, "IO_ERROR", true, err);
		return;
	}
	data = report_json(&plan, plan.status);
	respond_data(request, data);
	free(data);
}

static void cmd_retry(const char *request, const char *plan_id)
{
	struct plan plan;
	char err[256];
	char *data;

	if (!load_plan(plan_id, &plan, err, sizeof(err))) {
		respond_error(request, "UNKNOWN_PLAN", false, err);
		return;
	}
	refresh_saved(&plan);
	run_items(&plan, true);
	refresh_saved(&plan);
	plan_refresh_status(&plan);
	plan_touch(&plan);
	if (!plan_commit(&plan, err, sizeof(err))) {
		respond_error(request, "IO_ERROR", true, err);
		return;
	}
	data = report_json(&plan, plan.status);
	respond_data(request, data);
	free(data);
}

static void cmd_verify(const char *request, const char *plan_id)
{
	struct plan plan;
	char err[256];
	char *data;
	size_t i;

	if (!load_plan(plan_id, &plan, err, sizeof(err))) {
		respond_error(request, "UNKNOWN_PLAN", false, err);
		return;
	}
	for (i = 0; i < plan.nitems; i++) {
		struct item *item = &plan.items[i];

		if (strcmp(item->status, "applied") && strcmp(item->status, "failed") &&
		    strcmp(item->status, "partial"))
			continue;
		/* An item with no probe stays at whatever the write said: turning it into "partial" would
		 * claim the kernel was asked and disagreed, when the truth is that nothing was asked.
		 */
		if (item->probe.kind == PROBE_NONE)
			continue;
		item_probe_now(item);
		if (item->effect_known && item->effect_observed) {
			snprintf(item->status, sizeof(item->status), "applied");
		} else if (item->effect_known && !strcmp(item->status, "applied")) {
			/* The write was accepted but the kernel does not report the effect: that is what the
			 * "partial" item state is for, and the report shows the probe that disagreed.
			 */
			snprintf(item->status, sizeof(item->status), "partial");
		}
	}
	refresh_saved(&plan);
	plan_refresh_status(&plan);
	plan_touch(&plan);
	if (!plan_commit(&plan, err, sizeof(err))) {
		respond_error(request, "IO_ERROR", true, err);
		return;
	}
	journal_append(&plan, "verified", NULL, plan.effect_status);
	data = report_json(&plan, plan.status);
	respond_data(request, data);
	free(data);
}

/* A plan can be interrupted between "begin" and "done".  Recover settles every such item by
 * asking the kernel first and only undoing what the kernel does not show.
 */
static void cmd_recover(const char *request, const char *plan_id)
{
	struct plan plan;
	char err[256];
	char *data;
	size_t i;
	bool stuck = false;

	if (!load_plan(plan_id, &plan, err, sizeof(err))) {
		respond_error(request, "UNKNOWN_PLAN", false, err);
		return;
	}
	for (i = 0; i < plan.nitems; i++) {
		struct item *item = &plan.items[i];
		char undo_err[64] = "";

		if (strcmp(item->status, "applying") && strcmp(item->status, "unknown") &&
		    strcmp(item->status, "recovery_required"))
			continue;
		item_probe_now(item);
		if (item->effect_known && item->effect_observed) {
			snprintf(item->status, sizeof(item->status), "applied");
			journal_append(&plan, "recovered", item, "effect present");
			continue;
		}
		if (item_undo(item, undo_err, sizeof(undo_err))) {
			snprintf(item->status, sizeof(item->status), "saved");
			journal_append(&plan, "rolled-back", item, NULL);
		} else {
			snprintf(item->status, sizeof(item->status), "recovery_required");
			free(item->reason);
			item->reason = xstrdup(undo_err[0] ? undo_err : "NO_ROLLBACK");
			journal_append(&plan, "recovery-required", item, item->reason);
			stuck = true;
		}
	}
	refresh_saved(&plan);
	plan_refresh_status(&plan);
	plan_touch(&plan);
	if (plan_commit(&plan, err, sizeof(err))) {
		data = report_json(&plan, stuck ? plan.status : "recovered");
		respond_data(request, data);
		free(data);
	} else {
		respond_error(request, "IO_ERROR", true, err);
	}
}

static void cmd_status(const char *request, const char *plan_id)
{
	struct plan plan;
	char err[256];
	char *data;

	if (!load_plan(plan_id, &plan, err, sizeof(err))) {
		respond_error(request, "UNKNOWN_PLAN", false, err);
		return;
	}
	refresh_saved(&plan);
	data = emit_plan_json(&plan);
	respond_data(request, data);
	free(data);
}

int main(int argc, char **argv)
{
	const char *verb = argc > 1 ? argv[1] : "";

	if (*verb)
		g_request = verb;
	if (!strcmp(verb, "plan")) {
		if (argc < 3) {
			respond_error(verb, "INVALID_REQUEST", false, "plan needs a token");
			return 0;
		}
		cmd_plan(verb, argv[2]);
	} else if (!strcmp(verb, "apply-plan")) {
		if (argc < 3) {
			respond_error(verb, "INVALID_REQUEST", false, "apply-plan needs a plan id");
			return 0;
		}
		cmd_apply(verb, argv[2]);
	} else if (!strcmp(verb, "verify-plan")) {
		cmd_verify(verb, argc > 2 ? argv[2] : "");
	} else if (!strcmp(verb, "retry-plan")) {
		cmd_retry(verb, argc > 2 ? argv[2] : "");
	} else if (!strcmp(verb, "recover-plan")) {
		cmd_recover(verb, argc > 2 ? argv[2] : "");
	} else if (!strcmp(verb, "operation-status")) {
		cmd_status(verb, argc > 2 ? argv[2] : "");
	} else {
		respond_error(*verb ? verb : "plan", "UNSUPPORTED", false,
			      "verbs: plan, apply-plan, verify-plan, retry-plan, recover-plan, operation-status");
	}
	return 0;
}
