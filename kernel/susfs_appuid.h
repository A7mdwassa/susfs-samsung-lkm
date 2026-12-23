/* SPDX-License-Identifier: GPL-2.0-only */
/* Shared halves of the two app-uid filters (priority and sus_path).
 *
 * Both upstream features take the same payload - a comma separated list of package names - and both
 * answer it the same way: read /data/system/packages.list, map every name to its uid and set that
 * bit in a bitmap covering the app uid range.  Upstream keeps two copies of that code (fs/susfs.c
 * 1391-1790 for priority, 1990-2130 for sus_path); here it is one file, and the two filters keep
 * only what differs: their bitmap, their mutex, their consumer.
 */
#ifndef _SUSFS_APPUID_H_
#define _SUSFS_APPUID_H_

#include <linux/types.h>
#include <linux/rcupdate.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include "susfs_abi.h"	/* SUSFS_APP_STR_BUF_SIZE, for the /proc cap below */

/* A /proc write carries "set <list>", "add <list>", "del <list>" or "clear", so the same list
 * the ABI accepts needs a few more bytes here than SUSFS_APP_STR_BUF_SIZE.  Both filters use this
 * one number: a smaller cap would refuse a list the supercall path takes, for no reason the writer
 * could see.
 */
#define SUSFS_UID_FILTER_CMD_MAX	(SUSFS_APP_STR_BUF_SIZE + 16)

/* The package database Android writes at boot and on every install.  <pkg> <uid> <gid> ... */
#define SUSFS_PACKAGES_LIST		"/data/system/packages.list"
/* Same cap as upstream (fs/susfs.c:1447): anything larger is not the file we think it is. */
#define SUSFS_PACKAGES_LIST_MAX		(4 << 20)

struct cred;

/* One filter's bitmap: fixed size, covering app uids 10000..19999, replaced wholesale on every
 * set, so a published one is immutable and only its lifetime needs RCU.  Both filters use this
 * type; it is not part of the ABI, only the payload struct is.
 */
struct susfs_uid_filter_bitmap {
	struct rcu_head rcu;
	unsigned long bits[SUSFS_UID_FILTER_BITMAP_LEN];
};

/* The state both filters share.  What actually differs between them - the syscalls they answer for
 * and the node they are driven through - stays in their own file.
 */
struct susfs_uid_filter {
	struct mutex lock;
	struct susfs_uid_filter_bitmap __rcu *bitmap;
	char *names;
	const struct cred *resolve_cred;
	atomic_t refresh_running;
};

/* Resolves filp_open() and kernel_read() by name.  Idempotent; both filters call it from their own
 * init, whichever runs first does the work.  Returns 0 when both are available.
 */
int susfs_appuid_init(void);

/* Package name: up to this many bytes, not "." or "..", [A-Za-z0-9._] only. */
#define SUSFS_APP_NAME_MAX		255

bool susfs_is_valid_app_name(const char *app_name);

/* Reads SUSFS_PACKAGES_LIST and returns the app uid of one package name, normalized with % 100000
 * so a per-user install lands back in the app range.  Returns 0 on success, a negative errno when
 * the name is not installed (-ENOENT), the file is unreadable (-EACCES on a domain that cannot read
 * /data) or the entry is malformed.
 */
int susfs_resolve_app_uid(const char *app_name, uid_t *uid);

/* Splits 'app_str' on commas (surrounding spaces ignored), resolves every name and sets its bit in
 * 'bits', which must have room for SUSFS_UID_FILTER_BITMAP_LEN longs.  'app_str' is only read: the
 * caller keeps the same buffer as the published list, and the refresh worker re-parses it, so the
 * parse must not cut it up.  An empty item is tolerated, which is how upstream clears a filter: a
 * payload of "," parses to no names and publishes an empty bitmap.
 * 'what' only names the bitmap in the log lines.  Returns 0, or -EINVAL on a malformed name.
 */
int susfs_parse_app_names(const char *app_str, unsigned long *bits, const char *what);

/* Parses "pkg,pkg" and publishes the result.  Empty items are tolerated, which is how upstream
 * clears a filter: a payload of "," parses to no names and publishes an empty bitmap.
 * 'what' only names the bitmap in the log lines.
 */
int susfs_appuid_apply(struct susfs_uid_filter *f, const char *app_strings, const char *what);

/* Resolves the stored names again with the credential the last apply ran under, and publishes the
 * result.  Resolving reads the package database, so a `set` that lands meanwhile wins: the result is
 * dropped when the stored list is no longer the one it was computed from, rather than republished
 * over that newer list.  Clears f->refresh_running when it is done, whichever way it goes.
 */
void susfs_appuid_refresh(struct susfs_uid_filter *f, const char *what, const char *done_msg);

/* True when the stored list names no app: NULL, or nothing but separators. */
bool susfs_appuid_names_empty(const char *s);

/* The two nodes answer the same commands ("set <list>", "add <list>", "del <list>", "refresh",
 * "clear") and print the same shape ("names=" then one counted line), so both live here: a third
 * filter cannot spell them differently, and the root gate is impossible to forget.  'refresh'
 * schedules the caller's own worker; 'count_label' names the number ("uids" / "apps").
 */
ssize_t susfs_appuid_proc_write(struct susfs_uid_filter *f, const char __user *ubuf,
				size_t count, void (*refresh)(void), const char *what);
int susfs_appuid_proc_show(struct seq_file *m, struct susfs_uid_filter *f,
			   const char *count_label);

/* The shape of both supercall payloads: a 64 KiB name list and the error the client reads back.
 * It mirrors st_susfs_priority_uid_filter / st_susfs_sus_path_uid_filter, which are the same two
 * fields; each entry point proves the two are the same size with a BUILD_BUG_ON, so a future ABI
 * change is a compile error instead of a wrong offset.
 */
struct susfs_uid_filter_payload {
	char app_strings[SUSFS_APP_STR_BUF_SIZE];
	int err;
};

/* What one filter's supercall entry needs to know about itself.  The two features differ only in
 * these strings and in which filter they publish into, so the entry point itself is shared: upstream
 * writes the same 25 lines twice (fs/susfs.c:1585-1640 and :1990-2020).
 */
struct susfs_uid_filter_cmd {
	struct susfs_uid_filter *filter;
	const char *bitmap_name;	/* names the bitmap in the parse logs */
	const char *log_name;		/* the supercall command, for the result line */
	const char *set_msg;		/* what to log once the list is published */
	void (*refresh)(void);		/* schedules the caller's own worker */
};

/* Reads the caller's payload (a 64 KiB name list followed by the error it reads back), validates it,
 * publishes the list through 'cmd' and writes the result into the payload's error field.  Both
 * CMD_SUSFS_SET_*_UID_FILTER entries are this call.
 */
/* Every uid the filters look at is normalized the same way: a secondary user's app is
 * 1010050, and both lookups below key on the app id, so this must happen first. 100000 is
 * AID_USER_OFFSET, i.e. the number of ids reserved per user.
 */
static inline uid_t susfs_uid_app_id(uid_t uid)
{
	return uid % 100000;
}

/* Both filters answer "is this app id in the set"; they differ only in what a hit means
 * (priority: filtered; sus_path: allowed to see), so the table walk is shared.
 */
static inline bool susfs_uid_filter_has(const struct susfs_uid_filter *f, uid_t app_id)
{
	struct susfs_uid_filter_bitmap *bitmap;

	if (app_id < SUSFS_UID_FILTER_MIN_UID || app_id > SUSFS_UID_FILTER_MAX_UID)
		return false;

	bitmap = rcu_dereference(f->bitmap);
	if (likely(bitmap))
		return test_bit(app_id - SUSFS_UID_FILTER_MIN_UID, bitmap->bits);

	return false;
}

void susfs_appuid_set_from_user(void __user **user_info,
				const struct susfs_uid_filter_cmd *cmd);

/* Drops everything the filter published.  The caller has already stopped the worker. */
void susfs_appuid_release(struct susfs_uid_filter *f);

/* Upstream susfs_is_uid_allowed_for_sus_path() answers "allowed" for every uid above the app range
 * and "not allowed" for the shared system/oem ids below it (20000-89999), which are then hidden
 * like an app the list does not name.  The cutoff is 90000: every isolated id - app_zygote
 * 90000..98999 and the standard isolated 99000..99999 - is outside the allow list.
 */
#define SUSFS_UID_FILTER_ISOLATED_FROM	90000

#endif /* _SUSFS_APPUID_H_ */
