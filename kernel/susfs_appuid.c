// SPDX-License-Identifier: GPL-2.0-only
/* Shared halves of the two app-uid filters.  See susfs_appuid.h for what they share and why.
 *
 * The parse below is upstream's (fs/susfs.c:1438-1542): open /data/system/packages.list, read it,
 * walk the lines, match the package name, take the uid column, normalize with % 100000.  Upstream
 * reads it after switching to the KernelSU SELinux domain (susfs_switch_to_ksu_domain()); this
 * module reaches the same domain through a credential instead - see appuid_borrow_ksu_cred() - and a
 * refusal is still reported as such, see susfs_resolve_app_uid().
 */

#include <linux/module.h>
#include <linux/types.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/bitmap.h>
#include <linux/ctype.h>
#include <linux/cred.h>
#include <linux/kernel.h>	/* kstrtouint() */
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <linux/proc_fs.h>

#include "susfs_abi.h"
#include "susfs_appuid.h"
#include "susfs_log.h"
#include "susfs_samsung_cred.h"
#include "ksu_allow_gate.h"	/* susfs_control_visible(): the node gate is su's own */
#include "symbol_resolver.h"

/* filp_open() and kernel_read() are EXPORT_SYMBOL'd in fs/open.c and fs/read_write.c on GKI, but
 * this module reaches them by name like every other unexported-or-uncertain import here (see
 * susfs_or_entry.c): a symbol missing on one of the three targets then fails at load with one clear
 * message instead of leaving an unresolved import for the loader to absolutize.
 */
static struct file *(*appuid_filp_open)(const char *name, int flags, umode_t mode);
static ssize_t (*appuid_kernel_read)(struct file *file, void *buf, size_t count, loff_t *pos);

int susfs_appuid_init(void)
{
	if (!appuid_filp_open)
		appuid_filp_open = (void *)find_kernel_symbol_exact("filp_open");
	if (!appuid_kernel_read)
		appuid_kernel_read = (void *)find_kernel_symbol_exact("kernel_read");

	if (!appuid_filp_open || !appuid_kernel_read) {
		SUSFS_LOGE("app uid filters: filp_open=%px kernel_read=%px, both are required\n",
			   appuid_filp_open, appuid_kernel_read);
		return -EOPNOTSUPP;
	}

	return 0;
}

/* The credential the package database is read under.
 *
 * A /proc write comes from a root shell (u:r:shell:s0) and a supercall from the manager's own
 * domain; /data/system/packages.list answers EACCES to both.  Upstream switches the task into the
 * KernelSU domain instead (susfs_switch_to_ksu_domain()); this module cannot, so it borrows the
 * credential KernelSU keeps for that purpose.  ksu_cred lives in the kernelsu module, which
 * find_kernel_symbol_exact() refuses by design, hence the ..._any() lookup (see sus_path.c).
 * Returns a reference to drop with susfs_samsung_put_cred(), or NULL when there is none to borrow.
 */
static struct cred **appuid_ksu_cred_slot;

static const struct cred *appuid_borrow_ksu_cred(void)
{
	struct cred *ksu;

	if (!appuid_ksu_cred_slot)
		appuid_ksu_cred_slot = (void *)find_kernel_symbol_exact_any("ksu_cred");
	if (!appuid_ksu_cred_slot) {
		SUSFS_LOGW("ksu_cred not found, the package list is read with the caller's credentials\n");
		return NULL;
	}

	ksu = READ_ONCE(*appuid_ksu_cred_slot);
	if (!ksu)
		return NULL;

	return susfs_samsung_get_cred(ksu);
}

bool susfs_is_valid_app_name(const char *app_name)
{
	const char *p = app_name;
	size_t len = strlen(app_name);

	if (len == 0 || len > SUSFS_APP_NAME_MAX)
		return false;

	/* reject the relative paths to prevent any path traversal */
	if (!strcmp(app_name, ".") || !strcmp(app_name, ".."))
		return false;

	for (; *p != '\0'; p++) {
		if (isalnum(*p) || *p == '.' || *p == '_')
			continue;
		return false;
	}

	return true;
}

/* Reads the whole package database.  Returns the buffer (kvfree() it) or an ERR_PTR. */
static char *appuid_read_packages_list(void)
{
	struct file *fp;
	char *buf;
	ssize_t n;
	loff_t pos = 0;
	size_t size;

	fp = appuid_filp_open(SUSFS_PACKAGES_LIST, O_RDONLY | O_NOATIME, 0);
	if (IS_ERR(fp)) {
		int err = PTR_ERR(fp);

		/* EACCES means the caller's domain cannot read the package database - the one thing
		 * upstream solved with the KernelSU selinux domain.  Say so: without it the filter
		 * cannot work at all, and a silent empty bitmap would look like "no apps".
		 */
		SUSFS_LOGE("failed to open " SUSFS_PACKAGES_LIST ": %d%s\n", err,
			   err == -EACCES ? " (the calling domain cannot read it)" : "");
		return ERR_PTR(err);
	}

	size = i_size_read(file_inode(fp));
	if (size <= 0 || size > SUSFS_PACKAGES_LIST_MAX) {
		filp_close(fp, NULL);
		return ERR_PTR(-EFBIG);
	}

	buf = kvmalloc(size + 1, GFP_KERNEL);
	if (!buf) {
		filp_close(fp, NULL);
		return ERR_PTR(-ENOMEM);
	}

	n = appuid_kernel_read(fp, buf, size, &pos);
	filp_close(fp, NULL);
	if (n != (ssize_t)size) {
		kvfree(buf);
		return ERR_PTR(-EIO);
	}
	buf[size] = '\0';

	return buf;
}

/* Finds one package's uid in the database text: "<package> <uid> <gid> ..." per line. */
static int appuid_find_uid(char *buf, const char *app_name, uid_t *uid)
{
	char *line = buf;
	unsigned int val;

	while (line && *line) {
		char *p = strchr(line, '\n');
		char *next = p ? p + 1 : NULL;
		char *pkg_name;
		char *uid_str;

		if (p)
			*p = '\0';

		/* skip empty lines */
		if (*line == '\0' || *line == '\r') {
			line = next;
			continue;
		}

		pkg_name = strsep(&line, " \t");
		uid_str = pkg_name ? strsep(&line, " \t") : NULL;
		if (!pkg_name || !uid_str || *pkg_name == '\0' || *uid_str == '\0') {
			line = next;
			continue;
		}

		if (strcmp(pkg_name, app_name)) {
			line = next;
			continue;
		}

		/* Base 10 explicit: a uid column is decimal, and kstrtouint() would otherwise
		 * read a leading 0 as octal.
		 */
		if (kstrtouint(uid_str, 10, &val))
			return -EINVAL;

		/* A per-user install lands in a 1000000+ range; % 100000 puts it back in the app
		 * range, which is what the bitmap covers.
		 */
		val %= 100000;
		if (val < SUSFS_UID_FILTER_MIN_UID || val > SUSFS_UID_FILTER_MAX_UID)
			return -EINVAL;

		*uid = (uid_t)val;
		return 0;
	}

	return -ENOENT;
}

int susfs_resolve_app_uid(const char *app_name, uid_t *uid)
{
	char *buf;
	int ret;

	if (!app_name || !*app_name || !uid)
		return -EINVAL;

	if (!susfs_is_valid_app_name(app_name))
		return -EINVAL;

	if (!appuid_filp_open || !appuid_kernel_read)
		return -EOPNOTSUPP;

	buf = appuid_read_packages_list();
	if (IS_ERR(buf))
		return PTR_ERR(buf);

	ret = appuid_find_uid(buf, app_name, uid);
	kvfree(buf);

	return ret;
}

/* One item of the comma separated list: trimmed, validated, resolved, bit set.  An app that is not
 * installed is skipped rather than refused - the list outlives reinstalls and the refresh worker is
 * what picks the app up when it comes back.
 */
static int appuid_add_name(const char *item, size_t len, unsigned long *bits,
			   const char *what)
{
	char name[SUSFS_APP_NAME_MAX + 1];
	size_t beg = 0;
	uid_t uid = 0;
	int ret;

	while (beg < len && isspace(item[beg]))
		beg++;
	while (len > beg && isspace(item[len - 1]))
		len--;

	/* tolerate the empty items, e.g., "com.foo,,com.bar" */
	if (len == beg)
		return 0;

	len -= beg;
	if (len > SUSFS_APP_NAME_MAX) {
		SUSFS_LOGE("app name too long (%zu bytes)\n", len);
		return -EINVAL;
	}
	memcpy(name, item + beg, len);
	name[len] = '\0';

	if (!susfs_is_valid_app_name(name)) {
		SUSFS_LOGE("invalid app name '%s'\n", name);
		return -EINVAL;
	}

	ret = susfs_resolve_app_uid(name, &uid);
	if (ret) {
		SUSFS_LOGW("app '%s' not resolved (%d), skipped\n", name, ret);
		return 0;
	}

	/* resolve_app_uid() already refuses anything outside the app range, so this index cannot
	 * leave the bitmap; the check stays because a negative uid here would be a write past the
	 * array rather than a wrong answer.
	 */
	if (uid < SUSFS_UID_FILTER_MIN_UID || uid > SUSFS_UID_FILTER_MAX_UID)
		return 0;

	set_bit(uid - SUSFS_UID_FILTER_MIN_UID, bits);
	SUSFS_LOGI("app_name '%s', uid '%u' is now added to %s\n", name, uid,
		   what ? what : "the uid filter bitmap");

	return 0;
}

int susfs_parse_app_names(const char *app_str, unsigned long *bits, const char *what)
{
	const char *p = app_str;

	/* The list is data that outlives the parse - it is published and re-parsed by the refresh
	 * worker - so an item is copied out rather than NUL-ed at its comma.  Splitting the item out
	 * keeps 'p' advancing in exactly one place.
	 */
	while (p) {
		const char *comma = strchr(p, ',');
		const char *next = comma ? comma + 1 : NULL;
		size_t len = comma ? (size_t)(comma - p) : strlen(p);
		int ret = appuid_add_name(p, len, bits, what);

		if (ret)
			return ret;
		p = next;
	}

	return 0;
}

/* ---- the machinery both filters use ---- */

/* Publishes a freshly built bitmap and name list, dropping the ones they replace.  Takes ownership
 * of both on success.  A NULL 'new_cred' keeps the published one: the refresh worker replays that
 * very reference, so replacing it with NULL (or putting it) would take away what the next refresh
 * needs.  Upstream writes this block twice (fs/susfs.c:1665-1678 and :1746-1755).
 */
/* True when both sides name the same list.  A missing side is only equal to a missing side. */
static bool susfs_uid_filter_names_are(const char *stored, const char *expected)
{
	if (!stored || !expected)
		return stored == expected;
	return !strcmp(stored, expected);
}

/* Takes over @new_bitmap and @new_names, and returns true when it did.
 *
 * @expect_names makes the publish conditional: the filters resolve a snapshot of the list in the
 * background, which takes far longer than a `set` command does, so by the time the result is ready
 * a `set` may already have published a different list together with its own bitmap.  Publishing the
 * stale resolution then would silently undo that command - the caller was told the list was
 * accepted, and the node would read back as the older one.  A publish therefore happens only while
 * the list it was computed from is still the published one; the comparison runs under the same lock
 * as the store, so nothing can land in between.  Pass NULL to publish unconditionally.
 */
static bool susfs_uid_filter_publish(struct susfs_uid_filter *f,
				 struct susfs_uid_filter_bitmap *new_bitmap,
				 char *new_names, const struct cred *new_cred,
				 const char *expect_names)
{
	struct susfs_uid_filter_bitmap *old_bitmap;
	char *old_names;
	const struct cred *old_cred = NULL;

	mutex_lock(&f->lock);
	/* NULL means "no condition", so it must be tested here and not by the comparison: the
	 * comparison answers "are these the same list", and a stored list is never the same as no
	 * expectation.
	 */
	if (expect_names && !susfs_uid_filter_names_are(f->names, expect_names)) {
		mutex_unlock(&f->lock);
		return false;
	}
	old_bitmap = rcu_dereference_protected(f->bitmap, lockdep_is_held(&f->lock));
	rcu_assign_pointer(f->bitmap, new_bitmap);
	old_names = f->names;
	f->names = new_names;
	if (new_cred) {
		old_cred = f->resolve_cred;
		f->resolve_cred = new_cred;
	}
	mutex_unlock(&f->lock);

	/* Readers are past their rcu_read_lock() after this, so the old bitmap may go. */
	synchronize_rcu();
	if (old_bitmap)
		kfree_rcu(old_bitmap, rcu);
	kvfree(old_names);
	if (old_cred)
		susfs_samsung_put_cred(old_cred);
	return true;
}

/* Parses "pkg,pkg" and publishes the result.  Empty items are tolerated, which is how upstream
 * clears a filter: a payload of "," parses to no names and publishes an empty bitmap.
 */
int susfs_appuid_apply(struct susfs_uid_filter *f, const char *app_strings, const char *what)
{
	struct susfs_uid_filter_bitmap *new_bitmap;
	const struct cred *cred;
	const struct cred *saved;
	char *new_names;
	size_t len;
	int ret;

	len = strlen(app_strings);

	/* kvmalloc() and not kstrdup(): the ABI takes a 64 KiB list and kmalloc cannot back that
	 * reliably, and the memcpy below fills every byte, so no __GFP_ZERO either.
	 */
	new_names = kvmalloc(len + 1, GFP_KERNEL);
	if (!new_names)
		return -ENOMEM;
	memcpy(new_names, app_strings, len + 1);

	new_bitmap = kzalloc(sizeof(*new_bitmap), GFP_KERNEL);
	if (!new_bitmap) {
		kvfree(new_names);
		return -ENOMEM;
	}

	/* The list is read in the KernelSU domain, so that the domain of whoever typed the write
	 * stops deciding whether the package database is readable.  Without ksu_cred the caller's
	 * own credential is all there is - what this function published before.
	 */
	cred = appuid_borrow_ksu_cred();
	if (!cred)
		cred = susfs_samsung_get_cred(current_cred());

	saved = override_creds(cred);
	ret = susfs_parse_app_names(app_strings, new_bitmap->bits, what);
	revert_creds(saved);

	if (ret) {
		kfree(new_bitmap);
		kvfree(new_names);
		susfs_samsung_put_cred(cred);
		return ret;
	}

	/* The published credential is the one the package database was read under, and it goes
	 * through the KDP pair: a plain get_cred() writes a page EL2 protects.  publish() takes the
	 * reference over, and its list condition is NULL, so it always does.
	 */
	(void)susfs_uid_filter_publish(f, new_bitmap, new_names, cred, NULL);
	return 0;
}

/* Both CMD_SUSFS_SET_*_UID_FILTER entries are this: read the payload, validate the list, publish
 * it and hand the result back in the payload's error field.  The two features differ only in
 * cmd->*, so the entry point exists once.
 */
static void susfs_appuid_report_err(void __user **user_info, int err)
{
	if (copy_to_user(&((struct susfs_uid_filter_payload __user *)*user_info)->err,
			 &err, sizeof(err)))
		SUSFS_LOGW("copy_to_user(err) failed\n");
}

void susfs_appuid_set_from_user(void __user **user_info,
				const struct susfs_uid_filter_cmd *cmd)
{
	struct susfs_uid_filter_payload *info;
	int err;

	if (!user_info || !cmd)
		return;

	/* A 64 KiB payload: kvmalloc() because kmalloc cannot back it reliably, and no
	 * __GFP_ZERO because copy_from_user() fills every byte.
	 */
	info = kvmalloc(sizeof(*info), GFP_KERNEL);
	if (!info) {
		susfs_appuid_report_err(user_info, -ENOMEM);
		SUSFS_LOGW("%s: kvmalloc(%zu) failed, reported -ENOMEM\n",
			   cmd->log_name, sizeof(*info));
		return;
	}

	if (copy_from_user(info, (void __user *)*user_info, sizeof(*info))) {
		err = -EFAULT;
	} else if (!memchr(info->app_strings, '\0', sizeof(info->app_strings))) {
		/* the app names string must be null terminated within the buffer */
		SUSFS_LOGE("the app names string is not null terminated\n");
		err = -EINVAL;
	} else if (*info->app_strings == '\0') {
		SUSFS_LOGE("the app names string cannot be empty\n");
		err = -EINVAL;
	} else {
		err = susfs_appuid_apply(cmd->filter, info->app_strings, cmd->bitmap_name);
		if (!err) {
			SUSFS_LOGI("%s\n", cmd->set_msg);
			/* Nothing tells us when an app is reinstalled (upstream's entry point is
			 * called by KernelSU), so the first refresh follows the list change.
			 */
			cmd->refresh();
		}
	}

	susfs_appuid_report_err(user_info, err);
	SUSFS_LOGI("%s -> ret: %d\n", cmd->log_name, err);
	kvfree(info);
}

/* The background half: replay the credential the names were resolved with, take a snapshot of the
 * stored names, resolve them again and publish.  Upstream runs this on a kthread it spawns per
 * request (fs/susfs.c:1701-1770); a work item does the same job without a thread to leak on unload,
 * and cancel_work_sync() in the exit path is what guarantees no worker survives the module.
 */
void susfs_appuid_refresh(struct susfs_uid_filter *f, const char *what, const char *done_msg)
{
	struct susfs_uid_filter_bitmap *new_bitmap = NULL;
	const struct cred *cred = NULL;
	const struct cred *old_cred = NULL;
	char *app_strings = NULL;
	size_t len;
	int ret = 0;

	mutex_lock(&f->lock);
	cred = f->resolve_cred;
	if (cred) {
		cred = susfs_samsung_get_cred(cred);
		/* A reference on what is already published, so no copy is made here: the
		 * caller's SID travels with it.
		 */
	}
	if (f->names) {
		len = strlen(f->names);
		app_strings = kvmalloc(len + 1, GFP_KERNEL);
		if (app_strings)
			memcpy(app_strings, f->names, len + 1);
	}
	mutex_unlock(&f->lock);

	if (app_strings) {
		if (cred)
			old_cred = override_creds(cred);

		new_bitmap = kzalloc(sizeof(*new_bitmap), GFP_KERNEL);
		if (!new_bitmap)
			ret = -ENOMEM;
		else
			/* the apps that are uninstalled already are skipped */
			ret = susfs_parse_app_names(app_strings, new_bitmap->bits, what);

		if (!ret) {
			/* The snapshot is what the resolution was computed from, so it doubles
			 * as the condition: a list published while this ran means the bitmap is
			 * about a list nobody asked for any more.
			 */
			if (susfs_uid_filter_publish(f, new_bitmap, app_strings, NULL,
						     app_strings)) {
				/* Ownership moved with the publish; the credential
				 * reference stays as it was, so the worker does not replace
				 * the one the next refresh will replay.
				 */
				new_bitmap = NULL;
				app_strings = NULL;
				SUSFS_LOGI("%s\n", done_msg);
			} else {
				SUSFS_LOGI("%s: the list changed while it was being resolved, dropping the stale bitmap\n",
					   what);
			}
		}

		if (old_cred)
			revert_creds(old_cred);
	}

	kfree(new_bitmap);
	kvfree(app_strings);
	if (cred)
		susfs_samsung_put_cred(cred);
	atomic_set(&f->refresh_running, 0);
}

/* True when the stored list names no app: NULL, or nothing but separators.  "," therefore reads as
 * "(none)" even though it is not NULL.
 */
bool susfs_appuid_names_empty(const char *s)
{
	if (!s)
		return true;
	for (; *s; s++)
		if (*s != ',' && *s != ' ' && *s != '\t' && *s != '\n')
			return false;
	return true;
}

/* True when the comma separated 'list' holds the 'len' bytes at 'item'.  Spaces around an item
 * are not part of it on either side: "del com.a, com.b" has to match a list that was typed
 * differently.
 */
static bool appuid_list_has(const char *list, const char *item, size_t len)
{
	const char *p;

	while (len && (*item == ' ' || *item == '\t')) {
		item++;
		len--;
	}
	while (len && (item[len - 1] == ' ' || item[len - 1] == '\t'))
		len--;
	if (!len)
		return false;

	for (p = list; p && *p; ) {
		const char *comma = strchr(p, ',');
		const char *beg = p;
		const char *end = comma ? comma : p + strlen(p);

		while (beg < end && (*beg == ' ' || *beg == '\t'))
			beg++;
		while (end > beg && (end[-1] == ' ' || end[-1] == '\t'))
			end--;
		if ((size_t)(end - beg) == len && !memcmp(beg, item, len))
			return true;

		p = comma ? comma + 1 : NULL;
	}

	return false;
}

/* Appends one item to the list in 'out', after a separating comma unless it is the first. */
static void appuid_list_append(char *out, size_t *n, const char *item, size_t len)
{
	if (*n)
		out[(*n)++] = ',';
	memcpy(out + *n, item, len);
	*n += len;
	out[*n] = '\0';
}

/* Rewrites the comma separated 'list' with 'arg': 'add' keeps everything and appends what is not
 * there yet, 'del' keeps only what 'arg' does not name.  Returns a buffer to kvfree(), or NULL.
 * The buffer is twice the input plus three: every item of both lists can survive, and each one
 * may bring a comma of its own, which bounds the result without reasoning about what was kept.
 */
static char *appuid_list_edit(const char *list, const char *arg, bool add)
{
	size_t cap = 2 * (strlen(list) + strlen(arg)) + 3;
	char *out;
	size_t n = 0;
	const char *p;

	out = kvmalloc(cap, GFP_KERNEL);
	if (!out)
		return NULL;
	out[0] = '\0';

	for (p = list; p && *p; ) {
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);

		if (add || !appuid_list_has(arg, p, len))
			appuid_list_append(out, &n, p, len);
		p = comma ? comma + 1 : NULL;
	}

	for (p = arg; add && p && *p; ) {
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);

		if (!appuid_list_has(out, p, len))
			appuid_list_append(out, &n, p, len);
		p = comma ? comma + 1 : NULL;
	}

	return out;
}

/* What a write does to the published list: "set" and "clear" replace it, "add" and "del"
 * merge into it, because editing a list by hand should not mean retyping the part that is
 * already right.
 */
enum appuid_write_op {
	APPUID_WRITE_REPLACE,
	APPUID_WRITE_ADD,
	APPUID_WRITE_DEL,
};

/* Merges 'arg' into the published list and publishes the result through apply(), which is where
 * names are resolved and the credential is chosen.  Only the names are read here: a concurrent
 * write can replace them between this snapshot and the publish, which is the window a plain
 * "set" has as well, and the newer list wins either way.
 */
static int appuid_write_list(struct susfs_uid_filter *f, const char *arg,
			     enum appuid_write_op op, const char *what)
{
	char *names;
	char *merged;
	size_t len;
	int ret;

	if (op == APPUID_WRITE_REPLACE)
		return susfs_appuid_apply(f, arg, what);

	mutex_lock(&f->lock);
	len = f->names ? strlen(f->names) : 0;
	names = kvmalloc(len + 1, GFP_KERNEL);
	if (names) {
		if (len)
			memcpy(names, f->names, len);
		names[len] = '\0';
	}
	mutex_unlock(&f->lock);
	if (!names)
		return -ENOMEM;

	merged = appuid_list_edit(names, arg, op == APPUID_WRITE_ADD);
	kvfree(names);
	if (!merged)
		return -ENOMEM;

	ret = susfs_appuid_apply(f, merged, what);
	kvfree(merged);
	return ret;
}

/* Drops everything the filter published.  The caller has already stopped the worker and cleared
 * refresh_running.
 */
void susfs_appuid_release(struct susfs_uid_filter *f)
{
	struct susfs_uid_filter_bitmap *bitmap;
	char *names;
	const struct cred *cred;

	mutex_lock(&f->lock);
	bitmap = rcu_dereference_protected(f->bitmap, lockdep_is_held(&f->lock));
	rcu_assign_pointer(f->bitmap, NULL);
	names = f->names;
	f->names = NULL;
	cred = f->resolve_cred;
	f->resolve_cred = NULL;
	mutex_unlock(&f->lock);

	synchronize_rcu();
	if (bitmap)
		kfree_rcu(bitmap, rcu);
	kvfree(names);
	if (cred)
		susfs_samsung_put_cred(cred);
}

int susfs_appuid_proc_show(struct seq_file *m, struct susfs_uid_filter *f,
			   const char *count_label)
{
	struct susfs_uid_filter_bitmap *bitmap;
	int n = 0;

	mutex_lock(&f->lock);
	seq_printf(m, "names=%s\n",
		   susfs_appuid_names_empty(f->names) ? "(none)" : f->names);
	mutex_unlock(&f->lock);

	/* bitmap_weight() rather than copying the bitmap out: a published one is immutable until
	 * it is replaced, and the replacement waits for this rcu_read_lock() to end.
	 */
	rcu_read_lock();
	bitmap = rcu_dereference(f->bitmap);
	if (bitmap)
		n = (int)bitmap_weight(bitmap->bits, SUSFS_UID_FILTER_UID_NUM);
	rcu_read_unlock();

	seq_printf(m, "%s=%d\n", count_label, n);
	return 0;
}

/* "set <pkg,pkg>", "add <pkg,pkg>", "del <pkg,pkg>", "refresh", "clear".  "clear" is this
 * port's spelling of upstream's empty filtered set: upstream rejects an empty command payload, and
 * the only way to clear the bitmap through the ABI is a list of empty items (","), which its
 * parser tolerates.  Both end at the same bitmap - one with no bit set.  "add" and "del" exist
 * only here: the ABI takes a whole list, and retyping it to move one name is how a typo gets in.
 */
ssize_t susfs_appuid_proc_write(struct susfs_uid_filter *f, const char __user *ubuf,
				size_t count, void (*refresh)(void), const char *what)
{
	char *buf;
	char *cmd;
	const char *arg;
	enum appuid_write_op op = APPUID_WRITE_REPLACE;
	int ret;

	/* The node is 0777 so that DAC never answers EACCES before we do; the gate is
	 * susfs_control_visible().  An fd opened before the writer dropped privileges must not become
	 * a way in either, which is why the gate is here and in proc_open().
	 */
	if (!susfs_control_visible())
		return -ENOENT;
	if (!count || count > SUSFS_UID_FILTER_CMD_MAX)
		return -EINVAL;

	buf = kvmalloc(count + 1, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	if (copy_from_user(buf, ubuf, count)) {
		kvfree(buf);
		return -EFAULT;
	}
	buf[count] = '\0';
	/* strim() instead of a hand written loop: it strips both ends and leaves 'buf' as the
	 * pointer to free.
	 */
	cmd = strim(buf);

	if (!strcmp(cmd, "refresh")) {
		refresh();
		ret = (int)count;
	} else {
		/* An empty "set " is refused rather than treated as "clear": the two spellings
		 * mean different things, and only one of them is a typo.
		 */
		if (!strncmp(cmd, "set ", 4) && cmd[4] != '\0') {
			arg = cmd + 4;
		} else if (!strncmp(cmd, "add ", 4) && cmd[4] != '\0') {
			arg = cmd + 4;
			op = APPUID_WRITE_ADD;
		} else if (!strncmp(cmd, "del ", 4) && cmd[4] != '\0') {
			arg = cmd + 4;
			op = APPUID_WRITE_DEL;
		} else if (!strcmp(cmd, "clear")) {
			arg = ",";
		} else {
			arg = NULL;
		}

		ret = arg ? appuid_write_list(f, arg, op, what) : -EINVAL;
		if (!ret)
			ret = (int)count;
	}

	kvfree(buf);
	return ret;
}
