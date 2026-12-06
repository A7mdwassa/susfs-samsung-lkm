// SPDX-License-Identifier: GPL-2.0-only
/* sus_path uid filter.  See susfs_spuid.h.
 *
 * Same machinery as susfs_puid.c - RCU-published bitmap, stored name list, credential replay for
 * the refresh worker, a /proc control node - and the same two departures from upstream, for the
 * same reasons:
 *   - upstream parses the list inside susfs_switch_to_ksu_domain(); that helper is KernelSU's
 *     not exported on FinaSU, so the caller's own credentials are used, replayed through
 *     override_creds() when the refresh worker runs later.
 *   - upstream spawns a kthread per request; a work item has nothing to leak on unload and
 *     cancel_work_sync() is a stronger unload guarantee than kthread_stop() bookkeeping.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/slab.h>
#include <linux/mm.h>		/* kvmalloc: mm.h below 6.1, slab.h above */
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/rcupdate.h>
#include <linux/workqueue.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/bitmap.h>

#include "susfs_abi.h"
#include "susfs_log.h"
#include "susfs.h"		/* susfs_expose_proc */
#include "susfs_spuid.h"
#include "ksu_allow_gate.h"	/* susfs_control_visible(): the node gate is su's own */
#include "susfs_samsung_cred.h"	/* cred references go through the KDP pair */
#include "susfs_appuid.h"

static struct susfs_uid_filter susfs_sus_path_uid_filter = {
	.lock = __MUTEX_INITIALIZER(susfs_sus_path_uid_filter.lock),
};
static struct work_struct spuid_refresh_work;


static struct proc_dir_entry *spuid_proc_entry;
static bool spuid_ready;

bool susfs_spuid_ready(void)
{
	return READ_ONCE(spuid_ready);
}

static void spuid_refresh_work_fn(struct work_struct *work)
{
	susfs_appuid_refresh(&susfs_sus_path_uid_filter, "sus_path_uid_filter_bitmap",
			     "the uids of the sus_path uid filter are resolved again");
}

void susfs_parse_sus_path_app_strings(void)
{
	if (atomic_cmpxchg(&susfs_sus_path_uid_filter.refresh_running, 0, 1))
		return;

	schedule_work(&spuid_refresh_work);
}

/* Upstream's answer: an isolated app id (>= 90000) is never allowed to see a hidden path, the
 * shared system/oem ids (20000-89999) are filtered like an app the list does not name, and inside
 * the app range this is an allow list - only a set bit lets the app see the path.  The caller
 * holds rcu_read_lock().
 */
bool susfs_is_uid_allowed_for_sus_path(uid_t uid)
{
	uid_t app_id = susfs_uid_app_id(uid);

	/* An isolated process has no package of its own and no business seeing the path either:
	 * it answers false like an app the list does not name.  Upstream changed this from true on
	 * 2026-11-28 ("All isolated process should not be allowed").
	 */
	if (app_id >= SUSFS_UID_FILTER_ISOLATED_FROM)
		return false;

	return susfs_uid_filter_has(&susfs_sus_path_uid_filter, app_id);
}

/* ---- /proc/susfs_sus_path_uid_filter ---- */

/* An all-empty list - what a "clear" leaves behind - would otherwise print as a bare
 * "names=," and read like a list holding one nameless app.
 */
static int spuid_proc_show(struct seq_file *m, void *v)
{
	return susfs_appuid_proc_show(m, &susfs_sus_path_uid_filter, "apps");
}

	/* root-only, like every other control node: 0777 keeps the name unremarkable, the
	 * handler's answer is what keeps it root's.
	 */
	SUSFS_PROC_ONE_OPEN(spuid_proc, spuid_proc_show)

/* "set <pkg,pkg>", "refresh", "clear".
 * "clear" is the empty allow list: no app may see a sus path.  Upstream rejects an empty command
 * payload, so the ABI spelling of the same thing is a list of empty items (",").
 */
static ssize_t spuid_proc_write(struct file *file, const char __user *ubuf,
				size_t count, loff_t *ppos)
{
	return susfs_appuid_proc_write(&susfs_sus_path_uid_filter, ubuf, count,
					susfs_parse_sus_path_app_strings,
					"sus_path_uid_filter_bitmap");
}

static const struct proc_ops spuid_proc_ops = {
	.proc_open = spuid_proc_open,
	.proc_read = seq_read,
	.proc_write = spuid_proc_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

int susfs_spuid_init(void)
{
	int rc;

	/* Arm the work item before any early return: exit() cancels it unconditionally. */
	INIT_WORK(&spuid_refresh_work, spuid_refresh_work_fn);

	/* The filter is useless without the package database, and it is also the only reader here
	 * that can afford to wait: susfs_appuid_init() is idempotent and puid may have run first.
	 */
	rc = susfs_appuid_init();
	if (rc) {
		SUSFS_LOGE("spuid: the package database is unreachable (%d), sus_path uid filtering stays off\n",
			   rc);
		return rc;
	}

	if (susfs_expose_proc) {
		/* 0777 on purpose, like every other node in this module: the handler answers
		 * -ENOENT to a caller that is not root, which reads like a node that does not
		 * exist.  A 0600 node is refused by DAC first, with -EACCES, and that tells a
		 * probing process the node is there.
		 */
		spuid_proc_entry = proc_create("susfs_sus_path_uid_filter", 0777, NULL,
					       &spuid_proc_ops);
		if (!spuid_proc_entry)
			SUSFS_LOGW("proc_create(susfs_sus_path_uid_filter) failed\n");
	}

	SUSFS_LOGI("spuid armed: sus_path hides from every app uid that is not in the allow list\n");
	WRITE_ONCE(spuid_ready, true);
	return 0;
}

void susfs_spuid_exit(void)
{
	WRITE_ONCE(spuid_ready, false);
	cancel_work_sync(&spuid_refresh_work);
	atomic_set(&susfs_sus_path_uid_filter.refresh_running, 0);

	if (spuid_proc_entry) {
		proc_remove(spuid_proc_entry);
		spuid_proc_entry = NULL;
	}

	susfs_appuid_release(&susfs_sus_path_uid_filter);
}

static const struct susfs_uid_filter_cmd spuid_cmd = {
	.filter = &susfs_sus_path_uid_filter,
	.bitmap_name = "sus_path_uid_filter_bitmap",
	.log_name = "CMD_SUSFS_SET_SUS_PATH_UID_FILTER",
	.set_msg = "the sus_path uid filter is set",
	.refresh = susfs_parse_sus_path_app_strings,
};

/* supercall: CMD_SUSFS_SET_SUS_PATH_UID_FILTER */
void susfs_set_sus_path_uid_filter(void __user **user_info)
{
	/* The shared entry reads the payload through this mirror struct, so the two must still be
	 * the same two fields in the same order.
	 */
	BUILD_BUG_ON(sizeof(struct susfs_uid_filter_payload) !=
		     sizeof(struct st_susfs_sus_path_uid_filter));

	susfs_appuid_set_from_user(user_info, &spuid_cmd);
}
