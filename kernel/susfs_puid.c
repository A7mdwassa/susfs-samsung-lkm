// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_puid.c - the 2.4.0 priority uid filter, LKM port.
 *
 * getpriority()/setpriority()/ioprio_get()/ioprio_set() answer -ESRCH for a uid that does not
 * exist, so an app can enumerate the app uid range through them.  The filter maps a list of
 * package names to a bitmap of app uids (10000..19999, indexed by uid % 100000) and makes those
 * four calls answer -ESRCH for filtered targets; a process may always ask about its own uid.
 * Names are kept beside the bitmap and re-resolved from /data/system/packages.list by a worker,
 * because a reinstall changes the uid.  Upstream edits the four syscall bodies; here the
 * predicate runs in sys_call_table wrappers before the original entry.
 * The supercall runs in the sender's task_work, so name resolution uses that process's
 * credentials (FinaSU exports no ksu domain to switch to).
 */
#include <linux/module.h>
#include <linux/types.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/cred.h>
#include <linux/slab.h>		/* kvmalloc()/kvfree() on 6.1+ */
#include <linux/mm.h>		/* kvmalloc()/kvfree() on 5.10-5.15 */
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/bitmap.h>
#include <linux/string.h>
#include <linux/kernel.h>		/* ULONG_MAX */
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/rcupdate.h>
#include <linux/workqueue.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <asm/unistd.h>
#include "susfs_abi.h"
#include "susfs_log.h"
#include "susfs.h"		/* susfs_expose_proc */
#include "symbol_resolver.h"	/* filp_open / kernel_read: resolved by name, not linked */
#include "susfs_fp_hook.h"
#include "susfs_puid.h"
#include "ksu_allow_gate.h"	/* susfs_control_visible(): the node gate is su's own */
#include "susfs_samsung_cred.h"	/* cred references go through the KDP pair */
#include "susfs_appuid.h"

/* uapi/linux/ioprio.h and uapi/linux/resource.h.  Spelled out instead of included for the same
 * reason the AArch32 table numbers are spelled out in susfs_create_gate.c: these are the values the
 * kernel's own switch statements compare against, and they must not drift with a header.
 */
#define PUID_IOPRIO_WHO_USER	3
#define PUID_PRIO_USER		2

/* The AArch32 side.  The two tables do not share a numbering, and these four are a different
 * number there: arch/arm64/include/asm/unistd32.h:641-644 (ioprio_set 314, ioprio_get 315) and
 * :205-208 (getpriority 96, setpriority 97).  Written out for the reason struct susfs_fp_hook
 * spells out every compat index: a native number put into a compat index is a different syscall
 * (native 314/315/96/97 are not these).
 */
#define COMPAT_IOPRIO_SET_NR	314
#define COMPAT_IOPRIO_GET_NR	315
#define COMPAT_SETPRIORITY_NR	97
#define COMPAT_GETPRIORITY_NR	96

enum puid_hook_id {
	PUID_HOOK_IOPRIO_SET = 0,
	PUID_HOOK_IOPRIO_GET,
	PUID_HOOK_SETPRIORITY,
	PUID_HOOK_GETPRIORITY,
	PUID_HOOK_COUNT,
};

static struct susfs_uid_filter susfs_priority_uid_filter = {
	.lock = __MUTEX_INITIALIZER(susfs_priority_uid_filter.lock),
};
static struct work_struct puid_refresh_work;


static struct proc_dir_entry *puid_proc_entry;

static void puid_refresh_work_fn(struct work_struct *work)
{
	susfs_appuid_refresh(&susfs_priority_uid_filter, "priority_uid_filter_bitmap",
			     "the uids of the priority uid filter are resolved again");
}

/*
 * Resolves the uids of the stored app package names again in the background, because a reinstall
 * changes an app's uid.  A second request while one is queued or running is dropped: the work item
 * reads the names from under the mutex when it runs, so it already sees the newest list.
 */
void susfs_parse_priority_app_strings(void)
{
	if (atomic_cmpxchg(&susfs_priority_uid_filter.refresh_running, 0, 1))
		return;

	schedule_work(&puid_refresh_work);
}

/*
 * Lockless lookup for the getpriority/setpriority syscall path.
 * Returns true if the uid is hidden by the priority uid filter.
 * The caller holds rcu_read_lock().
 */
bool susfs_is_priority_uid_filtered(uid_t uid)
{
	return susfs_uid_filter_has(&susfs_priority_uid_filter,
				    susfs_uid_app_id(uid));
}

/* ---- the four guards ---- */

/* ioprio_set/ioprio_get, IOPRIO_WHO_USER branch (block/ioprio.c:123-131, :220-228). */
static bool puid_ioprio_user_filtered(int which, int who)
{
	kuid_t uid;

	if (which != PUID_IOPRIO_WHO_USER || !who)
		return false;
	if (current_uid().val < SUSFS_UID_FILTER_MIN_UID)
		return false;

	uid = make_kuid(current_user_ns(), (uid_t)who);
	if (!uid_valid(uid))
		return false;

	return susfs_is_priority_uid_filtered(uid.val);
}

/* setpriority/getpriority, PRIO_USER branch (kernel/sys.c:252-258, :324-330).  A process may
 * always ask about its own uid, so the target has to differ from the caller's first.
 */
static bool puid_prio_user_filtered(int which, int who)
{
	/* No reference is taken: current's own credentials cannot go away under it, and this
	 * runs on every getpriority/setpriority call, where a KDP usecount write would be both
	 * a leak (nothing here would drop it) and needless traffic to EL2.
	 */
	const struct cred *cred = current_cred();
	kuid_t uid;

	if (which != PUID_PRIO_USER || !who)
		return false;
	if (cred->uid.val < SUSFS_UID_FILTER_MIN_UID)
		return false;

	uid = make_kuid(cred->user_ns, (uid_t)who);
	if (!uid_valid(uid) || uid_eq(uid, cred->uid))
		return false;

	return susfs_is_priority_uid_filtered(uid.val);
}

/* Where susfs_fp_install() leaves the entry it replaced.  One slot per hook and table, so a
 * wrapper reads its own original without walking the hook table (same shape as
 * susfs_create_gate.c's susfs_create_orig_slot()).
 */
static susfs_syscall_fn_t puid_orig_native[PUID_HOOK_COUNT];
static susfs_syscall_fn_t puid_orig_compat_slot[PUID_HOOK_COUNT];

static susfs_syscall_fn_t *puid_orig_slot(enum puid_hook_id id)
{
	return &puid_orig_native[id];
}

static susfs_syscall_fn_t *puid_orig_compat_slot_of(enum puid_hook_id id)
{
	return &puid_orig_compat_slot[id];
}

static susfs_syscall_fn_t puid_orig(enum puid_hook_id id)
{
	return READ_ONCE(*puid_orig_slot(id));
}

static susfs_syscall_fn_t puid_orig_compat(enum puid_hook_id id)
{
	return READ_ONCE(*puid_orig_compat_slot_of(id));
}

/* The answer upstream's guard produces: all four bodies have set ret/error to -ESRCH before the
 * switch, and the guard's break/goto lands on that value, i.e. the filtered uid looks like a uid
 * with no processes.
 *
 * The one visible difference from running the guard inside the body: ioprio_set's capability check
 * (ioprio_check_cap) runs BEFORE upstream's guard and rejects a real-time or idle class with -EPERM
 * for a caller without CAP_SYS_ADMIN, where the wrapper has already answered -ESRCH.  For the
 * classes an app can actually ask for (BE, and the default) the two agree, and -ESRCH conceals at
 * least as much as -EPERM would; a caller that gets -EPERM here would have learnt nothing either
 * way.
 */
#define PUID_REJECT (-ESRCH)

/* The eight entries are one body: they differ only in which syscall they answer for and which
 * guard runs, so a hand written copy per entry would be eight places for the same bug.
 * __nocfi/noinline stay because susfs_fp_install() stores the wrapper's address in a callable slot,
 * and the call has to arrive at that address rather than at an inlined copy of it.
 */
#define PUID_WRAPPER(fn, get_orig, hook, guard)				\
	static __nocfi noinline long fn(const struct pt_regs *regs)	\
	{								\
		susfs_syscall_fn_t orig = get_orig(hook);		\
		bool reject;						\
									\
		if (!orig)						\
			return -ENOSYS;					\
		rcu_read_lock();					\
		reject = guard((int)regs->regs[0], (int)regs->regs[1]);	\
		rcu_read_unlock();					\
		if (reject)						\
			return PUID_REJECT;				\
		return orig(regs);					\
	}

/* The 32-bit entries take the same arguments, sign-extended into the same registers, so the same
 * guards apply; only the table the original is read from differs.
 */
PUID_WRAPPER(puid_wrap_ioprio_set, puid_orig, PUID_HOOK_IOPRIO_SET,
	     puid_ioprio_user_filtered)
PUID_WRAPPER(puid_wrap_ioprio_get, puid_orig, PUID_HOOK_IOPRIO_GET,
	     puid_ioprio_user_filtered)
PUID_WRAPPER(puid_wrap_setpriority, puid_orig, PUID_HOOK_SETPRIORITY,
	     puid_prio_user_filtered)
PUID_WRAPPER(puid_wrap_getpriority, puid_orig, PUID_HOOK_GETPRIORITY,
	     puid_prio_user_filtered)
PUID_WRAPPER(puid_wrap_ioprio_set_compat, puid_orig_compat, PUID_HOOK_IOPRIO_SET,
	     puid_ioprio_user_filtered)
PUID_WRAPPER(puid_wrap_ioprio_get_compat, puid_orig_compat, PUID_HOOK_IOPRIO_GET,
	     puid_ioprio_user_filtered)
PUID_WRAPPER(puid_wrap_setpriority_compat, puid_orig_compat, PUID_HOOK_SETPRIORITY,
	     puid_prio_user_filtered)
PUID_WRAPPER(puid_wrap_getpriority_compat, puid_orig_compat, PUID_HOOK_GETPRIORITY,
	     puid_prio_user_filtered)

static struct susfs_fp_hook puid_hooks[PUID_HOOK_COUNT] = {
	{ .nr = __NR_ioprio_set, .nr_compat = COMPAT_IOPRIO_SET_NR,
	  .name = "puid/ioprio_set", .sym = "__arm64_sys_ioprio_set",
	  .wrapper = puid_wrap_ioprio_set, .wrapper_compat = puid_wrap_ioprio_set_compat },
	{ .nr = __NR_ioprio_get, .nr_compat = COMPAT_IOPRIO_GET_NR,
	  .name = "puid/ioprio_get", .sym = "__arm64_sys_ioprio_get",
	  .wrapper = puid_wrap_ioprio_get, .wrapper_compat = puid_wrap_ioprio_get_compat },
	{ .nr = __NR_setpriority, .nr_compat = COMPAT_SETPRIORITY_NR,
	  .name = "puid/setpriority", .sym = "__arm64_sys_setpriority",
	  .wrapper = puid_wrap_setpriority, .wrapper_compat = puid_wrap_setpriority_compat },
	{ .nr = __NR_getpriority, .nr_compat = COMPAT_GETPRIORITY_NR,
	  .name = "puid/getpriority", .sym = "__arm64_sys_getpriority",
	  .wrapper = puid_wrap_getpriority, .wrapper_compat = puid_wrap_getpriority_compat },
};

/* ---- /proc/susfs_priority_uid_filter ---- */

/* An all-empty list - what a "clear" leaves behind - would otherwise print as a bare
 * "names=," and read like a list holding one nameless app.
 */
static int puid_proc_show(struct seq_file *m, void *v)
{
	return susfs_appuid_proc_show(m, &susfs_priority_uid_filter, "uids");
}

	/* root-only, like every other control node: 0777 is what makes the node hard to
	 * find, the list names the apps whose uid probes are answered -ESRCH is what keeps it root's.
	 */
	SUSFS_PROC_ONE_OPEN(puid_proc, puid_proc_show)

/* "set <pkg,pkg>", "refresh", "clear".
 * "clear" is this port's spelling of upstream's empty filtered set: upstream rejects an empty
 * command payload, and the only way to clear the bitmap through the ABI is a list of empty items
 * (","), which its parser tolerates.  Both end at the same bitmap - one with no bit set.
 */
static ssize_t puid_proc_write(struct file *file, const char __user *ubuf,
				size_t count, loff_t *ppos)
{
	return susfs_appuid_proc_write(&susfs_priority_uid_filter, ubuf, count,
					susfs_parse_priority_app_strings,
					"priority_uid_filter_bitmap");
}

static const struct proc_ops puid_proc_ops = {
	.proc_open = puid_proc_open,
	.proc_read = seq_read,
	.proc_write = puid_proc_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

int susfs_puid_init(void)
{
	int installed = 0;
	int rc;
	int i;

	/* Both filters read the same package database, so the two symbols are resolved once.*/
	(void)susfs_appuid_init();

	INIT_WORK(&puid_refresh_work, puid_refresh_work_fn);


	/* The wrappers are installed unconditionally: the supercall that fills the bitmap can arrive
	 * before or after this layer, and an entry that is not there is a syscall that answers the
	 * kernel's own way.  susfs_fp_install() resolves the slots itself.
	 */
	for (i = 0; i < (int)PUID_HOOK_COUNT; i++) {
		puid_hooks[i].orig_slot = puid_orig_slot((enum puid_hook_id)i);
		puid_hooks[i].orig_slot_compat = puid_orig_compat_slot_of((enum puid_hook_id)i);

		rc = susfs_fp_install(&puid_hooks[i]);
		if (rc) {
			pr_warn("puid: %s not installed (%d) - that syscall answers the kernel's own way\n",
				puid_hooks[i].name, rc);
			continue;
		}
		installed++;
	}
	if (!installed) {
		pr_warn("puid: none of the %u priority uid filter entries could be installed\n",
			(unsigned int)PUID_HOOK_COUNT);
		return -ENOENT;
	}

	if (susfs_expose_proc) {
		/* 0777 on purpose, see the note on the sus_path node: the handler answers
		 * -ENOENT to a non-root caller, where 0600 would be refused by DAC with
		 * -EACCES and so reveal that the node exists.
		 */
		puid_proc_entry = proc_create("susfs_priority_uid_filter", 0777, NULL,
					      &puid_proc_ops);
		if (!puid_proc_entry)
			pr_warn("proc_create(susfs_priority_uid_filter) failed\n");
	}

	SUSFS_LOGI("puid armed: %d of %u entries return -ESRCH for filtered app uids\n",
		   installed, (unsigned int)PUID_HOOK_COUNT);
	return 0;
}

void susfs_puid_exit(void)
{
	int armed = 0;
	int i;

	/* The worker must not come back after the wrappers are gone: it publishes into the same
	 * table the readers use.
	 */
	cancel_work_sync(&puid_refresh_work);
	atomic_set(&susfs_priority_uid_filter.refresh_running, 0);

	for (i = 0; i < (int)PUID_HOOK_COUNT; i++) {
		if (!puid_hooks[i].installed)
			continue;
		susfs_fp_remove(&puid_hooks[i]);
		armed++;
	}
	if (armed)
		susfs_fp_drain();

	if (puid_proc_entry) {
		proc_remove(puid_proc_entry);
		puid_proc_entry = NULL;
	}

	susfs_appuid_release(&susfs_priority_uid_filter);
}

static const struct susfs_uid_filter_cmd puid_cmd = {
	.filter = &susfs_priority_uid_filter,
	.bitmap_name = "priority_uid_filter_bitmap",
	.log_name = "CMD_SUSFS_SET_PRIORITY_UID_FILTER",
	.set_msg = "the priority uid filter is set",
	.refresh = susfs_parse_priority_app_strings,
};

/* supercall: CMD_SUSFS_SET_PRIORITY_UID_FILTER */
void susfs_set_priority_uid_filter(void __user **user_info)
{
	/* The shared entry reads the payload through this mirror struct, so the two must still be
	 * the same two fields in the same order.
	 */
	BUILD_BUG_ON(sizeof(struct susfs_uid_filter_payload) !=
		     sizeof(struct st_susfs_priority_uid_filter));

	susfs_appuid_set_from_user(user_info, &puid_cmd);
}
