// SPDX-License-Identifier: GPL-2.0-only

/* Refuse to load when the imported symbol addresses were not filled in.
 *
 * Every import is a strong SHN_UNDEF entry and the kernel does not export all of them, so the
 * image is normally absolutized by ksud insmod / the bundled susfs_insmod.  A loader that cannot
 * find a name may continue with zero, and whether that is noticed depends on how the name is
 * reached: ADR_PREL_PG_HI21 overflows and is refused, a branch may be rescued by a PLT veneer,
 * and ABS64-only (data) references are taken as zero - fatal for param_ops_*, where
 * destroy_params() dereferences params->ops->free unchecked.
 * Every entry below is checked before anything else in init runs.  In LLVM-CFI builds &func is a
 * module-local stub, so only data entries are checkable here; for functions the loader and the
 * build-time System.map assertion are the defence.  Only names imported by every variant are
 * listed, or this guard becomes a new unresolved symbol.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/delay.h>
#include <linux/kstrtox.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/kprobes.h>
#include <linux/ratelimit.h>
#include <linux/tracepoint.h>
#include <linux/stop_machine.h>
#include <linux/task_work.h>
#include <linux/workqueue.h>
#include <linux/security.h>
#include <linux/cred.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/moduleparam.h>
#include <asm/fixmap.h>
#include <asm/memory.h>
#include <trace/events/syscalls.h>
#include "susfs.h"
#include "susfs_log.h"
#include "symbol_resolver.h"

/* The variables the bootconfig and cmdline spoof republish; nothing declares them in a header. */
extern char *saved_boot_config;
extern char *saved_command_line;

struct susfs_import {
	const char *name;
	const void *addr;
	/* Whether &name is the address the loader wrote into the symbol.  It is for data symbols.
	 * For functions it is not, on the LLVM-CFI builds (5.10/5.15): there &f in a data initializer
	 * resolves to a module-local long-branch stub, so only the objects below are cross-checked.
	 * The kCFI builds (6.1+) resolve &f to the loader's address for all 53 entries, so the same
	 * check could cover them too; it stays off until a kCFI device confirms it, because a wrong
	 * comparison here refuses a good load.
	 */
	bool compare;
};

/* Address of the symbol itself, not of what it points at: the loader fills the former. */
#define IMP(n) { #n, (const void *)&n, false }
#define IMP_DATA(n) { #n, (const void *)&n, true }

static const struct susfs_import susfs_imports[] = {
	/* names the loaders exist for: unexported or namespaced */
	IMP_DATA(saved_boot_config),
	IMP_DATA(saved_command_line),
	IMP_DATA(init_mm),
	IMP(kern_path),
	IMP(ihold),
	IMP(iput),
	IMP(path_put),
	/* susfs_opath.c fputs the file it took out of the fd table; fput is EXPORT_SYMBOL'd
	 * (fs/file_table.c), so this is a link-time import like the four above and not one of the
	 * by-name lookups (its two companions fget_raw/close_fd_get_file are resolved at runtime
	 * and therefore never appear here).
	 */
	IMP(fput),
	/* susfs_puid.c: the credentials the package-name refresh replays, and the file it reads the
	 * list from.  filp_open and kernel_read are deliberately absent - that file resolves them by
	 * name instead of linking them, like every other import that is not exported on all three
	 * targets.
	 */
	IMP(override_creds),
	IMP(revert_creds),
	IMP(filp_close),
	IMP(cancel_work_sync),
	IMP(task_work_add),
	IMP(__set_fixmap),
	IMP_DATA(memstart_addr),
	IMP_DATA(arm64_use_ng_mappings),
	IMP(copy_to_kernel_nofault),
	IMP(security_secctx_to_secid),
	IMP(stop_machine),
	IMP_DATA(__tracepoint_sys_exit),
	IMP(tracepoint_probe_register),
	IMP(tracepoint_probe_unregister),
	IMP(register_kprobe),
	IMP(unregister_kprobe),
	IMP(register_kretprobe),
	IMP(unregister_kretprobe),
	IMP_DATA(param_ops_bool),
	IMP_DATA(param_ops_int),
	IMP_DATA(param_ops_string),
	IMP_DATA(param_ops_ulong),
	/* the control nodes and their readers */
	IMP(proc_create),
	IMP(proc_remove),
	IMP(single_open),
	IMP(single_release),
	IMP(seq_printf),
	IMP(seq_read),
	IMP(seq_write),
	IMP(seq_lseek),
	IMP(kstrdup),
	IMP(kstrtoll),
	IMP_DATA(kmalloc_caches),
	IMP(mutex_lock),
	IMP(mutex_trylock),
	IMP(mutex_unlock),
	IMP(_raw_spin_lock),
	IMP(_raw_spin_lock_irqsave),
	IMP(_raw_spin_unlock),
	IMP(_raw_spin_unlock_irqrestore),
	IMP(__rcu_read_lock),
	IMP(__rcu_read_unlock),
	IMP(__put_cred),
	IMP(strnlen_user),
	IMP(___ratelimit),
	/* copy_to_user()'s check_object_size() is an empty inline without this option, so the
	 * out-of-line helper is neither referenced nor present, and listing it unconditionally
	 * makes this guard the unresolved symbol it exists to catch.
	 */
#ifdef CONFIG_HARDENED_USERCOPY
	IMP(__check_object_size),
#endif
	IMP(queue_delayed_work_on),
	IMP(cancel_delayed_work_sync),
	IMP(delayed_work_timer_fn),
	IMP(synchronize_rcu),
	IMP(msleep),
	/* The hide gates keep a module notifier so that the KernelSU they resolved a symbol from
	 * cannot be unloaded out from under them (see ksu_umount_gate.c and the module's issue #50).
	 * Both are EXPORT_SYMBOL, so a plain insmod resolves them - but this table is what turns a
	 * loader that silently leaves one zero into a refused load instead of a jump to 0.
	 */
	IMP(register_module_notifier),
	IMP(unregister_module_notifier),
};

/* arm64 user and kernel space cannot overlap: every kernel text/data/vmalloc address on a
 * GKI build sits far above this, and a zero-filled or user-space value sits below it.
 * How much of the table this really covers depends on the variant: the 43 function entries hold a
 * module-local stub address in the LLVM-CFI builds (always above the floor, so only the 10 data
 * entries are checked there), and the loader's address in the kCFI builds (all 53 are checked).
 */
#define SUSFS_IMPORT_ADDR_MIN 0xff00000000000000UL

int susfs_imports_guard(void)
{
	unsigned int i, bad = 0;
	bool ops_missing = false;
	const char *first = NULL, *second = NULL, *third = NULL;

	for (i = 0; i < ARRAY_SIZE(susfs_imports); i++) {
		unsigned long a = (unsigned long)susfs_imports[i].addr;

		if (a >= SUSFS_IMPORT_ADDR_MIN)
			continue;
		bad++;
		if (!strncmp(susfs_imports[i].name, "param_ops_", 10))
			ops_missing = true;
		if (!first)
			first = susfs_imports[i].name;
		else if (!second)
			second = susfs_imports[i].name;
		else if (!third)
			third = susfs_imports[i].name;
	}

	if (!bad)
		return 0;

	pr_err("%u of %u imported symbol(s) have no kernel address (%s%s%s%s%s%s) - this image was not absolutized before init_module(). Load it with `ksud insmod` or the bundled `susfs_insmod`, not with a plain `insmod` (or with a loader that continues after an unresolved name): the kernel accepts a zero address here without complaining, and the first call through it jumps to 0. Refusing to load (module version %s).\n",
		   bad, (unsigned int)ARRAY_SIZE(susfs_imports), first ? first : "?",
		   second ? ", " : "", second ? second : "",
		   third ? ", " : "", third ? third : "",
		   bad > 3 ? ", ..." : "", SUSFS_LKM_VERSION);
	if (ops_missing)
		pr_err("note: the names include a param_ops_*, so refusing is not enough to keep this load attempt alive - the kernel frees this module through destroy_params(), which reads ops->free with a NULL ops, and faults. This message is the reason that fault is coming.\n");
	return -EINVAL;
}

/* The second half, called once the symbol resolver is up.  Every image that reaches init has been
 * through the kernel's relocation step, but that only proves an address is non-zero, not that it is
 * the right one.  What can load and still be wrong is a plausibly-valued address that belongs to
 * the wrong symbol - a stale kallsyms snapshot, or the wrong occurrence of a name that kallsyms
 * lists more than once.  For the data symbols this comparison is exact (&name IS the address the
 * loader wrote, measured: patching init_mm to another kernel address shows up here as that
 * address); for functions it is not - see the compare field above.  __nocfi because it calls into
 * the kernel through the resolver's function pointers, and LTO is free to inline that body in
 * here: the attribute has to sit on the function the call site ends up in.
 */
int __nocfi susfs_imports_crosscheck(void)
{
	unsigned long addrs[2];
	unsigned int i, bad = 0, skipped = 0;
	const char *skipped1 = NULL, *skipped2 = NULL, *skipped3 = NULL;

	for (i = 0; i < ARRAY_SIZE(susfs_imports); i++) {
		int n;

		if (!susfs_imports[i].compare)
			continue;
		n = ksu_find_symbol_all(susfs_imports[i].name, addrs, 2);

		/* 0 = this kernel does not have the name (or the resolver could not be bootstrapped),
		 * 2 = the name is ambiguous; in both cases there is nothing to compare against.
		 */
		if (n != 1) {
			skipped++;
			if (!skipped1)
				skipped1 = susfs_imports[i].name;
			else if (!skipped2)
				skipped2 = susfs_imports[i].name;
			else if (!skipped3)
				skipped3 = susfs_imports[i].name;
			continue;
		}
		if (addrs[0] == (unsigned long)susfs_imports[i].addr)
			continue;

		bad++;
		if (bad <= 3)
			pr_err("import %s = 0x%lx but kallsyms has 0x%lx\n",
				   susfs_imports[i].name, (unsigned long)susfs_imports[i].addr, addrs[0]);
	}

	if (skipped)
		pr_warn("%u import(s) were not cross-checked (%s%s%s%s%s%s): this kernel's kallsyms has no such name, lists it more than once, or the resolver is not up\n",
				skipped, skipped1 ? skipped1 : "?", skipped2 ? ", " : "",
				skipped2 ? skipped2 : "", skipped3 ? ", " : "", skipped3 ? skipped3 : "",
				skipped > 3 ? ", ..." : "");

	if (!bad)
		return 0;

	pr_err("%u imported data symbol(s) do not match this kernel's kallsyms - the image was absolutized from the wrong symbol table (a stale /proc/kallsyms, or the wrong occurrence of a name that appears more than once). Load it with `ksud insmod` or the bundled `susfs_insmod` and reload; refusing to load.\n",
		   bad);
	return -EINVAL;
}
