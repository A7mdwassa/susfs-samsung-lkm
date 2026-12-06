/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_IMPORTS_H
#define __SUSFS_IMPORTS_H

#include <linux/types.h>

/* Refuse to load when this image's imported symbol addresses are not kernel addresses, i.e. when
 * the loader that put it in did not absolutize them.  Returns 0 when they are all filled in,
 * -EINVAL otherwise (and prints which ones are missing).  Called first in susfs_init().  How much
 * of the table that really covers depends on the variant (see imports_guard.c), and for
 * param_ops_* a refusal cannot prevent the panic that follows - it only puts the reason in the
 * log first.
 */
int susfs_imports_guard(void);

/* Second half of the same check, called once the symbol resolver is up: every import flagged
 * compare - the ten data imports, see imports_guard.c - whose name kallsyms has exactly once must
 * hold that address, so an image absolutized from the wrong symbol table (a stale kallsyms, or the
 * wrong occurrence of a duplicate name) is refused as well.  The function imports are not compared:
 * in the LLVM-CFI builds &name is a module-local stub there.
 */
int susfs_imports_crosscheck(void);

/* Wait until no task can still be inside a window it entered before this call - a kprobe
 * handler, or boot_config_proc_show()'s seq_puts().  synchronize_rcu() is NOT enough for
 * either (neither runs in an RCU read-side section); see lsm_hook.c.  Sleeps.
 */
void susfs_wait_for_readers(void);

/* ---- module parameters vs. the import guard ----------------------------------------------------
 * module_param_cb()'s setters run during load_module()'s parse_args(), i.e. BEFORE susfs_init() has
 * reached susfs_imports_guard() and before any layer is up.  A setter that applied its value right
 * there calls into imports the guard's table covers (kern_path/ihold, _raw_spin_lock_irqsave,
 * mutex_lock, ...), and a loader that left one of them at zero - its System.map had no such export,
 * so the rewrite skipped it - makes that call jump to address 0 before anything could refuse the
 * load.  Each of sus_mount.c, sus_path.c and susfs_hide_syms.c therefore validates the shape in the
 * setter, caches the raw value, and applies it from the layer's init once the guard has passed; a
 * <layer>_ready flag marks the point after which the setter applies live, and a <layer>_param_lock
 * orders "cache the value" against "apply the cached value".
 *
 * One entry of that table is still reached from the setters on purpose: the mutex itself.  It is not
 * removable by a local change - it is what orders the two paths, and the other mutual-exclusion
 * primitives available here (_raw_spin_lock*, __rcu_read_*) are in that table too.  Closing it needs
 * a lock-free publication of the cached value (store, then re-check the ready flag and apply live),
 * which is a change of its own.
 *
 * The guard's table is not the whole import set either: ordinary exports such as strscpy/kvmalloc are
 * the loader's and the build-time System.map gate's business, so the validation in a setter may use
 * them.
 */
#endif /* __SUSFS_IMPORTS_H */
