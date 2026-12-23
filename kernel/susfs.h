/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_H
#define __SUSFS_H

#include <linux/string.h>
#include <linux/err.h>	/* IS_ERR */
#include <linux/mm.h>	/* PAGE_SIZE */
#include <linux/percpu.h>	/* per-CPU diagnostic counters */

struct inode;
struct path;

/*
 * <linux/magic.h> is absent from these trees and the uapi copy does not define FUSE, so the one
 * magic this module compares against is spelled once, here.
 */
#ifndef FUSE_SUPER_MAGIC
#define FUSE_SUPER_MAGIC 0x65735546
#endif

#include "susfs_lkm.h"
#include "susfs_control.h"
#include "susfs_imports.h"
#include "susfs_supercall.h"
#include "sus_path.h"
#include "sus_dirent.h"
#include "susfs_hide_syms.h"
#include "sus_mount.h"
#include "sus_map.h"
#include "susfs_kstat.h"
#include "susfs_uname.h"
#include "susfs_open_redirect.h"
#include "susfs_avc_spoof.h"
#include "susfs_spoof_cmdline.h"
#include "susfs_enable_log.h"
#include "susfs_create_gate.h"
#include "susfs_puid.h"
#include "susfs_spuid.h"
#include "susfs_opath.h"

/*
 * A kernel pointer taken out of a kprobe register, checked before dereference: single_open()'s
 * fake inode is (void *)1 and a kretprobe hands that sentinel over as "the argument" - the
 * sus_map vma probe panicked on exactly that (fault address 0xa1) until this test existed.  Every
 * kernel object lives above the first page, so "< PAGE_SIZE" covers a sentinel and a garbage
 * register too, and IS_ERR() covers error pointers; user pointers must NOT go through it.
 */
static inline bool susfs_ptr_plausible(const void *p)
{
	return (unsigned long)p >= PAGE_SIZE && !IS_ERR(p);
}

/*
 * Bind a fixed-size ABI pathname field to a C string safely: char[N] pathname fields a caller
 * need not NUL-terminate, and strlen()/strcmp()/kern_path() on one walks off the end of the
 * struct, which lives on OUR kernel stack.  Every consumer of an ABI pathname goes through this
 * first.
 */
static inline bool susfs_abi_path_ok(const char *field, size_t size)
{
	return strnlen(field, size) < size;
}

/* Sum a per-CPU diagnostic counter; a concurrent read may trail the increments. */
static inline u64 susfs_pcpu_sum_u64(u64 __percpu *p)
{
	u64 sum = 0;
	int cpu;

	for_each_possible_cpu(cpu)
		sum += *per_cpu_ptr(p, cpu);
	return sum;
}

/*
 * Whether a 0777 /proc/susfs_* control node may be created.  Two independent conditions, neither
 * optional: susfs_expose_proc (the operator opted in) and sus_path_lsm_active() (with 0777 DAC
 * passes every caller, so only the LSM layer can still answer ENOENT for an app).  This gates
 * node CREATION ONLY, never hook registration: an earlier revision returned early from the
 * feature inits on !susfs_expose_proc, which silently disabled sus_kstat's tracepoint and
 * kretprobe.
 */
static inline bool susfs_control_node_allowed(void)
{
	return susfs_expose_proc && sus_path_lsm_active();
}

#endif
