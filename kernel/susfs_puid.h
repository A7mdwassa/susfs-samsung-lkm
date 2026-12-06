/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_puid.h - the 2.4.0 priority uid filter (CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER).
 *
 * Declarations only; susfs_puid.c carries the reasoning behind each entry.
 */
#ifndef __SUSFS_PUID_H
#define __SUSFS_PUID_H

#include <linux/types.h>

struct pt_regs;

/* Layer entry points: install/remove the four syscall wrappers. */
int susfs_puid_init(void);
void susfs_puid_exit(void);

/* CMD_SUSFS_SET_PRIORITY_UID_FILTER.  Same signature and writeback as upstream
 * (fs/susfs.c:1585-1699).
 */
void susfs_set_priority_uid_filter(void __user **user_info);

/* Re-resolve the stored package names in the background.  Upstream hands this to KernelSU, which
 * calls it when a package is installed or removed (upstream 2.4.0 only declares it, in its own
 * susfs.h:246, and has no caller); here it is reached through the proc node's "refresh".
 */
void susfs_parse_priority_app_strings(void);

/* Lockless lookup for the getpriority/setpriority path: true when the uid is filtered.  Callers
 * hold rcu_read_lock() for the duration of the query (upstream runs inside the syscall, which
 * already does).
 */
bool susfs_is_priority_uid_filtered(uid_t uid);

#endif /* __SUSFS_PUID_H */
