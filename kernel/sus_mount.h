/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUS_MOUNT_H
#define __SUS_MOUNT_H

#include <linux/types.h>

struct mount;
struct super_block;
struct vfsmount;

/*
 * The sus_mount control node: decides WHICH mounts count as ours (the on/off switch stays the
 * hide_sus_mnts_for_non_su_procs supercall); root-only, ENOENT for everyone else through
 * sus_path.
 */
#define SUSFS_HIDE_MOUNTS_NODE "/proc/susfs_hide_mounts"

int susfs_sus_mount_init(void);
void susfs_sus_mount_exit(void);
void susfs_sus_mount_supercall(void __user **arg);

/* The mount-table id of the mount @live belongs to, or 0 when it is not on the
 * caller's namespace list (see sus_mount.c for why the container is not enough).
 */
int sus_mount_mnt_id_for_live(const struct vfsmount *live);

/* Drop the id/identity records keyed by @sb's device; no-op while disabled. */
void sus_mount_sb_down(struct super_block *sb);

/*
 * The vfsmount the kernel uses for @m.  Samsung KDP leaves the embedded copy
 * zero, so every reader must go through this instead of &m->mnt.
 */
struct vfsmount *sus_mount_live_mnt(struct mount *m);

#endif /* __SUS_MOUNT_H */
