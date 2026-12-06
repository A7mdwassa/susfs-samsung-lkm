/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Probe slots for tools/susfs_insmod.c -p.  Nothing in the kernel reads this
 * file; it is the list of entries this fork decides about, written as one macro
 * so a slot cannot be added in the tool and forgotten in the report.
 *
 * X(enum_name, kallsyms_name): append only.  A slot whose symbol is missing on
 * some KMI simply stays 0 and is reported as "cannot install", never as a hit.
 *
 * The three groups answer three different questions:
 *   syscalls      - an entry we patch in sys_call_table: does the call arrive?
 *   security_*    - a dispatcher that FULL LTO may have inlined into its only
 *                   caller: 0 here means the out-of-line copy is dead, and
 *                   arming it would never fire;
 *   selinux_*     - the implementation the dispatcher calls through a pointer,
 *                   which LTO cannot devirtualise: expected to be live even when
 *                   the dispatcher above it is dead.
 */
#ifndef _SUSFS_PROBE_SLOTS_H
#define _SUSFS_PROBE_SLOTS_H

#define SUSFS_HOOK_SLOTS(X)						\
	X(KSTAT_NEWFSTATAT,		__arm64_sys_newfstatat)		\
	X(KSTAT_FSTAT,			__arm64_sys_fstat)		\
	X(KSTAT_STATX,			__arm64_sys_statx)		\
	X(KSTATFS_STATFS,		__arm64_sys_statfs)		\
	X(KSTATFS_FSTATFS,		__arm64_sys_fstatfs)		\
	X(DIRENT_GETDENTS64,		__arm64_sys_getdents64)		\
	X(SUPERCALL_REBOOT,		__arm64_sys_reboot)		\
	X(OPATH_OPENAT,			__arm64_sys_openat)		\
	X(OPATH_OPENAT2,		__arm64_sys_openat2)		\
	X(ARM64_SYS_NEWUNAME,		__arm64_sys_newuname)		\
	X(SEC_INODE_PERMISSION,		security_inode_permission)	\
	X(SEC_INODE_GETATTR,		security_inode_getattr)		\
	X(SEC_SB_STATFS,		security_sb_statfs)		\
	X(SELINUX_INODE_PERMISSION,	selinux_inode_permission)	\
	X(SELINUX_INODE_GETATTR,	selinux_inode_getattr)		\
	X(SELINUX_SB_STATFS,		selinux_sb_statfs)		\
	X(SELINUX_INODE_UNLINK,		selinux_inode_unlink)		\
	X(VFS_GETATTR,			vfs_getattr)			\
	X(VFS_OPEN,			vfs_open)			\
	X(SHOW_MAP_VMA,			show_map_vma)			\
	X(MAP_FILES_GET_LINK,		map_files_get_link)		\
	X(KERNEL_CLONE,			kernel_clone)

#endif /* _SUSFS_PROBE_SLOTS_H */
