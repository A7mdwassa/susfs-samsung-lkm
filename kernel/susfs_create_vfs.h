/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_create_vfs.h - the create family's VFS primitives
 *
 * Physical layer: symbol resolution and the VFS calls the create gate needs.
 * The op contract lives in susfs_create_op.h.
 */

#ifndef __SUSFS_CREATE_VFS_H
#define __SUSFS_CREATE_VFS_H

#include <linux/types.h>

/*
 * Readiness of the physical layer.  The gate must not install entries it cannot serve: a create
 * that reaches an unresolved helper faults inside the kernel instead of answering, which is worse
 * than leaving the create family on the kernel's own answer (upstream issue #232).
 */
#define SUSFS_CREATE_VFS_OK		0	/* every helper native */
#define SUSFS_CREATE_VFS_FALLBACK	1	/* qstr lookup via lookup_one_len() */
#define SUSFS_CREATE_VFS_UNAVAILABLE	(-1)	/* nothing usable: do not arm the gate */

int susfs_create_vfs_init(void);

#endif /* __SUSFS_CREATE_VFS_H */
