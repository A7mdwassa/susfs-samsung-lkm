/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_RKP_H
#define __SUSFS_RKP_H

/*
 * Samsung RKP-aware function replacement.
 *
 * RKP refuses ksu_patch_text()'s write to a table slot, so this redirects the callers instead: a
 * branch at the entry of the function the slot points at, which every caller - the table included -
 * follows.
 *
 * The stub is a wrapper, not a copy: it runs the displaced instruction and continues in the
 * original, since calling the original address would re-enter the branch.  It belongs to no module,
 * so it must be reached with a plain call, and callers of it are marked __nocfi.
 */

#include <linux/types.h>

/* Detects RKP once.  Never fails the caller: a kernel without it keeps the plain routes. */
int susfs_rkp_init(void);
void susfs_rkp_exit(void);

/* True once RKP was seen; the branch route is only usable then. */
bool susfs_rkp_active(void);

/*
 * Replace the function @dst points at with the function @src points at.
 * Both are pointers to function pointers, matching ksu_patch_text()'s shape.
 * 0 on success, a negative errno otherwise; every failure is logged here and leaves the
 * kernel exactly as it was found.
 */
int susfs_rkp_branch_patch(void *dst, void *src);

/*
 * As above, and on success also publishes the callable entry for the displaced original into
 * *@callthru (when not NULL), before the branch becomes reachable: a caller holding the original
 * pointer would otherwise call the branch and re-enter the replacement forever.
 */
int susfs_rkp_branch_patch_callthru(void *dst, void *src, void **callthru);

/* Callable entry for the function that was branch-patched, or NULL if it was not. */
void *susfs_rkp_get_stub(void *fn);

#endif /* __SUSFS_RKP_H */
