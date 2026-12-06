/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_CONTROL_H
#define __SUSFS_CONTROL_H

#include <linux/types.h>

/* `owner_nonce=` on the load line: which userspace instance loaded this ko.  Diagnostic -
 * the module name already refuses a second load - so it answers "who may unload me", not
 * "may you load me".  Reported by /proc/susfs_status.
 */
#define SUSFS_OWNER_NONCE_LEN 128
extern char susfs_owner_nonce[SUSFS_OWNER_NONCE_LEN];

/* `expose_proc=` on the load line.  Defaults to TRUE; susfs_control_node_allowed() (susfs.h) is
 * where the second condition lives.
 */
extern bool susfs_expose_proc;

/* A carrier that refused to install is invisible in the layer table: the layer still reports
 * up, so /proc/susfs_status has to name the one that declined and the errno it got.  One
 * place records them (susfs_fp_hook.c, lsm_hook.c), one node prints them.
 */
void susfs_note_denied(const char *what, int err);
void susfs_clear_denied(const char *what);
void susfs_denied_report(unsigned int *count, const char **what, int *err);

/* A /proc node's open method is the same two steps in every file that adds one: the gate, then
 * single_open() with no data pointer.  One macro keeps the thirteen from drifting apart - they had
 * already grown four slightly different four-line bodies.
 */
struct file;
struct inode;
struct seq_file;

int susfs_control_single_open(struct file *file, int (*show)(struct seq_file *, void *));

#define SUSFS_PROC_ONE_OPEN(name, show)					\
	static int name##_open(struct inode *inode, struct file *file)	\
	{								\
		(void)inode;						\
		return susfs_control_single_open(file, show);		\
	}

#endif /* __SUSFS_CONTROL_H */
