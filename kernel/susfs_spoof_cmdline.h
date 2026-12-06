/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_SPOOF_CMDLINE_H
#define __SUSFS_SPOOF_CMDLINE_H

#include <linux/types.h>

int susfs_spoof_cmdline_init(void);
void susfs_spoof_cmdline_exit(void);
void susfs_spoof_cmdline_supercall(void __user **arg);

#endif /* __SUSFS_SPOOF_CMDLINE_H */
