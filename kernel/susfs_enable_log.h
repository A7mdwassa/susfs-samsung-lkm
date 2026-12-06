/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_ENABLE_LOG_H
#define __SUSFS_ENABLE_LOG_H

#include <linux/types.h>

int susfs_enable_log_init(void);
void susfs_enable_log_exit(void);
bool susfs_log_enabled(void);
void susfs_enable_log_supercall(void __user **arg);

#endif /* __SUSFS_ENABLE_LOG_H */
