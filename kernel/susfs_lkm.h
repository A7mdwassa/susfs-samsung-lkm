/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_LKM_H
#define __SUSFS_LKM_H

#include <linux/types.h>

/* The module's own name.  The /sys/module directory and the modinfo name are both the module file
 * name, so the self-hide rule has to use this and not a literal.
 */
#define SUSFS_LKM_MODULE_NAME "susfs_samsung_lkm"
#define SUSFS_LKM_SYSFS_DIR   "/sys/module/" SUSFS_LKM_MODULE_NAME

/* The build's version string.  It lives here rather than in susfs_main.c because imports_guard.c
 * reports it when it refuses a load - and that happens before susfs_main.c prints its banner.
 */
#define SUSFS_LKM_VERSION "2.4.0-gki"

#endif /* __SUSFS_LKM_H */
