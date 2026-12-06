/* SPDX-License-Identifier: GPL-2.0-only */
/* sus_path uid filter (upstream 95cfbcb, "Add sus_path_uid_filter feature").
 *
 * The inverse of the priority filter: instead of naming the apps whose uids are hidden, this names
 * the apps that ARE allowed to see a hidden path.  Every other app uid in [10000, 19999] stops
 * seeing it - and so do the shared system/oem uids in [20000, 89999], which upstream treats the
 * same way - so adding a path hides it from every one of them until it is named here.  Root and
 * system uids below 10000, and everything above 89999 (the isolated ids), keep seeing it.
 *
 * sus_path asks one question per lookup (susfs_is_uid_allowed_for_sus_path) and nothing else; the
 * path list, its lifetime and the dirent side stay where they are.
 */
#ifndef _SUSFS_SPUID_H_
#define _SUSFS_SPUID_H_

#include <linux/types.h>

int susfs_spuid_init(void);
void susfs_spuid_exit(void);

/* CMD_SUSFS_SET_SUS_PATH_UID_FILTER: the supercall payload is a comma separated list of the apps
 * that may see sus paths.  "," clears the list, which hides every sus path from every app.
 */
void susfs_set_sus_path_uid_filter(void __user **user_info);

/* Re-resolves the stored names in the background (a reinstall changes an app's uid).  Dropped while
 * one is queued or running.
 */
void susfs_parse_sus_path_app_strings(void);

/* True once the layer is armed, i.e. the package list was reachable at init.  sus_path
 * switches to the upstream allow-list rule only then: a filter that cannot resolve names
 * must not silently blind every app.
 */
bool susfs_spuid_ready(void);

/* The one question sus_path asks.  Lockless; the caller holds rcu_read_lock(). */
bool susfs_is_uid_allowed_for_sus_path(uid_t uid);

#endif /* _SUSFS_SPUID_H_ */
