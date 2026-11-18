#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# prune_modules() runs this before deleting the module directory, on every path that can prune -
# including the soft reboot - which is why the unload needs no hook outside the module.  On a cold
# boot the kernel is fresh and the rmmod is a no-op, so this is just the cleanup.
echo "SUSFS uninstall: unloading susfs_samsung_lkm"
MODDIR=${0%/*}
. "$MODDIR/lib.sh" 2>/dev/null
# The trampoline is the one file outside the module directory; take it out here rather than rely on
# its own self-delete.
rm -f /data/adb/post-fs-data.d/susfs-lkm-unload.sh
if unload 2>/dev/null || rmmod susfs_samsung_lkm 2>/dev/null; then
  echo "SUSFS uninstall: susfs_samsung_lkm unloaded"
else
  echo "SUSFS uninstall: could not unload susfs_samsung_lkm (it goes away on the next reboot)"
fi
