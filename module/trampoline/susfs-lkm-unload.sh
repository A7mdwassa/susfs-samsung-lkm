#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Installed by customize.sh into /data/adb/post-fs-data.d/ - the one file outside the module
# directory.  KernelSU runs no script of a disabled module and uninstall.sh only for a removed one,
# so without this entry point "disable" would unload nothing.
#
# A soft reboot loads the module first and runs post-fs-data.d after, hence the immediate return for
# an enabled module.  `ksud --late-load` never runs post-fs-data.d.
MODDIR=/data/adb/modules/susfs_samsung_lkm

# Enabled and present: the module's own scripts run, and they are what load the LKM.
if [ -d "$MODDIR" ] && [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ]; then
  exit 0
fi

# Disabled or marked for removal: KernelSU runs nothing from the module directory, so the unload
# happens here.
if [ -d "$MODDIR" ]; then
  echo "susfs[!]: loader disabled; unloading susfs_samsung_lkm"
  . "$MODDIR/lib.sh" 2>/dev/null
  unload 2>/dev/null || rmmod susfs_samsung_lkm 2>/dev/null
  # No script of this module runs again while it is disabled, so the card has to say it now.
  # The state name, not the text: the wording lives in lib.sh.  The literal is only the
  # fallback for a lib.sh old enough not to have set_state yet.
  set_state dead 2>/dev/null || set_status '< 0%' 2>/dev/null
  exit 0
fi

# The module directory is gone (uninstalled): finish the job here and stop being a leftover.
echo "susfs[!]: loader is gone; unloading susfs_samsung_lkm and removing this hook"
rmmod susfs_samsung_lkm 2>/dev/null ||
  { [ -x /data/adb/ksu/bin/busybox ] && /data/adb/ksu/bin/busybox rmmod susfs_samsung_lkm 2>/dev/null; }
rm -f "$0"
