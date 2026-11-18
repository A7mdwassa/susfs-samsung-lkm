#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
[ "$KSU" = true ] || abort "KernelSU-compatible managers only; Magisk is not supported."
[ "$ARCH" = arm64 ] || abort "Only arm64 is packaged."
REAL_KERNEL=$(cat /proc/sys/kernel/osrelease) || abort "Cannot read real kernel release."
. "$MODPATH/lib.sh" || abort "Missing script library."
KMI=$(select_kmi "$REAL_KERNEL" "$MODPATH") \
  || abort "Unrecognized kernel release: $REAL_KERNEL. No packaged KMI matches it; refusing to guess."
[ -s "$MODPATH/lib/susfs_samsung_lkm-$KMI.ko" ] || abort "Missing packaged LKM for $KMI."
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/late-load.sh" 0 0 0755
set_perm "$MODPATH/emulated-soft-reboot.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/bin/susfs_probe" 0 0 0755
set_perm "$MODPATH/bin/susfs-log" 0 0 0755
set_perm "$MODPATH/bin/susfs_insmod" 0 0 0755
set_perm "$MODPATH/lib.sh" 0 0 0755
set_perm "$MODPATH/post-mount.sh" 0 0 0755
set_perm "$MODPATH/trampoline/susfs-lkm-unload.sh" 0 0 0755
touch "$MODPATH/skip_mount"

# KernelSU runs no script of a disabled module, so "disable" can only unload the kernel module from
# an entry point outside the module directory - the one file installed below.  uninstall.sh removes
# it again.
POSTFS_DIR=/data/adb/post-fs-data.d
if mkdir -p "$POSTFS_DIR" && cp -f "$MODPATH/trampoline/susfs-lkm-unload.sh" \
     "$POSTFS_DIR/susfs-lkm-unload.sh"; then
  set_perm "$POSTFS_DIR/susfs-lkm-unload.sh" 0 0 0755
else
  ui_print "- warning: $POSTFS_DIR is not writable; disable will not unload the LKM"
fi

# The initial status is not written here: ksud copies the ZIP's module.prop over the installed one
# after this script runs.  It ships as module.prop's description and post-mount.sh replaces it.

ui_print "- Loader only: nothing is loaded during installation."
ui_print "- Selected kernel KMI: $KMI (arm64). Vendor ABI compatibility is not guaranteed."
ui_print "- Samsung (RKP-safe) LKM builds: no text/rodata patching."
ui_print "- Activates on a KernelSU soft reboot (the manager prefers one in late-load mode),"
ui_print "  or on the next 'ksud late-load' of the CVE flow - either way right after kernelsu.ko."
ui_print "- A hard reboot does NOT activate it: KernelSU itself is late-loaded on this setup."
ui_print "- Uninstall unloads SUSFS on the soft reboot that applies it, and so does disable:"
ui_print "  KernelSU runs no script of a disabled module, so one small hook is installed in"
ui_print "  /data/adb/post-fs-data.d/ to reach this module's unload hook"
ui_print "  (trampoline/susfs-lkm-unload.sh). Nothing else is put outside the module directory."
ui_print "- Do not stack this with a built-in SUSFS or another SUSFS LKM."
