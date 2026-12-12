#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
[ "$KSU" = true ] || abort "KernelSU-compatible managers only; Magisk is not supported."
[ "$ARCH" = arm64 ] || abort "Only arm64 is packaged."
REAL_KERNEL=$(cat /proc/sys/kernel/osrelease) || abort "Cannot read real kernel release."
. "$MODPATH/lib.sh" || abort "Missing script library."
# A packaged `kmi_override` beats release matching, and one that names no shipped .ko is a
# packaging error: the install refuses instead of quietly loading another kernel's module.
OVERRIDE=$(kmi_override_value "$MODPATH")
if [ -n "$OVERRIDE" ]; then
  KMI=$(select_kmi_override "$MODPATH") \
    || abort "kmi_override '$OVERRIDE' is not packaged (no lib/susfs_samsung_lkm-$OVERRIDE.ko)."
  say "kmi_override: $KMI"
else
  KMI=$(select_kmi "$REAL_KERNEL" "$MODPATH") \
    || abort "Unrecognized kernel release: $REAL_KERNEL. No packaged KMI matches it; refusing to guess."
fi
[ -s "$MODPATH/lib/susfs_samsung_lkm-$KMI.ko" ] || abort "Missing packaged LKM for $KMI."

LKM="$MODPATH/lib/susfs_samsung_lkm-$KMI.ko"
MODVER=$(sed -n 's/^version=//p' "$MODPATH/module.prop" 2>/dev/null | head -n 1)
# late-load.sh reads this to tell "installed" from "installed and running".
printf '%s\n' "${MODVER:-unknown}" > "$MODPATH/.pending"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/late-load.sh" 0 0 0755
set_perm "$MODPATH/emulated-soft-reboot.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/bin/susfs_probe" 0 0 0755
set_perm "$MODPATH/bin/susfs-log" 0 0 0755
set_perm "$MODPATH/bin/susfs_insmod" 0 0 0755
set_perm "$MODPATH/bin/susfs-ctl" 0 0 0755
set_perm "$MODPATH/bin/susfs-cmd" 0 0 0755
set_perm "$MODPATH/lib.sh" 0 0 0755
set_perm "$MODPATH/post-mount.sh" 0 0 0755
set_perm "$MODPATH/.pending" 0 0 0644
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

ANDROID=${KMI%%-*}

ui_print ""
ui_print "- SUSFS ${MODVER:-unknown} (arm64) - Android ${ANDROID#android}, kernel ${KMI#*-}"
ui_print "- Installed. Nothing is loaded yet: reboot to activate it."
ui_print "  With late-load root use the manager's soft reboot; a full power"
ui_print "  cycle can skip the load."
ui_print "- If an older version was already running, reboot to switch to this one."
ui_print "- Do not install a second SUSFS (built-in or another module)."
