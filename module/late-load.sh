#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# The loader, run by the `late-load` stage.  kernelsu.ko is already up by then, which is why SUSFS
# can resolve ksu_uid_should_umount at load time instead of after a reload.  Idempotent: a second
# run finds the existing interface in the probe and leaves it alone.
MODDIR=${0%/*}
umask 077
PENDING="$MODDIR/.pending"
exec > "$MODDIR/load.log" 2>&1
say "load: stage=${SUSFS_STAGE:-late-load} $(date)"

# ksud already skips a disabled module; this is a second net for the one outcome worth ruling out.
if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
  say "module is disabled or marked for removal; not loading"
  exit 0
fi

# Read the real release: uname may already be spoofed by another SUSFS implementation.
REAL_KERNEL=$(cat /proc/sys/kernel/osrelease) || exit 1
. "$MODDIR/lib.sh" || { echo "Missing script library."; exit 1; }
# A packaged `kmi_override` wins over the release string, but at load time it is only a
# preference: a missing .ko must fall back to detection, not stop a module that is installed.
KMI=$(select_kmi_override "$MODDIR") || KMI=""
if [ -n "$KMI" ]; then
  echo "Selected kernel KMI: $KMI (kmi_override)"
else
  KMI=$(select_kmi "$REAL_KERNEL" "$MODDIR") \
    || { echo "Refusing unrecognized kernel release (no packaged KMI matches): $REAL_KERNEL"; exit 1; }
  echo "Selected kernel KMI: $KMI"
fi
LKM="$MODDIR/lib/susfs_samsung_lkm-$KMI.ko"
[ -s "$LKM" ] || { echo "Missing packaged LKM for $KMI."; exit 1; }

# The .ko carries the DDK image's release string, which will not match this device's.
# bin/susfs_insmod reads the release from kmsg and rewrites the vermagic before retrying.

# 0 = SUSFS already there, 10 = provably absent, anything else = we cannot tell, so refuse.
probe_once
RESULT=$?
case "$RESULT" in
  0)
    if [ -f "$PENDING" ]; then
      say "SUSFS is running, but it is the build from before this install"
      say "  installed: $(cat "$PENDING")"
      say "a loaded module keeps running until the next boot; reboot to switch to it"
    else
      say "SUSFS already detected; leaving it untouched"
    fi
    exit 0 ;;
  10) ;;
  *) say_fail "cannot safely establish SUSFS absence (probe=$RESULT); refusing load"; exit 1 ;;
esac

# The loader that ships in this package, not `ksud insmod`: /data/adb/ksud is a shared, mutable file
# and only this binary can rewrite a vermagic the kernel refused.
# owner_nonce= names the owning instance by module id (not by path, which differs per call site) and
# /proc/susfs_status echoes it back for lib.sh's unload to compare.
"$MODDIR/bin/susfs_insmod" "$LKM" expose_proc=1 owner_nonce="${MODDIR##*/}"
RESULT=$?
[ "$RESULT" = "0" ] || { say_fail "susfs_insmod failed: $RESULT"; exit "$RESULT"; }
say "loaded via susfs_insmod"

probe_once || { say_fail "load returned success but protocol probe failed"; exit 1; }
say "SUSFS detected after loading; no rules were applied by this module"
rm -f "$PENDING"

# post-mount runs one stage after this on the boot path and refreshes the description; a load
# started by hand (this script run directly) would otherwise leave it at the pre-load state until
# the next reboot.  status_refresh only reads /proc/susfs_status, so it is safe on the boot path too.
status_refresh
