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
echo "SUSFS load: stage=${SUSFS_STAGE:-late-load} $(date)"

# ksud already skips a disabled module; this is a second net for the one outcome worth ruling out.
if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
  echo "Module is disabled or marked for removal; not loading."
  exit 0
fi

# Read the real release: uname may already be spoofed by another SUSFS implementation.
REAL_KERNEL=$(cat /proc/sys/kernel/osrelease) || exit 1
. "$MODDIR/lib.sh" || { echo "Missing script library."; exit 1; }
KMI=$(select_kmi "$REAL_KERNEL" "$MODDIR") \
  || { echo "Refusing unrecognized kernel release (no packaged KMI matches): $REAL_KERNEL"; exit 1; }
LKM="$MODDIR/lib/susfs_samsung_lkm-$KMI.ko"
[ -s "$LKM" ] || { echo "Missing packaged LKM for $KMI."; exit 1; }
echo "Selected kernel KMI: $KMI"

# The .ko carries the DDK image's release string, which will not match this device's.
# bin/susfs_insmod reads the release from kmsg and rewrites the vermagic before retrying.

# 0 = SUSFS already there, 10 = provably absent, anything else = we cannot tell, so refuse.
"$MODDIR/bin/susfs_probe"
RESULT=$?
case "$RESULT" in
  0)
    if [ -f "$PENDING" ]; then
      echo "SUSFS is running, but it is the build from before this install."
      echo "  installed: $(cat "$PENDING")"
      echo "A loaded module keeps running until the next boot. Reboot to switch to it."
    else
      echo "SUSFS already detected; leaving it untouched."
    fi
    exit 0 ;;
  10) ;;
  *) echo "Cannot safely establish SUSFS absence (probe=$RESULT); refusing load."; exit 1 ;;
esac

# The loader that ships in this package, not `ksud insmod`: /data/adb/ksud is a shared, mutable file
# and only this binary can rewrite a vermagic the kernel refused.
# owner_nonce= names the owning instance by module id (not by path, which differs per call site) and
# /proc/susfs_status echoes it back for lib.sh's unload to compare.
"$MODDIR/bin/susfs_insmod" "$LKM" expose_proc=1 owner_nonce="${MODDIR##*/}"
RESULT=$?
[ "$RESULT" = "0" ] || { echo "susfs_insmod failed: $RESULT"; exit "$RESULT"; }
echo "Loaded via susfs_insmod"

"$MODDIR/bin/susfs_probe" || { echo "Load returned success but protocol probe failed."; exit 1; }
echo "SUSFS detected after loading. No rules were applied by this module."
rm -f "$PENDING"
