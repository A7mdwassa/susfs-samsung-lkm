#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Load on a KernelSU soft reboot; same loader as the late-load stage.
MODDIR=${0%/*}
exec sh "$MODDIR/late-load.sh"
