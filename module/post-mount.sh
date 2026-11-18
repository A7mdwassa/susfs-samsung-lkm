#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Runs after the load stage on both activation paths, so it is the one place that writes the status:
# late-load.sh has eight early exits and none of them should have to report.
MODDIR=${0%/*}
. "$MODDIR/lib.sh" || exit 0
status_refresh
