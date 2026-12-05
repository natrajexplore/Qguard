#!/bin/sh
# qgtop.sh - live QGuard dashboard on the target, built from plain file reads.
#   sh qgtop.sh [interval_seconds]
# SPDX-License-Identifier: MIT
INTERVAL=${1:-1}
while :; do
    printf '\033[2J\033[H'
    cat /dev/qguard/stats 2>/dev/null || { echo "qguardd is not running"; }
    echo
    head -n 12 /dev/qguard/events 2>/dev/null
    sleep "$INTERVAL"
done
