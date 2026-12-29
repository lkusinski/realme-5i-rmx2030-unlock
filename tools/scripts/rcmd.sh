#!/usr/bin/env bash
# Run a command as root through the gmph2 /dev/rcmd -> /dev/rout daemon.
# Usage: ADB_SERIAL=<serial> ./rcmd.sh '<shell command>' [wait_seconds]
set -euo pipefail
ADB="adb ${ADB_SERIAL:+-s $ADB_SERIAL}"
cmd="${1:?usage: rcmd.sh '<command>' [wait_seconds]}"
wait="${2:-2}"
b64=$(printf '%s' "$cmd" | base64 -w0)
$ADB shell ": > /dev/rout; echo $b64 | base64 -d > /dev/rcmd"
sleep "$wait"
$ADB shell 'cat /dev/rout'
