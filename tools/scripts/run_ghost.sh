#!/usr/bin/env bash
# Push and run the GhostLock port on a stock RMX2030EX_11_C.73 (temporary root).
# Usage: ADB_SERIAL=<serial> ./run_ghost.sh /path/to/binaries
set -euo pipefail
ADB="adb ${ADB_SERIAL:+-s $ADB_SERIAL}"
BIN="${1:-$(cd "$(dirname "$0")/.." && pwd)/ghost}"

$ADB push "$BIN/ghost_v6" "$BIN/gmph2" "$BIN/segv" /data/local/tmp/ >/dev/null
$ADB shell 'chmod 755 /data/local/tmp/ghost_v6 /data/local/tmp/gmph2 /data/local/tmp/segv'
# Warm the page cache for the core-dump helper (UMH has no fscrypt keyring).
$ADB shell 'cat /data/local/tmp/gmph2 >/dev/null; cat /data/local/tmp/segv >/dev/null; cat /data/local/tmp/ghost_v6 >/dev/null; rm -f /data/local/tmp/ghost_run.log'
$ADB shell 'GHOSTLOCK_LOG=/data/local/tmp/ghost_run.log /data/local/tmp/ghost_v6 >/dev/null 2>&1; echo GHOST_EXIT=$?'
$ADB shell 'tail -8 /data/local/tmp/ghost_run.log' || true
if $ADB shell 'test -e /dev/rcmd'; then
  echo "ROOT_OK"
else
  echo "ROOT_FAIL" >&2
  exit 1
fi
