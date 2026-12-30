#!/bin/sh
# Starts ClamAV and scanner-clamav when signatures.sh has copied the rules of Packstation and downloaded the signatures.
#   PARALLEL        files to scan at the same time (default: 1)
#   MAX_SCAN_TIME   longest time for one scan, in milliseconds (default: 1200000)
set -eu
cd -P "$(dirname "$0")" # an update can change where "current" points to. All files must be from one version.
trap 'exit 0' TERM INT # without it, the shell ignores a stop signal
rm -rf /var/log/clamav/* # files of scans before a crash. With a full disk, ClamAV can call an archive clean that it could not unpack.

say() { [ "${said:-}" = "$1" ] || echo "$1"; said=$1; } # each text once

for rules in packstation.ldb packstation.yar; do
  until cmp -s "$rules" "/var/lib/clamav/$rules"; do
    say "waiting for the current rules of Packstation. If this takes longer than a minute, start signatures again"
    sleep 1
  done
done

# The first policy does not accept a scan with old signatures. After 3 minutes, start anyway: there may be no internet.
days="$(date '+%d %b %Y')|$(date -d "@$(($(date +%s) - 86400))" '+%d %b %Y')"
for _ in $(seq 180); do
  ! head -qc 22 /var/lib/clamav/daily.c?d 2>/dev/null | grep -qE "$days" || break
  say "waiting up to 3 minutes for new signatures"
  sleep 1
done

sed "s/^MaxThreads .*/MaxThreads ${PARALLEL:-1}/; s/^MaxScanTime .*/MaxScanTime ${MAX_SCAN_TIME:-1200000}/" clamd.conf >/var/log/clamav/clamd.conf
exec ./scanner-clamav serve clamd --config-file=/var/log/clamav/clamd.conf
