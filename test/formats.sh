#!/usr/bin/env bash
# Scans all kinds of archives with a real ClamAV in a container, through the service. It uses about 1.5 GB of memory.
set -euo pipefail
cd "$(dirname "$0")/.."

SERVER=$(test/image.sh) # the tag comes with signatures

id=
rules=$(mktemp)
trap '[ -z "$id" ] || podman rm -f -v -t 1 "$id" >/dev/null; rm -f "$rules"' EXIT
trap 'exit 1' TERM INT
# A rule that ends with an error makes ClamAV skip all signatures behind it. So one for the test comes last.
cat files/packstation.yar test/test.yar >"$rules"
chmod 644 "$rules"
id=$(podman run -d -p 127.0.0.1::3310 --memory 1900m -v "$PWD/test/clamd.conf:/etc/clamav/clamd.conf:ro,z" \
  -v "$PWD/files/packstation.ldb:/var/lib/clamav/packstation.ldb:ro,z" -v "$rules:/var/lib/clamav/packstation.yar:ro,z" -v "$PWD/test/test.ndb:/var/lib/clamav/test.ndb:ro,z" \
  --entrypoint clamd "$SERVER" --config-file=/etc/clamav/clamd.conf)
address=$(podman port "$id" 3310/tcp)
tries=0
until [ "$( (printf 'zPING\0'; sleep 0.2) | timeout 2 nc "${address%:*}" "${address##*:}" 2>/dev/null | tr -d '\0')" = PONG ]; do
  [ $((tries += 1)) -le 90 ] || { podman logs "$id" >&2; echo "ClamAV does not start" >&2; exit 1; }
  sleep 1
done
TEST_CLAMD="tcp://$address" go test -count=1 -run TestRealDaemon -v "$@" ./internal/clamav/
