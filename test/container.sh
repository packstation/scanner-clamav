#!/usr/bin/env bash
# Starts the service in the image of ClamAV, as Packstation does: from a volume, without root, and read-only. It uses up to
# 1.9 GB of memory.
#   ENGINE=docker test/container.sh      with Docker
#   PYTHON=.venv/bin/python              with the packages in test/requirements.txt
set -euo pipefail
cd "$(dirname "$0")/.."

ENGINE=${ENGINE:-podman} PYTHON=${PYTHON:-python3}
CLAMAV=$(test/image.sh) # the tag comes with signatures
name=scanner-clamav-$$
tmp=$(mktemp -d)
e() { "$ENGINE" "$@"; }
cleanup() {
  status=$?
  trap '' TERM INT
  [ "$status" = 0 ] || e logs --tail 40 "$name" >&2 || true
  e rm -f "$name" >/dev/null 2>&1 || true
  e volume rm -f "$name-files" "$name-signatures" "$name-scanning" >/dev/null 2>&1 || true
  e rmi "$name:1" "$name:2" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
fail() { echo "FAIL  $*" >&2; exit 1; }
locked=(--read-only --cap-drop ALL --security-opt no-new-privileges:true --network none --memory 200m)
install() { e run --rm "${locked[@]}" -v "$name-files:/scanner" "$name:$1"; }
logs() { e logs "$name" 2>&1; }
ready() { # after a start. The first request waits for the test. With Docker, the port of the host is another one after each start.
  local end=$((SECONDS + 180)) why=
  until port=$(e port "$name" 8000/tcp 2>/dev/null | head -1) && port=${port##*:} address=127.0.0.1:$port &&
    why=$(curl -fsS --max-time 110 "http://$address/v1/version" 2>&1); do
    [ $SECONDS -lt $end ] || fail "ClamAV is not ready after 3 minutes: $(curl -sS --max-time 5 "http://$address/v1/version" 2>&1) $why"
    sleep 1
  done
}
tested() { logs | grep -c 'works, tested in' || true; }

for version in 1 2; do e build -q --build-arg VERSION="$version" -t "$name:$version" -f Containerfile . >/dev/null; done
e volume create "$name-files" >/dev/null
install 1
# A new volume gets the signatures of the image. Without main.cvd, ClamAV needs a third less memory. The date is today, or clamav.sh waits for new signatures.
e run --rm --network none --memory 200m --user clamav -v "$name-signatures:/var/lib/clamav" -v "$name-files:/scanner:ro" --entrypoint sh "$CLAMAV" -c '
  cd /var/lib/clamav; rm -f main.*; cp /scanner/current/packstation.* .
  date "+ClamAV-VDB:%d %b %Y" >daily.ctd'
e run -d --name "$name" --restart always --read-only --cap-drop ALL --security-opt no-new-privileges:true --memory 1900m --pids-limit 100 --user clamav \
  -e TMPDIR=/var/log/clamav -v "$name-files:/scanner:ro" -v "$name-signatures:/var/lib/clamav:ro" -v "$name-scanning:/var/log/clamav" \
  -p 127.0.0.1::8000 --entrypoint sh "$CLAMAV" /scanner/current/clamav.sh >/dev/null

ready
"$PYTHON" test/check.py "http://$address"
! e exec "$name" sh -c 'touch /scanner/x || touch /scanner/current/clamav.sh || rm /scanner/current' 2>/dev/null || fail "ClamAV can change its own program"
! e exec "$name" sh -c 'nc -z 127.0.0.1 3310' 2>/dev/null || fail "clamd has an open port"
echo "ok    ClamAV cannot change the program, and has no port of its own"

for when in middle end; do
  before=$(tested)
  WHEN=$when "$PYTHON" test/crash.py 127.0.0.1 "$port" "$ENGINE" exec "$name" pkill -9 clamd
  sleep 1
  ready
  [ "$(tested)" -gt "$before" ] || fail "ClamAV was not tested after its start"
done
echo "ok    the container starts again, and ClamAV is tested again"

install 2
[ "$(e exec "$name" sh -c '/proc/1/exe version')" = 1 ] || fail "a running container has changed its program"
ready
e stop -t 10 "$name" >/dev/null
[ "$(e inspect "$name" --format '{{.State.ExitCode}}')" = 0 ] || fail "a stop ends with $(e inspect "$name" --format '{{.State.ExitCode}}')"
e start "$name" >/dev/null
ready
logs | grep 'scanner-clamav 2 listens' >/dev/null || fail "after an update, the old program starts"
echo "ok    an update is used from the next start on"

# clamd writes a line when it has loaded its signatures again. The version is the same as before.
cat >"$tmp/remove.sh" <<TEXT
set -e
"$ENGINE" run --rm --network none --memory 100m --user clamav -v "$name-signatures:/s" --entrypoint rm "$CLAMAV" /s/packstation.yar
"$ENGINE" exec "$name" clamdscan --config-file=/var/log/clamav/clamd.conf --reload
TEXT
"$PYTHON" test/rules.py 127.0.0.1 "$port" bash "$tmp/remove.sh"
