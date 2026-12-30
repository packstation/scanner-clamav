#!/usr/bin/env bash
# Runs files/signatures.sh in a network without internet, with a mirror that has a certificate of a private CA, and a proxy
# with a password. It needs the internet for the image of Python, and uses up to 1.9 GB of memory.
set -euo pipefail
cd "$(dirname "$0")/.."

CLAMAV=$(test/image.sh) # the tag comes with signatures
PYTHON=docker.io/library/python:3.12-slim

name=packstation-signatures-$$
dir=$(mktemp -d)
cleanup() {
  status=$?
  trap '' TERM INT
  [ "$status" = 0 ] || podman logs --tail 30 "$name-updates" >&2 || true
  podman rm -f -t 0 --ignore "$name-updates" "$name-servers" >/dev/null
  podman volume rm -f "$name-mirror" "$name-signatures" >/dev/null
  podman network rm -f "$name" >/dev/null
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
fail() { echo "FAIL  $*" >&2; exit 1; }
wait_for() { # seconds, text in the log
  local end=$((SECONDS + $1))
  until podman logs "$name-updates" 2>&1 | grep "$2" >/dev/null; do
    [ $SECONDS -lt $end ] || fail "waited too long: $2"
    sleep 0.5
  done
}
updates() { # options of podman: starts the updates like the files in deploy
  podman run -d --replace --name "$name-updates" --network "$name" --memory 1900m --user clamav --read-only --read-only-tmpfs=false --tmpfs /tmp:size=2m,mode=1777 \
    --cap-drop ALL --security-opt no-new-privileges -v "$name-signatures:/var/lib/clamav" -v "$PWD/files:/scanner/current:ro,z" \
    -e CLAMAV_MIRROR=https://mirror:8443 "$@" --entrypoint sh "$CLAMAV" /scanner/current/signatures.sh >/dev/null
}
stopped() { # when: without its trap, the script would be killed after 10 seconds, with the exit code 137
  podman stop -t 10 "$name-updates" >/dev/null
  [ "$(podman inspect "$name-updates" --format '{{.State.ExitCode}}')" = 0 ] || fail "a stop $1 takes 10 seconds"
}

# The CA of the site, and the certificate of the mirror
mkdir "$dir/ca" "$dir/certs" "$dir/secrets"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout "$dir/ca.key" -out "$dir/ca/site.crt" -subj "/CN=site" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -CA "$dir/ca/site.crt" -CAkey "$dir/ca.key" -keyout "$dir/certs/mirror.key" \
  -out "$dir/certs/mirror.crt" -subj "/CN=mirror" -addext subjectAltName=DNS:mirror -addext basicConstraints=critical,CA:FALSE 2>/dev/null
printf 'http://scan:a%%23b%%20c%%25d@mirror:3128\n' >"$dir/secrets/proxy" # the password is: a#b c%d
chmod -R a+rX "$dir"

podman network create --internal "$name" >/dev/null
# The first container with a volume copies the files of the image into it. The updates get only the large file, so that they download the others.
podman run --rm --memory 100m --network none -v "$name-mirror:/var/lib/clamav" --entrypoint true "$CLAMAV"
podman run --rm --memory 100m --network none -v "$name-signatures:/new" --user root --entrypoint sh "$CLAMAV" -c 'cp /var/lib/clamav/main.cvd /new/ && chown -R clamav:clamav /new'
podman run -d --name "$name-servers" --network "$name:alias=mirror" --memory 128m -v "$name-mirror:/mirror:ro" -v "$dir/certs:/certs:ro,z" \
  -v "$PWD/test/closed-network.py:/server.py:ro,z" "$PYTHON" python3 -u /server.py >/dev/null

podman run --rm --memory 100m --network none --user clamav --tmpfs /var/lib/clamav:size=64k,mode=1777,notmpcopyup -v "$PWD/files:/scanner/current:ro,z" --entrypoint sh "$CLAMAV" -c '
    cd /var/lib/clamav && cp /scanner/current/packstation.ldb . && head -c 5000 /scanner/current/packstation.yar >packstation.yar && cp packstation.yar /tmp/old
    cat /dev/zero >full 2>/dev/null
    ! sh /scanner/current/signatures.sh 2>/dev/null && cmp packstation.yar /tmp/old' || fail "on a full disk, the rules are changed"
echo "ok    on a full disk, the rules stay as they are"

updates
wait_for 60 'the download failed'
stopped "between two downloads"
echo "ok    without the CA of the site, the download fails and is tried again"

updates -v "$dir/ca:/etc/packstation/ca:ro,z" -v "$dir/secrets:/etc/packstation/secrets:ro,z" -e HTTPS_PROXY_FILE=/etc/packstation/secrets/proxy -e HTTPS_PROXY=http://another:1
wait_for 180 'bytecode.cvd database is up-to-date' # the second run, by the daemon
for file in daily.cvd bytecode.cvd packstation.ldb packstation.yar; do
  podman exec "$name-updates" test -s "/var/lib/clamav/$file" || fail "$file is missing"
done
podman logs "$name-servers" 2>&1 | grep 'CONNECT mirror:8443 HTTP/1.1" 200' >/dev/null || fail "the updates do not use the proxy"
podman logs "$name-updates" 2>&1 | grep 'HTTPS_PROXY is ignored' >/dev/null || fail "nothing says that HTTPS_PROXY is ignored"
! { podman logs "$name-updates" && podman inspect "$name-updates"; } 2>&1 | grep -E 'a%23b|a#b' || fail "the log or the settings show the password of the proxy"
stopped "of the updates"
echo "ok    the signatures come from the mirror, through a proxy with a password"
