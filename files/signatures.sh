#!/bin/sh
# Copies the rules of Packstation and downloads the signatures for ClamAV.
#   CLAMAV_MIRROR             address of a mirror (default: database.clamav.net)
#   HTTPS_PROXY, HTTP_PROXY   address of a proxy
#   HTTPS_PROXY_FILE          a file with the address of the proxy, if it has a password
# Certificates in /etc/packstation/ca are trusted, for a mirror or a proxy with a private CA.
set -eu
cd -P "$(dirname "$0")" # an update can change where "current" points to. All files must be from one version.

# Replace the rules of Packstation in one step, and only if they differ. clamav.sh waits for them.
rm -f /var/lib/clamav/packstation.*.new
for rules in packstation.ldb packstation.yar; do
  if ! cmp -s "$rules" "/var/lib/clamav/$rules"; then
    cp "$rules" "/var/lib/clamav/$rules.new"
    mv "/var/lib/clamav/$rules.new" "/var/lib/clamav/$rules"
  fi
done

config=/tmp/freshclam.conf
cp freshclam.conf "$config"
if [ -n "${CLAMAV_MIRROR:-}" ]; then
  sed -i '/^DatabaseMirror/d' "$config"
  echo "PrivateMirror $CLAMAV_MIRROR" >>"$config"
fi

# Set only here, so "podman inspect" does not show the password. freshclam does not read HTTP_PROXY in capital letters.
if [ -n "${HTTPS_PROXY_FILE:-}" ]; then
  https_proxy=$(cat "$HTTPS_PROXY_FILE")
  [ "${HTTPS_PROXY:-$https_proxy}" = "$https_proxy" ] || echo "HTTPS_PROXY is ignored, HTTPS_PROXY_FILE is set"
  export https_proxy http_proxy="$https_proxy"
elif [ -n "${HTTP_PROXY:-}" ]; then
  export http_proxy="$HTTP_PROXY"
fi

cp /etc/ssl/certs/ca-certificates.crt /tmp/ca.pem
for ca in /etc/packstation/ca/*; do
  [ ! -f "$ca" ] || { echo; cat "$ca"; } >>/tmp/ca.pem
done
export CURL_CA_BUNDLE=/tmp/ca.pem

# After a failure, the daemon tries again only after 2 hours. In the background, because the shell would handle a stop signal
# only after the command.
trap 'exit 0' TERM INT
until freshclam --stdout --config-file="$config" & wait $!; do
  echo "the download failed, next try in 5 minutes"
  sleep 300 & wait $!
done
exec freshclam --daemon --foreground --stdout --config-file="$config"
