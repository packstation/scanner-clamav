#!/bin/sh
# Copies the contract from https://github.com/packstation/packstation. The file ref names the release that it is from.
#   api/update.sh TAG               copies it, for example from v0.1.0
#   api/update.sh --check           fails if scanner.yaml is not the one of that release
#   api/update.sh --check latest    fails if the latest release has another one
set -eu
cd "$(dirname "$0")"

check=
if [ "${1:-}" = --check ]; then check=yes; shift; fi
ref=${1:-$(cat ref)}
if [ "$ref" = latest ]; then
  releases=https://github.com/packstation/packstation/releases
  url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$releases/latest") || { echo "cannot read $releases/latest" >&2; exit 1; }
  ref=${url#"$releases/tag/"} # without a release, it leads to the empty list
  [ "$ref" != "$url" ] || { echo "Packstation has no release: $url" >&2; exit 1; }
fi
new=$(mktemp)
trap 'rm -f "$new"' EXIT
curl -fsSL "https://raw.githubusercontent.com/packstation/packstation/$ref/api/scanner.yaml" -o "$new"
if [ -n "$check" ]; then
  diff -u scanner.yaml "$new"
  echo "scanner.yaml is the one of $ref"
else
  cat "$new" >scanner.yaml
  echo "$ref" >ref
fi
