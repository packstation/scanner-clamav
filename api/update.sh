#!/bin/sh
# Copies the contract from https://github.com/packstation/packstation. The file ref contains the commit that it is from.
#   api/update.sh COMMIT            copies it
#   api/update.sh --check           fails if scanner.yaml is not the one of that commit
#   api/update.sh --check main      fails if main has a newer one
set -eu
cd "$(dirname "$0")"

check=
if [ "${1:-}" = --check ]; then check=yes; shift; fi
ref=${1:-$(cat ref)}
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
