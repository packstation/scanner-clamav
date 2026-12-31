#!/usr/bin/env bash
# Tests scripts/release.sh with a registry on this computer. Needs Docker with buildx, and jq. Publishes nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

name=scanner-clamav-release-$$
dir=$(mktemp -d)
buildkit=$(sed -n 's/^ *driver-opts: image=//p' .github/workflows/release.yml)
cleanup() {
  docker buildx rm -f "$name" >/dev/null 2>&1 || true
  docker rm -f -v "$name" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; cat "$dir/log" >&2; exit 1; }

docker run -d --name "$name" -p 127.0.0.1::5000 docker.io/library/registry:3 >/dev/null
port=$(docker port "$name" 5000/tcp | sed 's/.*://')
docker buildx create --name "$name" --driver docker-container --driver-opt "network=host,image=$buildkit" >/dev/null
until curl -fs "http://127.0.0.1:$port/v2/" >/dev/null; do sleep 0.2; done

git init -q -b main "$dir/repo"
git -C "$dir/repo" -c user.name=test -c user.email=test@example.org -c commit.gpgsign=false commit -q --allow-empty -m test
git -C "$dir/repo" tag v0.2.0
export IMAGE=localhost:$port/scanner-clamav REPO_URL=$dir/repo BUILDX_BUILDER=$name GITHUB_OUTPUT=$dir/output GITHUB_STEP_SUMMARY=$dir/summary
release() { VERSION=$1 scripts/release.sh "$2" >"$dir/log" 2>&1; }
refuses() { # version, step, reason
  ! release "$1" "$2" || fail "$2 accepts '$1'"
  grep -qF "$3" "$dir/log" || fail "$2 refuses '$1' for another reason than: $3"
}
tags() { curl -s "http://127.0.0.1:$port/v2/scanner-clamav/tags/list" | jq -c .tags; }

for wrong in "" 1 1.2 v0.1.0 01.2.3 0.1.0-rc1 "0.1.0 x" $'0.1.0\nx'; do refuses "$wrong" check "is not x.y.z"; done
refuses 0.2.0 check "the release v0.2.0 exists already"
release 0.1.0 check || fail "the first version is refused"
echo "ok    a version that is wrong or released is refused"

release 0.1.0 push || fail push
[ "$(tags)" = null ] || fail "the image has a tag before its attestation: $(tags)"
DIGEST=$(sed -n 's/^digest=//p' "$dir/output"); export DIGEST
release 0.1.0 check || fail "a run that failed before the tag cannot run again"
release 0.1.0 tag || fail tag
[ "$(tags)" = '["0.1.0"]' ] || fail "tags: $(tags)"
grep -qF "$IMAGE:0.1.0@$DIGEST" "$dir/summary" || fail "the summary does not have the digest"
release 0.1.0 tag || fail "the last step cannot run again"
refuses 0.1.0 check "exists already, but not its release"
echo "ok    the image gets its tag last, and a failed run can run again"

docker buildx imagetools inspect "$IMAGE:0.1.0" --raw >"$dir/index"
[ "$(jq -r '[.manifests[].platform | select(.os != "unknown") | .os + "/" + .architecture] | sort | join(" ")' "$dir/index")" = "linux/amd64 linux/arm64" ] ||
  fail "platforms: $(cat "$dir/index")"
for arch in amd64:3e00 arm64:b700; do # the machine in the header of the program
  to=$dir/${arch%:*}
  docker buildx build -q --platform "linux/${arch%:*}" --output "$to" - <<<"FROM $IMAGE:0.1.0" >"$dir/log" 2>&1 || fail "the image for ${arch%:*}"
  [ "$(od -An -tx1 -j18 -N2 "$to/usr/local/bin/scanner-clamav" | tr -d ' ')" = "${arch#*:}" ] || fail "the program is not for ${arch%:*}"
done
[ "$("$dir/amd64/usr/local/bin/scanner-clamav" version)" = 0.1.0 ] || fail "the program has another version"
echo "ok    the image has the program with its version for amd64 and arm64"

other=$DIGEST DIGEST=sha256:$(printf '0%.0s' {1..64})
refuses 0.1.0 tag "is $other, not $DIGEST"
docker stop -t 1 "$name" >/dev/null
refuses 0.3.0 check "cannot find out"
echo "ok    a version is never replaced, and an error of the registry is not taken for a free version"
