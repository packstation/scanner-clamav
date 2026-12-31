#!/usr/bin/env bash
# The steps of .github/workflows/release.yml. The image gets its tag after its attestation, so a run that fails before that
# leaves no version behind. A version that exists is never replaced.
#
#   VERSION=1.2.3 scripts/release.sh check                    refuse a version that is not x.y.z or exists. Changes nothing.
#   VERSION=1.2.3 scripts/release.sh push                     build the image for amd64 and arm64, and push it without a tag
#   VERSION=1.2.3 DIGEST=sha256:... scripts/release.sh tag    give the pushed image its tag
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=${IMAGE:-ghcr.io/packstation/scanner-clamav}
REPO_URL=${REPO_URL:-https://github.com/packstation/scanner-clamav.git}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "$*" >&2; exit 1; }

[[ ${VERSION:-} =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "the version '${VERSION:-}' is not x.y.z"

published() { # the digest of the version in the registry, or nothing
  if ! docker buildx imagetools inspect "$IMAGE:$VERSION" --format '{{.Manifest.Digest}}' 2>"$tmp/error"; then
    # After any other error, the version may be there.
    grep -qF "$IMAGE:$VERSION: not found" "$tmp/error" || { cat "$tmp/error" >&2; fail "cannot find out whether $IMAGE:$VERSION exists"; }
  fi
}

case ${1:-} in
  check)
    tag=$(git ls-remote --tags --refs "$REPO_URL" "refs/tags/v$VERSION")
    [ -z "$tag" ] || fail "the release v$VERSION exists already"
    digest=$(published)
    [ -z "$digest" ] || fail "$IMAGE:$VERSION exists already, but not its release. Run the failed jobs of its workflow run again."
    echo "$VERSION is new"
    ;;
  push)
    docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION="$VERSION" -f Containerfile \
      --output "type=image,name=$IMAGE,push=true,push-by-digest=true,name-canonical=true" --metadata-file "$tmp/metadata" .
    digest=$(jq -r '."containerimage.digest"' "$tmp/metadata")
    [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || fail "no digest of the image in the build metadata"
    echo "digest=$digest" | tee -a "${GITHUB_OUTPUT:-/dev/null}"
    ;;
  tag)
    [[ ${DIGEST:-} =~ ^sha256:[0-9a-f]{64}$ ]] || fail "'${DIGEST:-}' is not a digest"
    digest=$(published)
    if [ -z "$digest" ]; then
      docker buildx imagetools create -t "$IMAGE:$VERSION" "$IMAGE@$DIGEST"
      digest=$(published)
    fi
    [ "$digest" = "$DIGEST" ] || fail "$IMAGE:$VERSION is $digest, not $DIGEST"
    echo "Image: \`$IMAGE:$VERSION@$DIGEST\`" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
    ;;
  *) fail "usage: VERSION=1.2.3 scripts/release.sh check|push|tag" ;;
esac
