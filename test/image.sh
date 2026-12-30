#!/bin/sh
# Prints the image of ClamAV.
sed -n 's/^FROM //p' "$(dirname "$0")/../clamav/Containerfile"
