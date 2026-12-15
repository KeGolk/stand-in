#!/usr/bin/env bash
# Copy this repository's protocol files into a Hushporter checkout's protocol/ folder, so its daily review and
# GateCore run the same suite. Keeps Hushporter's own protocol/README.md. Commit there with only those paths.
#
#   tools/sync-to-hushporter.sh ../hushporter
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
dest=${1:?usage: tools/sync-to-hushporter.sh HUSHPORTER_CHECKOUT}
[ -d "$dest/protocol" ] || { echo "no protocol/ folder in $dest" >&2; exit 1; }
rev=$(git -C "$here" rev-parse --short HEAD)
[ -z "$(git -C "$here" status --porcelain)" ] || { echo "commit here first: the copy names a commit" >&2; exit 1; }
# Only tracked files, as committed: no node_modules, binaries or local logs.
paths=(LICENSE NOTICE SPEC.md check.sh poc conformance impl-go tools/prepublic-scan.mjs tools/package.mjs tools/test)
for p in "${paths[@]}"; do rm -rf "${dest:?}/protocol/$p"; done
git -C "$here" archive HEAD "${paths[@]}" | tar -x -C "$dest/protocol"
echo "copied stand-in $rev into $dest/protocol; now in $dest:"
echo "  git add -- protocol && git commit -m \"Stand-in: take KeGolk/stand-in $rev\" -- protocol"
