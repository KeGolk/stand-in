#!/usr/bin/env bash
# Says which mutants in conformance/selftest.sh no longer change the reference (the selftest would count them as
# missed). Run after any edit to poc/. Prints nothing and exits 0 when every mutant applies.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
bad=0
while IFS=$'\t' read -r name file expr; do
  cp "poc/$file" "$tmp"
  perl -0pi -e "$expr" "$tmp" 2>/dev/null || true
  if cmp -s "poc/$file" "$tmp"; then echo "NOT applied: $name"; bad=1; fi
done < <(perl -ne 'print "$1\t$2\t$4\n" if /^mutate\s+(\S+)\s+(\S+)\s+([\x27"])(.*)\3\s*$/' conformance/selftest.sh)
exit $bad
