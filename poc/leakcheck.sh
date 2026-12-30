#!/usr/bin/env bash
# Planted-value leak check for the Stand-in reference swap point. Runs the end-to-end case with a random value, then
# greps every form of it over what the agent saw, the receipts, and the Claude transcripts. The upstream log is the
# positive control: it must hold the value, or the check proves nothing. `--mutant` runs the same check on a copy
# whose scrub does nothing, and passes only if the check catches it. Prints counts and file names only.
set -euo pipefail
self="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$self")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=.
if [ "${1:-}" = "--mutant" ]; then
  # Two mutants, run one at a time by `--mutant whole` and `--mutant stream`; plain `--mutant` runs both.
  if [ -z "${2:-}" ]; then "$self" --mutant whole && "$self" --mutant stream; exit $?; fi
  mkdir "$work/src" && cp -R ./*.mjs test "$work/src/"
  case "$2" in
    whole) perl -pi -e 's/^  scrub\(text, seen = null\) \{$/  scrub(text, seen = null) { return String(text) }\n  unused(text, seen) {/' "$work/src/scrub.mjs"
           grep -q 'scrub(text, seen = null) { return String(text) }' "$work/src/scrub.mjs" || { echo "mutation not applied"; exit 1; } ;;
    stream) perl -0pi -e 's/^  \*pieces\(chunk\) \{\n.*?^  \}$/  *pieces(chunk) { yield chunk }/ms; s/^  \*rest\(\) \{.*$/  *rest() { }/m' "$work/src/scrub.mjs"
           grep -q '\*pieces(chunk) { yield chunk }' "$work/src/scrub.mjs" || { echo "mutation not applied"; exit 1; } ;;
    *) echo "mutants: whole, stream"; exit 2 ;;
  esac
  src="$work/src"
fi
status=0
(cd "$src" && STI_LEAK_DIR="$work" node --test test/e2e.mjs) > "$work/test.log" 2>&1 || status=$?
[ -s "$work/plant" ] || { echo "no plant file"; exit 1; }

agent=$(grep -rlF -f "$work/plant" "$work/agent" || true)
control=$(grep -rlF -f "$work/plant" "$work/upstream" || true)
transcripts=""
[ -d "$HOME/.claude/projects" ] && transcripts=$(grep -rlF -f "$work/plant" "$HOME/.claude/projects" || true)

echo "e2e test: $([ $status -eq 0 ] && echo pass || echo fail)"
echo "agent side: $(ls "$work/agent" | wc -l | tr -d ' ') files, hits: $(echo "$agent" | grep -c . || true)"
echo "transcripts: hits: $(echo "$transcripts" | grep -c . || true)"
echo "positive control (upstream log): $([ -n "$control" ] && echo found || echo MISSING)"
if [ "$src" != . ]; then
  [ -n "$agent" ] && echo "mutant ($2 scrub off): caught, the check can fail" && exit 0
  echo "mutant ($2 scrub off): NOT caught"; exit 1
fi
[ $status -eq 0 ] && [ -z "$agent" ] && [ -z "$transcripts" ] && [ -n "$control" ] && echo "leak check: PASS" && exit 0
echo "leak check: FAIL"; exit 1
