#!/usr/bin/env bash
# Local CI for Stand-in: every check the spec's status table rests on, in one run, with a log. Runs the reference's
# unit tests, the Go tests, both implementations through the HTTP and MCP suites, the differential fuzzer, the
# mutant selftest and the planted-value leak check with its mutants, and the Go fuzz targets against the reference
# (GOFUZZ each, default 15s). Prints one line per step and the log path; exits 1 if any step fails. Needs Node 22 and Go. `--quick` skips the mutant selftest (about 6 minutes).
#
#   ./check.sh                 # everything, the fuzz 6,000 requests over two seeds
#   FUZZ=40000 ./check.sh      # the full fuzz, split over eight seeds
set -uo pipefail
cd "$(dirname "$0")"
here=$PWD
quick=0; [ "${1:-}" = "--quick" ] && quick=1
FUZZ=${FUZZ:-6000}
logdir=${STI_CHECK_DIR:-$HOME/.cache/hushporter-repo}
mkdir -p "$logdir"
log="$logdir/standin-check-$(date -u +%Y%m%dT%H%M%SZ).log"
rev=$(git rev-parse --short HEAD 2>/dev/null || echo none)
dirty=$(git status --porcelain -- . 2>/dev/null | grep -c . || true)
echo "Stand-in check, $rev ($dirty changed files), node $(node -v), $(cd impl-go && go version | cut -d' ' -f3), $(date -u)" > "$log"
fail=0
step() { # name command...
  local name=$1; shift
  local t0=$SECONDS
  echo "=== $name: $*" >> "$log"
  if "$@" >> "$log" 2>&1; then printf '%-28s pass  %4ss\n' "$name" $((SECONDS - t0)) | tee -a "$log"
  else printf '%-28s FAIL  %4ss\n' "$name" $((SECONDS - t0)) | tee -a "$log"; fail=1; fi
}
# The Go swap point also builds for Windows, so a stand-alone release can ship it there (the run binding is Unix's).
gotest() { (cd impl-go && go vet ./... && go test -count=1 ./... && go build -o standin-go . && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./... && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o /dev/null .); }
# Each Go fuzz target, checked against the reference, for GOFUZZ (default 15s).
gofuzz() { (cd impl-go && for t in FuzzDenied FuzzHandles FuzzFieldCut FuzzCanonicalTarget FuzzTokenURL FuzzTokenOf FuzzListedRefusal FuzzBasicCredential FuzzGunzip FuzzMethodOverride FuzzScrub; do go test -run '^$' -fuzz "^$t\$" -fuzztime "${GOFUZZ:-15s}" ./swappoint || exit 1; done); }
# The fuzz splits FUZZ requests over seeds so a failure names a small reproducible run.
fuzz() {
  local seeds=(20261028 7 101 202 303 404 505 606) per k=2
  [ "$FUZZ" -ge 24000 ] && k=8
  per=$((FUZZ / k))
  for s in "${seeds[@]:0:$k}"; do (cd conformance && node diff.mjs --n "$per" --seed "$s") || return 1; done
}
step "reference unit tests" bash -c 'cd poc && npm test --silent'
step "go vet, tests, build" gotest
step "go fuzz against reference" gofuzz
step "HTTP suite, reference" bash -c 'cd conformance && node run.mjs'
step "HTTP suite, Go" bash -c "cd conformance && node run.mjs -- '$here/impl-go/standin-go' --config {config}"
step "MCP suite, reference" bash -c 'cd conformance && node mcp.mjs'
step "MCP suite, Go" bash -c "cd conformance && node mcp.mjs -- '$here/impl-go/standin-go' --config {config}"
step "run binding suite, reference" bash -c 'cd conformance && node cli.mjs'
step "run binding suite, Go" bash -c "cd conformance && node cli.mjs -- '$here/impl-go/standin-go' --config {config}"
step "harness leaves nothing running" bash -c 'cd conformance && node test/orphans.mjs'
step "differential fuzz $FUZZ" fuzz
step "leak check" poc/leakcheck.sh
step "leak check mutants" poc/leakcheck.sh --mutant
step "release archives" node --test tools/test/package.mjs
[ $quick = 0 ] && step "suite selftest (mutants)" conformance/selftest.sh
grep -E '^([0-9]+ passed|[0-9]+ of [0-9]+ mutants|[0-9]+ requests, seed|leak check)' "$log" | sed 's/^/  /' | sort | uniq -c | sed 's/^ *1 //'
echo "log: $log"
exit $fail
