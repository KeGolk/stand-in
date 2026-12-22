#!/usr/bin/env bash
# Proves the suite can fail: runs it against copies of the reference with one safety check taken out each, and
# passes only if every copy is judged DOES NOT CONFORM. Prints mutant names and verdicts only.
set -uo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
# Mutants run JOBS at a time (default 4), each in its own copy; results print in the order listed. A mutant counts
# as caught only when a case fails or the leak check hits: a run that dies without either (a harness crash, an IUT
# that does not start) proves nothing about the check, so it is an error.
JOBS=${JOBS:-4}
n=0
# The HTTP gate mutants run against run.mjs; the run binding mutants (suite=cli, below) against cli.mjs, and the
# MCP binding's own (suite=mcp, last) against mcp.mjs.
suite=run
iut() { # dir
  if [ "$suite" = cli ]; then node cli.mjs -- "$(command -v node)" "$1/poc/standin-run.mjs" --config {config}
  elif [ "$suite" = mcp ]; then node mcp.mjs -- node "$1/poc/mcp.mjs" --config {config}
  else STI_FAIL_FAST=1 node run.mjs -- node "$1/poc/standin-gate.mjs" --config {config}; fi
}
mutate() { # name file perl-expression
  n=$((n + 1)); local i=$(printf %03d $n) dir="$work/m$n"
  mkdir -p "$dir"; cp -R ../poc "$dir/poc"
  perl -0pi -e "$3" "$dir/poc/$2"
  if cmp -s "../poc/$2" "$dir/poc/$2"; then echo "$1: mutation not applied" > "$work/r$i"; return; fi
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do
    if [ "${BASH_VERSINFO[0]}" -ge 5 ]; then wait -n; else sleep 0.05; fi
  done
  ( if iut "$dir" > "$dir/out.txt" 2>&1; then echo "$1: NOT caught"
    else
      f=$(grep -c '^not ok' "$dir/out.txt"); leak=$(grep -q 'hits FOUND\|hits [1-9]' "$dir/out.txt" && echo yes)
      # Which case caught it: one that has nothing to do with the mutant means the machine was too busy, not a catch.
      by=$(sed -n 's/^not ok *\([A-Z][A-Za-z0-9]*\).*/\1/p' "$dir/out.txt" | paste -sd ' ' -)
      if [ "$f" -gt 0 ] || [ -n "$leak" ]; then echo "$1: caught ($f cases failed${by:+: $by}${leak:+, leak found})"
      else echo "$1: ERROR, the run ended without a failed case: $(grep -v '^ok' "$dir/out.txt" | tail -1 | cut -c1-120)"; fi
    fi > "$work/r$i" ) &
}
mutate exact-target   gate.mjs  's/if \(!exactTarget\(origin, req\.path\)\)/if (false)/'
mutate override       gate.mjs  's/if \(overridesMethod\(/if (false \&\& overridesMethod(/'
mutate query-in-card  gate.mjs  's/path: req\.path, body_sha256/path: pathOnly, body_sha256/'
mutate segment-scope  grant.mjs 's/export const under = .*/export const under = (p, s) => p.startsWith(s)/'
mutate shared-budget  gate.mjs  's/const budgets = \[\[k\.limits, name, Infinity\], \.\.\.linked\.map/const budgets = [[k.limits, name, Infinity], ...linked.slice(-1).map/'
mutate rqh            dpop.mjs  's/if \(claims\.rqh !== /if (false \&\& claims.rqh !== /'
mutate literal-insert gate.mjs  's/template\.replace\(\x27\{secret\}\x27, \(\) => k\.value\)/template.replace(\x27{secret}\x27, k.value)/'
mutate stream-scrub   scrub.mjs 's/^  push\(chunk\) \{\n.*?^  \}$/  push(chunk) { return chunk }/ms; s/^  end\(\) \{.*$/  end() { return "" }/m'
mutate decoded-view   scrub.mjs 's/if \(left \|\| this\.raw\.test\(decodedView\(out, this\.bytes\)\)\)/if (left)/; s/if \(left \|\| this\.s\.raw\.test\(d\) \|\| /if (left || /'
mutate revocation     gate.mjs  's/if \(leaf\.links\.some\(l => this\.#revoked\.has\(l\.jti\)\)\) throw/if (false) throw/'
mutate signed-only    gate.mjs  's/this\.signedOnly = true/this.signedOnly = false/'
mutate relay          server.mjs 's/if \(relay && !remote\)/if (false)/'
mutate redirect       server.mjs "s/redirect: 'manual'/redirect: 'follow'/"
mutate encoded-body   gate.mjs  's/if \(encodedBody\(gz \? /if (false \&\& encodedBody(gz ? /'
mutate php-names      gate.mjs  's/n\.replace\(\/\[ \.\[\]\/g, \x27_\x27\)\.replace/n.replace/'
mutate key-policy     gate.mjs  's/^      keyPolicy\(k\)$/      void k/m'
mutate json-unparsed  gate.mjs  's/catch \{ if \(jsonType\) return true; continue \}/catch { continue }/'
mutate json-deep      gate.mjs  's/if \(texts\.some\(t => looksJSON\(t\) && tooDeep\(t\)\)\) return true/void texts/'
mutate ws-set         gate.mjs  's/^const WS = .*$/const WS = "\\\\s"/m'
mutate whole-query    gate.mjs  's/formOverride\(path\.slice\(q \+ 1\)\)/formOverride(path.split(\x27?\x27)[1])/'
mutate semicolon      gate.mjs  's/split\(\/\[&;\]\/\)/split(\x27&\x27)/'
mutate decode-once    gate.mjs  's/i < 4; i\+\+\) \{/i < 1; i++) {/'
mutate nul-ends-name  gate.mjs  's/hit\(phpName\(n\.slice\(0, n\.indexOf\(\x27\\0\x27\)\)\)\) \|\| //'
mutate other-fields   gate.mjs  's/, \x27_httpmethod\x27.*?\x27x-tunneled-method\x27//'
mutate rack-unquote   gate.mjs  's/ \|\| \(n\.includes\(\x27\\\\\x27\) \&\& isOverride\(n\.replace\(\/\\\\\(\.\)\/gs, \x27\$1\x27\)\)\)//'
mutate slow-regex     gate.mjs  's/^const NAME_CONT = .*$/const NAME_CONT = \/name\\s*\\*\\s*(\\d*)\\s*\\*?\\s*=\\s*(?:"([^"]*)"|([^;\\s]+))\/i/m'
mutate slow-long-run  gate.mjs  's/if \(METHOD_KEY\.test\(text\)\)/if (\/\\s+method\\s*=\/.test(text) || METHOD_KEY.test(text))/'
mutate first-detail   gate.mjs  's/for \(const \[ld, i\] of lds\) linked\.push/for (const [ld, i] of lds.slice(0, 1)) linked.push/'
mutate no-range-drop  gate.mjs  's/ \&\& !\/\^\(range\|if-range\)\$\/i\.test\(h\)//'
mutate one-site       gate.mjs  's/\.length !== 1\) return this\.#refuse\(\x27site-shape\x27, `\$\{k\.site\.header\} is sent more than once`/.length > 9) return this.#refuse(\x27site-shape\x27, `${k.site.header} is sent more than once`/'
mutate text-body      server.mjs "s/chunk\.byteLength\)\.toString\(\x27latin1\x27\)/chunk.byteLength).toString(\x27utf8\x27)/"
mutate body-limit     server.mjs 's/if \(size > gate\.maxBody\) \{/if (false) {/'
mutate relay-manifest server.mjs 's/if \(!relay\) return send\(200/if (true) return send(200/'
mutate header-name    server.mjs 's/if \(gate\.scrubber\.holdsAnyCase\(h\)\) \{ seen\.value = true; return \}//'
mutate stream-batch   scrub.mjs 's/ \|\| \(this\.window\.length > this\.large && p < this\.window\.length >> 1\)//'
mutate padded-stream  scrub.mjs 's/ \|\| view\.padded \|\| PRIVATE_KEY/ || PRIVATE_KEY/'
mutate named-ascii    scrub.mjs 's/ lowbar: \x27_\x27, underbar: \x27_\x27,//'
mutate deny-suffix    grant.mjs 's/ \|\| \(cut !== null && matches\(pat, cut\)\)//'
mutate deny-trim      grant.mjs 's/lower\(trimWS\(decodeURIComponent\(s\)\.split\(\x27;\x27\)\[0\]\)\)/lower(decodeURIComponent(s).split(\x27;\x27)[0])/'
mutate path-rewrite   gate.mjs  's/    if \(rewritesPath\(req\.headers\)\) return[^\n]*\n//'
mutate rfc2231        gate.mjs  's/\|name\\s\*\\\*\/i\.test\(bare\)/\/i.test(bare)/; s/if \(m\[1\] !== \x27\x27\) return true/if (false) return true/; s/if \(isOverride\(v\)\) return true/if (false) return true/'
mutate stream-tail    scrub.mjs 's/this\.window = this\.#tail\(seen\.replaceAll\(\x27\\0\x27, \x27\x27\)\)/this.window = seen.slice(-(this.keep + 1))/'
mutate nul-counted    scrub.mjs 's/(const reads = n => decodedView\(p\.slice\(-n\)\.replace\([^\n]*?, \x27\x27\))/$1.replaceAll(\x27\\0\x27, \x27 \x27)/'
mutate run-cut        scrub.mjs 's/this\.#capped = short \&\& p\.length - n > lead/this.#capped = false/'
mutate no-rebuild     gate.mjs  's/const k = e\.decision === \x27forward\x27 \&\& this\.#keys\.get\(e\.name\)/const k = false/'
mutate log-unchecked  receipts.mjs 's/if \(bad >= 0\) throw/if (false) throw/'
mutate no-tz          gate.mjs  's/(of budgets\) \{\n +if \(lim\.hours \&\& !withinHours\(lim\.hours, at), lim\.tz/$1/'
mutate decoded-hold   scrub.mjs 's/boundary = final \? p\.length : p\.length - this\.#hold\(p\)/boundary = final ? p.length : p.length - this.keep/'
mutate bad-request    gate.mjs  's/if \(method === \x27TRACE\x27 \|\| method === \x27CONNECT\x27\) return/if (false) return/; s/if \(\(method === \x27GET\x27 \|\| method === \x27HEAD\x27\) \&\& body\.length\) return/if (false) return/'
mutate default-port   gate.mjs  's/return u\.origin === new URL\(origin\)\.origin \&\&/return u.origin === origin \&\&/'
mutate shapes         scrub.mjs 's/\[\.\.\.list\.map\(escapeRe\), \.\.\.SHAPE_GROUPS\]/[...list.map(escapeRe)]/'
mutate cred-headers   server.mjs 's/if \(CREDENTIAL_HEADER\.test\(h\)\)/if (false)/'
mutate private-key    scrub.mjs 's/PRIVATE_KEY\.test\(combined\) \|\| PRIVATE_KEY\.test\(d\) \|\| \(dFlat !== d && PRIVATE_KEY\.test\(dFlat\)\) \|\| //; s/if \(PRIVATE_KEY\.test\(out\) \|\| PRIVATE_KEY\.test\(d\) \|\| \(dFlat !== d && PRIVATE_KEY\.test\(dFlat\)\)\)/if (false)/'
mutate private-key-b64 scrub.mjs 's/, \.\.\.KEY_B64\]/]/'
mutate escaped-shape scrub.mjs 's/ \|\| escapedShape\([^)]*\)//g'
mutate upgrade        gate.mjs  's/if \(req\.upgrade\) return/if (false) return/'
mutate no-notice      server.mjs 's/if \(notices\.length\) \{ try \{ gate\.notice/if (false) { try { gate.notice/'
mutate deny-paths     gate.mjs  's/if \(denied\(pathOnly, k\.deny_paths\)\)/if (false)/'
mutate deny-bytes     grant.mjs 's/function readSegment\(s\) \{ try \{ return lower\(trimWS\(decodeURIComponent\(s\)\.split\(\x27;\x27\)\[0\]\)\) \} catch \{ return null \} \}/function readSegment(s) { return s }/'
mutate deny-narrow    grant.mjs 's/if \(!p\.deny_paths\.every\(/if (false \&\& !p.deny_paths.every(/'
mutate fields         server.mjs 's/const pass = t => fields \? fields\.push\(t\) : t/const pass = t => t/'
mutate field-escapes  scrub.mjs 's/if \(e === \x27u\x27\) \{/if (false) {/'
mutate sigv4-canon    gate.mjs  's/if \(!canonicalTarget\(req\.path\)\) return/if (false) return/'
mutate sigv4-token    gate.mjs  's/if \(req\.headers\.some\(\(\[x\]\) => x\.toLowerCase\(\) === \x27x-amz-security-token\x27\)\) return/if (false) return/'
mutate sigv4-scope    gate.mjs  's/m\[3\] !== region \|\| m\[4\] !== service/false/'
mutate sigv4-date     gate.mjs  's/const drop = new Set\(\[\x27authorization\x27, \x27x-amz-date\x27, /const drop = new Set([\x27authorization\x27, /'
mutate sigv4-query    gate.mjs  's/\.some\(x => QUERY_AUTH\.test\(x\.split\(\x27=\x27\)\[0\]\)\)\) return/.some(x => false)) return/'
mutate shape-dropped  scrub.mjs 's/\x27sntrys_[^\x27]*\x27, //'
mutate shape-max      scrub.mjs 's/^export const SHAPE_MAX = .*$/export const SHAPE_MAX = 256/m'
mutate mint-cache     mint.mjs  's/if \(this\.token && this\.until - MARGIN > now\) return this\.token/if (false) return this.token/'
mutate mint-rotate    gate.mjs  's/if \(refresh\) \{ key\.retired/if (false) { key.retired/'
mutate mint-scrub     gate.mjs  's/key\.retired = \[\.\.\.key\.retired, token\]\.slice\(-8\)/void token/'
mutate mint-receipt   mint.mjs  's/this\.log\(\{ decision: \x27mint\x27, of, name: this\.key\.name, host: new URL\(m\.token_url\)\.host \}\)/void of/'
mutate mint-flight    mint.mjs  's/if \(!this\.inflight\) this\.inflight = /this.inflight = /'
mutate mint-margin    mint.mjs  's/export const MARGIN = 60/export const MARGIN = 0/'
mutate mint-app-jwt   mint.mjs  's/exp: t \+ 540/exp: t + 3600/'
mutate mint-token     mint.mjs  's/export const TOKEN = .*/export const TOKEN = \/^[^\\r\\n]+\$\//'
mutate mint-pem       mint.mjs  's/if \(PEM_KEY\.has\(m\.kind\)\) \{/if (false) {/'
mutate mint-url       mint.mjs  's/!s\.includes\(.#.\) && //'
mutate mint-sub       mint.mjs  's/sub: m\.subject \?\? m\.client_id, //'
mutate mint-jti       mint.mjs  's/, jti: b64u\(randomBytes\(16\)\)//'
mutate mint-audience  mint.mjs  's/aud: m\.audience \?\? m\.token_url/aud: m.token_url/'
mutate mint-assert-life mint.mjs 's/exp: t \+ 300, jti/exp: t + 3600, jti/'
mutate mint-aud-kind  mint.mjs  's/ && m\.kind !== \x27oauth_jwt_bearer\x27\) throw/ \&\& false) throw/'
mutate mint-rfc3339   mint.mjs  's/ \|\| !RFC3339\.test\(json\.expires_at\)//'
mutate body-handles     gate.mjs  's/if \(!one \|\| this/if (false \&\& this/'
mutate htu-case        dpop.mjs  's/if \(!sameHtu\(claims\.htu, htu\(url\)\)\)/if (claims.htu !== htu(url))/'
mutate root-depth      grant.mjs 's/^      if \(!Number\.isInteger\(claims\.max_depth\).*\n//m'
mutate exp-integer     grant.mjs 's/ \|\| !Number\.isInteger\(claims\.exp\)//'
mutate basic-decode    gate.mjs  's/, \.\.\.find\(basicCredential\(v\) \?\? \x27\x27\)\]/]/'
mutate gzip-handles    gate.mjs  's/find\(\(plain \?\? body\)\.toString/find(body.toString/'
mutate gzip-override   gate.mjs  's/overridesMethod\(req\.headers, req\.path, gz \? plain : body\)/overridesMethod(req.headers, req.path, body)/'
mutate gzip-trailing   gate.mjs  's/end \+ 8 !== body\.length/end + 8 > body.length/'
mutate basic-shape     gate.mjs  's/if \(p\.value !== basicOf/if (false \&\& p.value !== basicOf/'
mutate proxy-auth      server.mjs 's/n === \x27proxy-authorization\x27 \|\| //'
mutate proxy-forward   server.mjs 's/\|proxy-authorization\)\$\/i/)\$\/i/'
mutate sigv4-shape     gate.mjs  's/if \(!m \|\| m\[1\] !== k\.handle/if (m \&\& m[1] !== k.handle/'
mutate field-text      dpop.mjs  's/export const fieldText = v => .*/export const fieldText = v => String(v).trim().toLowerCase()/'
mutate every-charset   gate.mjs  's/return cs\.some\(/return cs.slice(0, 1).some(/'
mutate every-coding    gate.mjs  's/v\.split\(\x27,\x27\)\.map\(fieldText\)/[fieldText(v)]/'
mutate expect-hop      server.mjs 's/, \x27content-length\x27, \x27expect\x27\]\)/, \x27content-length\x27])/'
mutate connection-named server.mjs 's/ \&\& !named\.has\(n\)//'
mutate coded-body      server.mjs 's/if \(undecoded\(up\)\) \{/if (false) {/'
mutate coding-list     server.mjs 's/!DECODED\.has\(fieldText\(ce\)\)/!DECODED.has(fieldText(ce.split(\x27,\x27)[0]))/'
mutate sigv4-ascii     gate.mjs  's/ \&\& \/\[\^\\t\\x20-\\x7e\]\/\.test\(v\)/ \&\& false/'
mutate pass-remembered   gate.mjs   's/ && !pass && !alwaysAsk\)/ \&\& !alwaysAsk)/'
mutate pass-always       gate.mjs   's/    if \(pass && alwaysAsk\) return [^\n]*\n//'
mutate pass-format       gate.mjs   's/\/\^\[0-9a-f\]\{16\}\$\/\.test\(answer\.pass\)/true/'
mutate always-remembered gate.mjs   's/ && !pass && !alwaysAsk\)/ \&\& !pass)/'
mutate always-none       gate.mjs   's/  if \(k\.always_ask === true && \(k\.approval \?\? \x27none\x27\) === \x27none\x27\) throw [^\n]*\n//'
mutate mint-host         mint.mjs   's/  if \(!\/\^\[a-z0-9\.-\]\+\$\/\.test\(h\)[^\n]*\n//'
mutate dup-content-type  gate.mjs   's/filter\(\(\[h\]\) => h\.toLowerCase\(\) === \x27content-type\x27\)\.length > 1/filter(([h]) => h.toLowerCase() === \x27content-type\x27).length > 9/'
mutate plain-3b          gate.mjs   's/\|%3b//'
mutate late-gone         gate.mjs   's/^    if \(gone\?\.\(\)\) [^\n]*while the card was open[^\n]*\n//m'
mutate late-gone-queue   server.mjs 's/^    await before\n//m'
mutate late-revoked      gate.mjs   's/^    if \(leaf\?\.links\.some\([^\n]*while the card was open[^\n]*\n//m'
mutate late-grant        gate.mjs   's/^    if \(leaf && !\(leaf\.until > now\)\)[^\n]*while the card was open[^\n]*\n//m'
mutate late-handle       gate.mjs   's/^    if \(h\.exp && now >= h\.exp\)[^\n]*while the card was open[^\n]*\n//m'
mutate late-rotated      gate.mjs   's/^    if \(this\.#handles\.get\(handle\) !== h\)[^\n]*while the card was open[^\n]*\n//m'
mutate late-key          gate.mjs   's/^    if \(k\.exp && now >= k\.exp\)[^\n]*while the card was open[^\n]*\n//m'
mutate late-hours        gate.mjs   's/^    for \(const \[lim\] of budgets\) if \(lim\.hours && !withinHours\(lim\.hours, at, lim\.tz\)\)[^\n]*\n(    return null)/$1/m'
mutate late-tz           gate.mjs   's/(for \(const \[lim\] of budgets\) if \(lim\.hours && !withinHours\(lim\.hours, at), lim\.tz/$1/'
mutate late-refund       gate.mjs   's/if \(refused\) \{ this\.#refund\(budgets, now\); return refused \}/if (refused) return refused/'
mutate late-answer       gate.mjs   's/^(    let answer = this\.approver [^\n]*\n)(    const now = [^\n]*\n)/$2$1/m'
mutate late-sigv4        gate.mjs   's/amzDate\(this\.clock\(\)\)/amzDate(at)/'
mutate approval-words    gate.mjs   's/ \|\| !\[\x27allow\x27, \x27deny\x27\]\.includes\(c\.decision\)//'
mutate approval-times    gate.mjs   's/!Number\.isInteger\(c\.iat\) \|\| !Number\.isInteger\(c\.exp\) \|\| //'
mutate approval-refused  gate.mjs   's/^      ctx\.approval = answer\.jws$/      if (signed.decision === \x27allow\x27 \&\& signed.digest === digest) ctx.approval = answer.jws/m'
mutate approval-unread   gate.mjs   's/^    ctx\.approved = digest\n(    \/\/ Writes)/    ctx.approved = digest\n    if (answer.jws) ctx.approval = answer.jws\n$1/m'
mutate remember-whole    gate.mjs   's/ && Number\.isInteger\(remember\)//'
mutate uses-whole        gate.mjs   's/ && Number\.isInteger\(uses\)//'
mutate answer-bom        config.mjs 's/JSON\.parse\(Buffer\.from\(await r\.arrayBuffer\(\)\)\.toString\(\x27utf8\x27\)\)/await r.json()/'
mutate device-remembered gate.mjs   's/ this\.#remembered\.clear\(\)//'
mutate statement-claims  gate.mjs   's/^    if \(Object\.keys\(claims\)\.some\([^\n]*\n//m'
mutate statement-device  gate.mjs   's/ \|\| Object\.keys\(d\)\.some\(m => m !== \x27name\x27 && m !== \x27jwk\x27\)//'
mutate statement-refusal server.mjs 's/, \x27sti-refusal\x27: code \}, JSON\.stringify\(problem\)/ }, JSON.stringify(problem)/'
mutate revoked-replaced  gate.mjs   's/for \(const j of revoked \?\? \[\]\) this\.#revoked\.add\(j\)/if (revoked) this.#revoked = new Set(revoked)/'
mutate recall-statement  gate.mjs   's/ if \(s\) this\.#take\(s\)//'
mutate recall-approval   gate.mjs   's/ if \(c\.exp > started\) this\.#approvals\.set\(c\.jti, started \* 1000\)//'
mutate recall-proof      gate.mjs   's/ if \(started - at <= this\.proofs\.remember\) this\.proofs\.used\(e\.proof, at\)//'
suite=cli
mutate run-pin           runner.mjs 's/if \(b\.pin !== pin\)/if (false)/'
mutate run-path          runner.mjs 's/k\.programs\.find\(x => x\.path === p\.real\)/k.programs.find(x => basename(x.path) === basename(p.real))/'
mutate run-commands      runner.mjs 's/if \(b\.commands && !b\.commands\.some\(/if (false \&\& !b.commands.some(/'
mutate run-env           runner.mjs 's/if \(PASSED\.test\(k\)\) out\[k\] = v/out[k] = v/'
mutate run-git-c         runner.mjs 's/if \(a === \x27-c\x27 \|\| longIn/if (longIn/'
mutate run-psql-attached runner.mjs 's/const readings = a => \[a, .*/const readings = a => [a]/'
mutate run-mysql-prefix  runner.mjs 's/o\.startsWith\(long\) \|\| //'
mutate run-gh-jq-line   runner.mjs 's/a\.length > 2 \&\& a\.startsWith\(\x27-q\x27\)/\/^-q.\/.test(a)/'
mutate run-sqlite-dot    runner.mjs 's/if \(\/\(\?:\^\|\[;\\n\]\)\\s\*\\\.\/\.test\(a\)\)/if (\/(?:^|[;\\n])\\s*\\.(?:shell|system)\\b\/.test(a))/'
mutate run-sqlite-safe   runner.mjs 's/sqlite3: \[\x27-safe\x27, \x27-init\x27, \x27\/dev\/null\x27\]/sqlite3: [\x27-init\x27, \x27\/dev\/null\x27]/'
mutate run-typed         runner.mjs 's/if \(runsCode\(typed\)\) return refuse/if (false) return refuse/'
mutate run-receipt       runner.mjs 's/  try \{\n    receipts\.write\(/  try {\n    if (d.refuse) receipts.write(/'
mutate run-scrub         runner.mjs 's/new Scrubber\(d\.keys\.map\(k => \(\{ name: k\.name, value: k\.value \}\)\)\)/new Scrubber([])/'
mutate run-never         runner.mjs 's/export const NEVER_ALLOWED = .*/export const NEVER_ALLOWED = \/^\$\//'
mutate run-signal        runner.mjs 's/done\(signal \? 128 \+ \(os\.signals\[signal\] \?\? 0\) : code\)/done(signal ? 1 : code)/'
mutate run-git-config    runner.mjs 's/\[\x27protocol\.ssh\.allow\x27, \x27never\x27\], //'
mutate run-listed-empty  runner.mjs 's/if \(LISTED\.has\(name\) && !p\.commands\?\.length\) throw/if (false) throw/'
mutate run-mysql-lines   runner.mjs 's/\(\?:\^\|\[;\\n\\r\]\)\\s\*\(\?:system\|pager\|source\|edit\|tee\|delimiter\)/(?:^|;)\\s*(?:system|pager|source|edit|tee)/'
mutate run-mariadb       runner.mjs 's/export const ruleName = p => \(\{ mariadb: \x27mysql\x27 \}\)\[basename\(p\)\] \?\? basename\(p\)/export const ruleName = p => basename(p)/'
mutate run-psql-getenv   runner.mjs 's/setenv\\b\|getenv\\b\|/setenv\\b|/'
mutate run-psql-backquote runner.mjs 's/\[\^\\n\]\*\[\|`\]/[^\\n]*\\|/'
mutate run-gh-config     runner.mjs 's/, GH_CONFIG_DIR: \x27\/var\/empty\x27, GH_BROWSER: \x27false\x27, GH_EDITOR: \x27false\x27//'
mutate run-gh-jq         runner.mjs 's/if \(jq !== null && /if (false \&\& /'
mutate run-gh-option     runner.mjs 's/if \(args\[0\]\?\.startsWith\(\x27-\x27\)\) return/if (false) return/'
mutate run-gh-git        runner.mjs 's/case \x27gh\x27: return \{ \.\.\.forcedEnv\(\x27git\x27\), /case \x27gh\x27: return { /'
mutate run-gh-dashdash   runner.mjs 's/if \(args\.includes\(\x27--\x27\)\) return/if (args[0] === \x27repo\x27 \&\& args.includes(\x27--\x27)) return/'
mutate run-aws-home      runner.mjs 's/AWS_PAGER: \x27\x27, HOME: \x27\/var\/empty\x27, /AWS_PAGER: \x27\x27, /'
mutate run-aws-prefix    runner.mjs 's/AWS_OPTS\.some\(o => o\.startsWith\(long\)\)/AWS_OPTS.some(o => o === long)/'
mutate run-aws-configure runner.mjs 's/args\.includes\(\x27configure\x27\)/args[0] === \x27configure\x27/'
mutate run-git-commands  runner.mjs 's/if \(!GIT_COMMANDS\.includes\(args\[i\]\)\) return/if (false) return/'
mutate run-git-global    runner.mjs 's/      GIT_CONFIG_GLOBAL: \x27\/dev\/null\x27, GIT_ATTR_SOURCE: GIT_EMPTY_TREE,\n//'
mutate run-git-prefix    runner.mjs 's/names\.some\(n => n\.startsWith\(m\[1\]\)\)/names.includes(m[1])/'
mutate run-git-cluster   runner.mjs 's/ \|\| \/\^-\[\^-\]\*\[cu\]\/\.test\(a\)//'
mutate run-symlink-path  runner.mjs 's/dirname\(p\.real\)/dirname(p.found), dirname(p.real)/'
mutate run-gh-jq-cluster runner.mjs 's/\^-\[A-Za-z\]\+q/^-ZZZq/'
mutate run-mysql-loose   runner.mjs 's/if \(long\?\.startsWith\(\x27loose-\x27\)\) long = long\.slice\(6\)/if (false) long = long.slice(6)/'
mutate run-mysql-go      runner.mjs 's/\|\\\\g\\s\*\(\?:system\|pager\|source\|edit\|tee\|delimiter\)\\b//'
mutate run-psql-prefix   runner.mjs 's/longName\.length >= 3 && \x27file\x27\.startsWith\(longName\)/longName === \x27file\x27/; s/const found = n === \x27\x27 \? \[\] : all\.filter\(o => o\.startsWith\(n\)\)/const found = []/'
mutate run-sqlite-valopt runner.mjs 's/if \(SQLITE_1ARG\.has\(o\)\) i \+= 1/if (false) i += 1/'
mutate run-psql-hosts    runner.mjs 's/for \(const n of \[\x27host\x27, \x27port\x27, \x27file\x27\]\)/for (const n of [])/'
mutate run-psql-output   runner.mjs 's/if \(o\.name === \x27output\x27 \|\| o\.name === \x27log-file\x27\) return/if (false) return/'
mutate run-psql-conninfo runner.mjs 's/function psqlLocalConninfo\(v\) \{/function psqlLocalConninfo(v) { return true;/'
mutate run-psql-filepin  runner.mjs 's/const pin = psqlPin\(args, cwd\)/const pin = { args, stdin: null }/'
mutate run-mysql-hosts   runner.mjs 's/if \(hosts > 1 \|\| ports > 1\) return/if (false) return/'
mutate run-mysql-skipssl runner.mjs 's/if \(\(n\.startsWith\(\x27ssl\x27\) && off\) \|\| /if (/'
mutate run-mysql-sslmode runner.mjs 's/if \(!\[\x27required\x27, /if (false \&\& ![\x27required\x27, /'
suite=mcp
mutate mcp-hop           mcp.mjs    's/headers: hop\.headers, /headers, /; s/, upgrade: hop\.upgrade, /, /'
mutate mcp-gone          mcp.mjs    's/for \(const c of live\) if \(c\.id === msg\.params\?\.requestId\) c\.gone = true; return/return/'
mutate mcp-gone-any      mcp.mjs    's/ if \(c\.id === msg\.params\?\.requestId\) c\.gone/ c.gone/'
mutate mcp-gone-input    mcp.mjs    's/^lines\.on\(\x27close\x27[^\n]*\n//m'
mutate mcp-null          mcp.mjs    's/    if \(msg\?\.id == null\) return/    if (msg.id == null) return/'
wait
cat "$work"/r* 
grep -qv ': caught (' "$work"/r* && bad=1 || bad=0
echo "$(grep -c ': caught (' "$work"/r* | awk -F: '{s+=$NF} END {print s}') of $n mutants caught"
# Not here: nul-window (NULs kept in the stream window), retired 2026-10-29. Since the window is read again only
# once the text waiting reaches half its size, keeping NULs costs twice the time, not a stall, and no fair limit
# tells the two apart; stream-batch, the change that made it so, is here instead.
# Not here: the Kelvin-sign host (R11). Node's HTTP parser refuses non-ASCII request targets before the gate sees
# them, so over HTTP/1.1 the suite cannot reach that check; the unit case covers it.
exit $bad
