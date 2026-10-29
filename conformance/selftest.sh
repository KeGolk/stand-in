#!/bin/bash
# Proves the suite can fail: runs it against copies of the reference with one safety check taken out each, and
# passes only if every copy is judged DOES NOT CONFORM. Prints mutant names and verdicts only.
set -uo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mutate() { # name file perl-expression
  rm -rf "$work/poc"; cp -R ../poc "$work/poc"
  perl -0pi -e "$3" "$work/poc/$2"
  if cmp -s "../poc/$2" "$work/poc/$2"; then echo "$1: mutation not applied"; bad=1; return; fi
  if node run.mjs -- node "$work/poc/standin-gate.mjs" --config {config} > "$work/out.txt" 2>&1; then echo "$1: NOT caught"; bad=1
  else echo "$1: caught ($(grep -c '^not ok' "$work/out.txt") cases failed$(grep -q 'hits FOUND\|hits [1-9]' "$work/out.txt" && echo ', leak found'))"; fi
}
bad=0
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
mutate encoded-body   gate.mjs  's/if \(encodedBody\(req\.headers\)\)/if (false)/'
mutate php-names      gate.mjs  's/return n\.replace\(\/\[ \.\[\]\/g, \x27_\x27\)/return n/'
mutate key-policy     gate.mjs  's/^      keyPolicy\(k\)$/      void k/m'
mutate first-detail   gate.mjs  's/for \(const \[ld, i\] of lds\) linked\.push/for (const [ld, i] of lds.slice(0, 1)) linked.push/'
mutate no-range-drop  gate.mjs  's/ \&\& !\/\^\(range\|if-range\)\$\/i\.test\(h\)//'
mutate one-site       gate.mjs  's/\.length !== 1\) return this\.#refuse\(\x27site-shape\x27, `\$\{k\.site\.header\} is sent more than once`/.length > 9) return this.#refuse(\x27site-shape\x27, `${k.site.header} is sent more than once`/'
mutate text-body      server.mjs "s/chunk\.byteLength\)\.toString\(\x27latin1\x27\)/chunk.byteLength).toString(\x27utf8\x27)/"
mutate body-limit     server.mjs 's/if \(size > gate\.maxBody\) \{/if (false) {/'
mutate relay-manifest server.mjs 's/if \(!relay\) return send\(200/if (true) return send(200/'
mutate header-name    server.mjs 's/if \(gate\.scrubber\.holdsAnyCase\(h\)\) \{ seen\.value = true; return \}//'
mutate nul-window     scrub.mjs 's/this\.#tail\(seen\.replaceAll\(\x27\\0\x27, \x27\x27\)\)/this.#tail(seen)/'
mutate padded-stream  scrub.mjs 's/ \|\| view\.padded \|\| PRIVATE_KEY/ || PRIVATE_KEY/'
mutate rfc2231        gate.mjs  's/\|name\\s\*\\\*\/i\.test\(bare\)/\/i.test(bare)/; s/if \(m\[1\] !== \x27\x27\) return true/if (false) return true/; s/if \(isOverride\(v\)\) return true/if (false) return true/'
mutate stream-tail    scrub.mjs 's/this\.window = this\.#tail\(seen\.replaceAll\(\x27\\0\x27, \x27\x27\)\)/this.window = seen.slice(-(this.keep + 1))/'
mutate nul-counted    scrub.mjs 's/const reads = n => decodedView\(p\.slice\(-n\)\.replace\(\/\^\[#xX0-9a-fA-F\]\*;\?\/, \x27\x27\)/const reads = n => decodedView(p.slice(-n).replace(\/^[#xX0-9a-fA-F]*;?\/, \x27\x27).replaceAll(\x27\\0\x27, \x27 \x27)/'
mutate run-cut        scrub.mjs 's/this\.#capped = short \&\& p\.length - n > lead/this.#capped = false/'
mutate no-rebuild     gate.mjs  's/const k = e\.decision === \x27forward\x27 \&\& this\.#keys\.get\(e\.name\)/const k = false/'
mutate log-unchecked  receipts.mjs 's/if \(bad >= 0\) throw/if (false) throw/'
mutate no-tz          gate.mjs  's/if \(lim\.hours \&\& !withinHours\(lim\.hours, at, lim\.tz\)\)/if (lim.hours \&\& !withinHours(lim.hours, at))/'
mutate decoded-hold   scrub.mjs 's/boundary = final \? p\.length : p\.length - this\.#hold\(p\)/boundary = final ? p.length : p.length - this.keep/'
mutate bad-request    gate.mjs  's/if \(method === \x27TRACE\x27 \|\| method === \x27CONNECT\x27\) return/if (false) return/; s/if \(\(method === \x27GET\x27 \|\| method === \x27HEAD\x27\) \&\& body\.length\) return/if (false) return/'
mutate default-port   gate.mjs  's/return u\.origin === new URL\(origin\)\.origin \&\&/return u.origin === origin \&\&/'
mutate shapes         scrub.mjs 's/\[\.\.\.list\.map\(escapeRe\), \.\.\.SHAPES\]/[...list.map(escapeRe)]/'
mutate cred-headers   server.mjs 's/if \(CREDENTIAL_HEADER\.test\(h\)\)/if (false)/'
mutate private-key    scrub.mjs 's/PRIVATE_KEY\.test\(seen \+ held\) \|\| PRIVATE_KEY\.test\(d\) \|\| //; s/if \(PRIVATE_KEY\.test\(out\) \|\| PRIVATE_KEY\.test\(decodedView\(out, this\.bytes\)\)\)/if (false)/'
mutate upgrade        gate.mjs  's/if \(req\.upgrade\) return/if (false) return/'
mutate no-notice      server.mjs 's/if \(notices\.length\) \{ try \{ gate\.notice/if (false) { try { gate.notice/'
mutate deny-paths     gate.mjs  's/if \(denied\(pathOnly, k\.deny_paths\)\)/if (false)/'
mutate deny-bytes     grant.mjs 's/function readSegment\(s\) \{ try \{ return lower\(decodeURIComponent\(s\.split\(\x27;\x27\)\[0\]\)\) \} catch \{ return null \} \}/function readSegment(s) { return s }/'
mutate deny-narrow    grant.mjs 's/if \(!p\.deny_paths\.every\(/if (false \&\& !p.deny_paths.every(/'
mutate fields         server.mjs 's/const pass = t => fields \? fields\.push\(t\) : t/const pass = t => t/'
mutate field-escapes  scrub.mjs 's/if \(e === \x27u\x27\) \{/if (false) {/'
# Not here: the Kelvin-sign host (R11). Node's HTTP parser refuses non-ASCII request targets before the gate sees
# them, so over HTTP/1.1 the suite cannot reach that check; the unit case covers it.
exit $bad
