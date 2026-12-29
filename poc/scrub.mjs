// Response duty (Stand-in section 7.5): an upstream that reflects the secret (an echo endpoint, an error that quotes the
// header) must not hand it to the agent. The forms are Hushporter's (VaultCore/Scrub.swift): plain; JSON-escaped
// once and twice, with or without `\/`; percent-encoded the RFC 3986 way and the encodeURIComponent way, in either
// hex case, with `+` for a space; hex in both cases; standard and URL-safe base64, whole and at all three alignments.
// Added after the 0.1 review: HTML escaping (PHP htmlspecialchars, and every character as a decimal or hex entity),
// and UTF-16 in either byte order. Encodings no list can foresee (half the characters escaped, say) are caught by the
// decoded view below, which withholds the response instead.

import { isUtf8 } from 'node:buffer'

function base64Cores(buf) {
  const out = []
  const whole = buf.toString('base64')
  out.push(whole, whole.replace(/=+$/, ''))
  for (let k = 0; k < 3; k++) {
    const s = Buffer.concat([Buffer.alloc(k), buf]).toString('base64')
    // Only the characters whose six bits all come from the value: the rest depend on what surrounds it.
    out.push(s.slice(Math.ceil((8 * k) / 6), Math.floor((8 * (k + buf.length)) / 6)))
  }
  return out.flatMap(f => [f, f.replaceAll('+', '-').replaceAll('/', '_')])
}

const json = s => JSON.stringify(s).slice(1, -1), jsonEsc = s => json(s).replaceAll('/', '\\/')
// JSON in ASCII only, as Python and PHP write it.
const ascii = s => s.replace(/[\x80-\uffff]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))
const percent = (buf, keep) => [...buf.toString('latin1')].map(c => /[A-Za-z0-9]/.test(c) || keep.includes(c) ? c : '%' + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')).join('')
const lowerHex = s => s.replace(/%[0-9A-F]{2}/g, m => m.toLowerCase())
const HTML = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }
const htmlForms = s => ["&#039;", "&#39;", "&#x27;", "&apos;"].map(q => s.replace(/[&<>"']/g, c => HTML[c] ?? q))
const entities = s => [[...s].map(c => `&#${c.codePointAt(0)};`).join(''), [...s].map(c => `&#x${c.codePointAt(0).toString(16)};`).join(''), [...s].map(c => `&#x${c.codePointAt(0).toString(16).toUpperCase()};`).join('')]
const utf16 = s => [[...s].map(c => c + '\0').join(''), [...s].map(c => '\0' + c).join('')]
// The same as the bytes themselves, for the byte view: `é` is E9 00 there, which no UTF-8 decode reads as a letter.
const utf16Bytes = s => { const b = Buffer.from(s, 'utf16le'); return [b.toString('latin1'), Buffer.from(b).swap16().toString('latin1')] }

// The forms of one spelling of a value: `text`, and `buf`, the bytes it is sent in. Where the bytes are no UTF-8 there is no
// text (below), and what escapes a character by its number writes the value itself.
function formsOf({ text, buf }, bytes) {
  const v = text ?? buf.toString('latin1'), written = [v], coded = [buf.toString('hex'), buf.toString('hex').toUpperCase(), ...base64Cores(buf)]
  let j = v
  for (let i = 0; i < 2; i++) { j = jsonEsc(j); written.push(j, j.replaceAll('\\/', '/')) }
  written.push(json(json(v)), ...htmlForms(v))
  if (text !== null && ascii(v) !== v) for (const e of [s => ascii(json(s)), s => ascii(jsonEsc(s))]) { const two = e(e(v)); coded.push(e(v), two, two.replaceAll('\\/', '/')) }
  for (const p of [percent(buf, "-_.!~*'()"), percent(buf, '-_.~')]) for (const f of [p, lowerHex(p)]) coded.push(f, f.replaceAll('%20', '+'))
  if (text !== null) coded.push(...entities(v))
  const wide = text === null ? [] : bytes ? utf16Bytes(v) : utf16(v)
  const all = [...(bytes && text !== null ? written.map(asBytes) : written), ...coded, ...wide]
  return [...new Set(all)].filter(f => f.length >= 8).sort((a, b) => b.length - a.length)
}
const asText = text => ({ text, buf: Buffer.from(text) })
export const forms = value => formsOf(asText(value), false)

// The other ways a value past ASCII is spelled. A server that reads the UTF-8 bytes as Latin-1 (Node and Python do so with
// headers) or as Windows-1252 (what browsers and MySQL call latin1) makes `Ã©` of `é`, and one that answers in one of those two
// writes `é` as the one byte E9. An echo writes that, and the rest of the value as it is, so each such spelling is looked
// for as the value itself is. W1252: the characters for the bytes 80 to 9F.
const W1252 = '\u20ac\x81\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\x8d\u017d\x8f\x90\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\x9d\u017e\u0178'
const pastAscii = value => {
  const latin1 = asBytes(value), all = [asText(value)]
  if (latin1 === value) return all
  all.push(asText(latin1), asText(latin1.replace(/[\x80-\x9f]/g, c => W1252[c.charCodeAt(0) - 128])))
  const windows = [...value].map(c => { const at = W1252.indexOf(c); return at >= 0 ? String.fromCharCode(128 + at) : /[\x80-\x9f]/.test(c) ? '\u0100' : c }).join('')
  // Only where every character has a byte there. Bytes that are UTF-8 all the same are that text.
  for (const one of [value, windows]) if (!/[^\0-\xff]/.test(one)) { const buf = Buffer.from(one, 'latin1'); all.push(isUtf8(buf) ? asText(buf.toString('utf8')) : { text: null, buf }) }
  return all.filter((s, i) => all.findIndex(o => o.buf.equals(s.buf)) === i)
}
// A value of several lines counts with each of its line ends as LF and as CR LF too: a program that prints it may write either.
const spellings = value => [...new Set([value, ...(/[\r\n]/.test(value) ? ['\n', '\r\n'].map(end => value.replace(/\r\n|\r|\n/g, end)) : [])])].flatMap(pastAscii)

const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

// The text with the usual escapes undone, twice over: NUL bytes, HTML entities, JSON and JavaScript escapes, percent
// escapes. Used only to look for a raw value after the scrub, never sent.
// Named entities: every HTML named reference of at most 8 letters that stands for one ASCII character, in lowercase
// (`&lowbar;` and `&period;` are how he.encode's encodeEverything writes `_` and `.`), and `nbsp` as a space.
const NAMED = {
  tab: '\t', newline: '\n', nbsp: ' ', excl: '!', quot: '"', num: '#', dollar: '$', percnt: '%', amp: '&', apos: "'", lpar: '(', rpar: ')',
  ast: '*', midast: '*', plus: '+', comma: ',', period: '.', sol: '/', colon: ':', semi: ';', lt: '<', equals: '=', gt: '>', quest: '?',
  commat: '@', lsqb: '[', lbrack: '[', bsol: '\\', rsqb: ']', rbrack: ']', hat: '^', lowbar: '_', underbar: '_', grave: '`', lcub: '{',
  lbrace: '{', verbar: '|', vert: '|', rcub: '}', rbrace: '}',
}
// The names HTML 4 has for characters past ASCII, in their own letter case (`&Eacute;` is not `&eacute;`): what PHP's htmlentities
// writes. A number (hex) is the code point of the name after it, and each further name is one more.
const LETTERS = new Map(), LETTER_NAMES = `
  a1 iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute
  micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest Agrave Aacute Acirc Atilde Auml Aring
  AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml
  times Oslash Ugrave Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil
  egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash
  ugrave uacute ucirc uuml yacute thorn yuml 152 OElig oelig 160 Scaron scaron 178 Yuml 192 fnof 2c6 circ 2dc
  tilde 391 Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron Pi Rho 3a3 Sigma
  Tau Upsilon Phi Chi Psi Omega 3b1 alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi
  omicron pi rho sigmaf sigma tau upsilon phi chi psi omega 3d1 thetasym upsih 3d6 piv 2002 ensp emsp 2009
  thinsp 200c zwnj zwj lrm rlm 2013 ndash mdash 2018 lsquo rsquo sbquo 201c ldquo rdquo bdquo 2020 dagger
  Dagger bull 2026 hellip 2030 permil 2032 prime Prime 2039 lsaquo rsaquo 203e oline 2044 frasl 20ac euro 2111
  image 2118 weierp 211c real 2122 trade 2135 alefsym 2190 larr uarr rarr darr harr 21b5 crarr 21d0 lArr uArr
  rArr dArr hArr 2200 forall 2202 part exist 2205 empty 2207 nabla isin notin 220b ni 220f prod 2211 sum minus
  2217 lowast 221a radic 221d prop infin 2220 ang 2227 and or cap cup int 2234 there4 223c sim 2245 cong 2248
  asymp 2260 ne equiv 2264 le ge 2282 sub sup nsub 2286 sube supe 2295 oplus 2297 otimes 22a5 perp 22c5 sdot
  2308 lceil rceil lfloor rfloor 2329 lang rang 25ca loz 2660 spades 2663 clubs 2665 hearts diams`
{ let n = 0; for (const w of LETTER_NAMES.trim().split(/\s+/)) if (/^[0-9a-f]+$/.test(w)) n = parseInt(w, 16); else LETTERS.set(w, n++) }
const cp = n => (n > 0 && n < 0x110000 ? String.fromCodePoint(n) : '')
// In the byte view (one character per byte, as latin1 reads them) a code point stands as its UTF-8 bytes.
export const asBytes = s => Buffer.from(s, 'utf8').toString('latin1')
const cpBytes = n => asBytes(cp(n))
// Numeric entities may carry any number of leading zeros (`&#00000097;` is "a" in every browser). One takes every digit
// there is, and stays as it is when it stands for no character.
// A character past U+FFFF is two `\u` escapes in JSON.
const ESCAPE = /&#x0*([0-9a-f]{1,6})(?![0-9a-f]);?|&#0*([0-9]{1,7})(?![0-9]);?|&([a-z][a-z0-9]{1,7});|\\u(d[89ab][0-9a-f]{2})\\u(d[c-f][0-9a-f]{2})|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|\\(.)|%([0-9a-f]{2})/gis
// One regex, one pass: seven separate replaces cost seven scans of a large response. NUL bytes go first, in a native
// replaceAll: as a regex match each one would cost a callback, and a binary body can be mostly NUL.
// A `%00` the regex would read as a percent escape (any not right after a backslash, which `\\(.)` would take) is
// turned into the NUL it decodes to by a native replace first: a body of `%00` would otherwise cost one callback each.
const PCT_NUL = /(?<!\\)%00/g
// What a backslash and one of these letters stand for. Read as the letter, a line end in JSON that is escaped once more
// put an `n` into each line of a value's base64, and none of it was found (16.15).
const CONTROLS = { 0: '\0', n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' }
const meant = c => (m, hx, dec, named, hi, lo, u, x, any, pct) =>
  hx || dec ? (n => n < 0x110000 ? c(n) : m)(hx ? parseInt(hx, 16) : Number(dec)) : named ? (LETTERS.has(named) ? c(LETTERS.get(named)) : NAMED[named.toLowerCase()] ?? m)
    : hi ? c(0x10000 + ((parseInt(hi, 16) & 0x3ff) << 10 | parseInt(lo, 16) & 0x3ff)) : u ? c(parseInt(u, 16)) : x ? c(parseInt(x, 16)) : any !== undefined ? CONTROLS[any] ?? any : String.fromCharCode(parseInt(pct, 16))
const unescapeOnce = (s, c) => s.replaceAll('\0', '').replace(PCT_NUL, '\0').replace(ESCAPE, meant(c))
// A numeric entity padded with 32 or more zeros, plainly or after one round of decoding, is how a value is spread over
// more text than a stream window holds (one character per 60 KB of zeros, say). No real page pads an entity like
// that, so a streamed body that does is cut like one holding a value (section 7.5).
const PADDED = /&#x?0{32}/i
// Text with none of the escape characters has nothing to undo; most responses skip the work. `bytes`: `s` is the
// byte view, so a decoded code point is written as its UTF-8 bytes and a percent escape as the one byte it names.
// With `seen`, also records in `seen.padded` whether the text or its first decoding holds a padded entity.
export const decodedView = (s, bytes = false, seen = null) => {
  if (!/[\0&\\%]/.test(s)) return s
  const c = bytes ? cpBytes : cp
  const once = unescapeOnce(s, c)
  if (seen) seen.padded = PADDED.test(s.replaceAll('\0', '')) || PADDED.test(once)
  return unescapeOnce(once, c).replaceAll('\0', '')
}

// One pass over the text for every form of every key, instead of one pass per form: the cost no longer grows with
// the number of keys. Longest forms come first in the alternation, so an encoding that holds the raw value is taken
// whole. A second check runs after the replace; if any form is still there (overlapping values can cause that), the
// whole text is withheld rather than sent with part of a secret in it.
// The flat view: the decoded view without line ends and tabs, and without backslashes, each run of them together with what
// makes it a line end or a tab. JSON adds nothing but backslashes to a line end, a quote or a backslash, so JSON in JSON
// reads the same here however deep it is, and base64 in lines reads as one line. The pattern takes a run where it
// starts and always matches there, so a long one is read once.
const FLAT = /\\+(?:[nrt]|u000[9aAdD]|x0[9aAdD])?|[\r\n\t]+/g, FLAT_ANY = /[\\\r\n\t]/
const flatView = d => (FLAT_ANY.test(d) ? d.replace(FLAT, '') : d)
// The flat view with the backslashes left out first, for JSON in JSON in HTML: a round reads `\\\&quot;` as a backslash and a
// `&` that has one of its own, and the quote is never read. Null where it can show nothing more.
const flatFirst = (s, bytes) => { if (!s.includes('\\')) return null; const f = flatView(s); return /[&%]/.test(f) ? flatView(decodedView(f, bytes)) : null }

export const WITHHELD = '[response withheld: a secret was still readable in it after scrubbing]'
export const WITHHELD_KEY = '[response withheld: it held a private key]'
// What stands in a receipt for a member in which a value was still readable (section 9).
export const RECEIPT_WITHHELD = '[withheld]'

// Credentials the upstream hands out (section 7.5): a key that can make keys (GitLab, Slack, OpenAI admin, Stripe)
// must not become a new key the agent holds, since nothing would then bound or record its use. Each shape is a
// prefix the issuer chose so scanners can find it, so a match is very unlikely to be anything else. A match is
// replaced by CREDENTIAL wherever it stands. A PEM private key withholds the body (or cuts the stream): its base64
// lines have no prefix to find them by.
// A shape whose length the issuer does not fix has no upper bound here either (2026-12-22). GitHub's app tokens
// (`ghs_`) now hold a JWT, about 520 characters with dots in it, and grow with the claims; GitLab's job tokens hold
// one too, and its other tokens may hold a dot. A bound of 250 characters, there only so that a stream need not hold
// back more, let the rest of such a token out after the mark, and a class without the dot missed it whole.
export const CREDENTIAL = '[credential]'
export const SHAPES = [
  'gh[su]_[A-Za-z0-9._-]{36,}', 'gh[por]_[A-Za-z0-9]{36,}', 'github_pat_[A-Za-z0-9_]{22,}',
  'gl(?:pat|ptt|dt|rt|rtr|soat|cbt|imt|agent|oas|ft|jsrt|wt|ffct|hcat)-[A-Za-z0-9_.-]{20,}',
  'xox[abeoprs]-[A-Za-z0-9-]{10,}', 'sk-(?:proj|svcacct|admin|ant|None)-[A-Za-z0-9_-]{20,}', 'sk-[A-Za-z0-9]{48}',
  '[rs]k_(?:org|live|test)_[A-Za-z0-9_]{16,}', 'whsec_[A-Za-z0-9+/=_-]{24,}', 'AIza[0-9A-Za-z_-]{35}',
  // Google's new API keys (`AQ.Ab`), and its OAuth tokens, some of which hold a dot (`ya29.c.`).
  'AQ\\.Ab[A-Za-z0-9_-]{30,}', 'ya29\\.[0-9A-Za-z_.-]{20,}', 'npm_[A-Za-z0-9]{36}', 'hf_[A-Za-z0-9]{34}', 'dop_v1_[0-9a-f]{64}',
  // Added in round 3 (2026-10-29): OpenRouter, Groq, Slack app, Shopify, SendGrid, Linear, more GitLab, Grafana,
  // Docker Hub, PyPI, Figma, Replicate, xAI, Perplexity, Atlassian, Postman, Doppler, Pulumi, Sentry, Databricks,
  // DigitalOcean OAuth, Netlify, Supabase, Mapbox secret, Square, HashiCorp Vault.
  'sk-or-v1-[0-9a-f]{64}', 'gsk_[A-Za-z0-9]{52}', 'xapp-[A-Za-z0-9-]{10,}', 'shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}',
  'SG\\.[A-Za-z0-9_.-]{66}', 'lin_api_[A-Za-z0-9]{40}', 'lin_oauth_[0-9a-f]{64}',
  'glsa_[A-Za-z0-9_]{32,}', 'dckr_(?:pat|oat)_[A-Za-z0-9_-]{20,}', 'pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}', 'figd_[A-Za-z0-9_-]{30,}',
  'r8_[A-Za-z0-9]{30,40}', 'xai-[A-Za-z0-9]{60,}', 'pplx-[A-Za-z0-9]{40,}', 'ATATT3[A-Za-z0-9_=-]{50,}', 'PMAK-[0-9a-f-]{59}',
  'dp\\.(?:pt|st|ct|sa|scim|audit)\\.[A-Za-z0-9]{40,}', 'pul-[0-9a-f]{40}', 'sntrys_[A-Za-z0-9+/=_-]{50,}', 'sntryu_[0-9a-f]{64}',
  'dapi[0-9a-f]{32}', 'do[or]_v1_[0-9a-f]{64}', 'nfp_[A-Za-z0-9]{36}', 'sbp_[A-Za-z0-9_]{40,}', 'sb_secret_[A-Za-z0-9_-]{20,}', 'sk\\.eyJ[A-Za-z0-9_.-]{30,}',
  'sq0(?:atp|csp)-[A-Za-z0-9_-]{22,}', 'hv[sbr]\\.[A-Za-z0-9_-]{24,}',
  // Added 2026-12-02: Tailscale (`tskey-api-`, `-auth-`, `-client-`, `-scim-`, `-webhook-`, and the older untyped
  // `tskey-k`). An API token creates auth keys and returns them as `key`.
  'tskey-[A-Za-z0-9_-]{20,}',
  // Added 2026-12-22: Cloudflare gave its keys and tokens prefixes in 2026.
  'cf(?:k|ut|at|oat|ast)_[A-Za-z0-9_-]{40,}',
]
// How much of a shape a stream must have before it can tell: the whole of one with a greatest length, and the
// shortest match of one without (`{36,}`), since the stream drops the rest of that as it comes. Taken from the list so
// the two cannot drift. What a stream holds back is never less than 259, as in 1.0 (one character less), and its decoded
// view never less than the longest of these reads: a credential written with escapes is many times as long.
const longestMatch = sh => [...sh.matchAll(/(?:\\.|\(\?:([^)]*)\)|\[[^\]]*\]|[^\\])(?:\{(\d+)(?:,(\d*))?\})?/g)]
  .reduce((n, [, words, min, max]) => n + (words ? Math.max(...words.split('|').map(w => w.length)) : 1) * Number(max || min || 1), 0)
const SHAPE_READ = Math.max(...SHAPES.map(longestMatch))
export const SHAPE_MAX = Math.max(259, SHAPE_READ)
// The class whose characters go on with a shape that has no greatest length, or null for the others.
const RUNS = SHAPES.map(sh => { const c = /(\[[^\]]*\])\{\d+,\}$/.exec(sh); return { re: new RegExp('^' + sh), more: c && new RegExp('^' + c[1] + '+') } })
// The shape that starts `t`: how much of it, and what goes on with it when it has no greatest length. The first in the
// list that matches there, as in the pattern.
const shapeOf = t => { for (const r of RUNS) { const m = r.re.exec(t); if (m) return { length: m[0].length, more: r.more } } return null }
// The shapes grouped by their first character (a leading class such as `[rs]` counts for each), in their order within
// each group: at any place only one group can start, so the matches are the same, and V8 tries a few alternatives
// there instead of 41 (1 MB of base64 text: 9.8 ms with the flat list, 6.0 ms grouped).
const SHAPE_GROUPS = (() => {
  const by = new Map()
  for (const sh of SHAPES) {
    const lead = sh[0] === '[' ? sh.slice(1, sh.indexOf(']')) : sh[0], rest = sh.slice(sh[0] === '[' ? sh.indexOf(']') + 1 : 1)
    for (const c of lead) { if (!by.has(c)) by.set(c, []); by.get(c).push(rest) }
  }
  return [...by].map(([c, rs]) => escapeRe(c) + (rs.length > 1 ? `(?:${rs.join('|')})` : rs[0]))
})()

// V8 compiles a pattern longer than about 20 KB without its fast scans: a dozen keys whose values hold characters
// with many escaped forms, plus the shapes, read 16 MiB of NUL in 6 s instead of 0.2. So the alternation is split
// into groups under that size, and the leftmost match is taken, the earlier group's on a tie: at any place, the same
// match the one pattern gives (alternatives in the same order, none empty, none looking behind).
const GROUP = 12000
export class Union {
  constructor(parts, flags = '') {
    this.res = []
    let cur = [], size = 0
    const close = () => { if (cur.length) this.res.push(new RegExp(cur.join('|'), 'g' + flags)); cur = []; size = 0 }
    for (const x of parts) { if (size + x.length > GROUP) close(); cur.push(x); size += x.length + 1 }
    close()
  }
  // Reads `s` from the left: each call gives the first match that starts at `pos` or after it, null when there is none.
  // `pos` never goes back, so a whole text costs one pass.
  reader(s) {
    const next = this.res.map(() => undefined)
    return pos => {
      let best = -1
      for (let i = 0; i < this.res.length; i++) {
        if (next[i] === undefined || (next[i] !== null && next[i].index < pos)) { this.res[i].lastIndex = pos; next[i] = this.res[i].exec(s) }
        if (next[i] !== null && (best < 0 || next[i].index < next[best].index)) best = i
      }
      return best < 0 ? null : next[best]
    }
  }
  // Every match from the start, in order.
  *matches(s) { const at = this.reader(s); for (let pos = 0, m; (m = at(pos)); pos = m.index + Math.max(1, m[0].length)) yield m }
  test(s) { return this.res.some(re => { re.lastIndex = 0; const t = re.test(s); re.lastIndex = 0; return t }) }
}
// The same key inside base64 has no header in plain text: Google's serviceAccounts.keys.create returns the new key
// file as `privateKeyData`, the base64 of JSON that holds `private_key`, and a Kubernetes Secret holds `tls.key` as
// the base64 of the PEM. So `PRIVATE KEY-----` is also looked for as base64, standard and URL-safe, at all three
// alignments (only the characters whose six bits all come from it, 20 or 21 of them).
const KEY_B64 = [...new Set([0, 1, 2].flatMap(k => {
  const e = Buffer.concat([Buffer.alloc(k), Buffer.from('PRIVATE KEY-----')]).toString('base64').slice(Math.ceil((8 * k) / 6), Math.floor((8 * (k + 16)) / 6))
  return [e, e.replaceAll('+', '-').replaceAll('/', '_')]
}))].map(escapeRe)
// A credential shape that only the decoded view reads: the upstream wrote an escape inside it (PHP's json_encode writes
// `/` as `\/`, .NET's encoder `+` as `\u002B`, a reflecting upstream may escape the prefix), so the agent's parser
// rebuilds a credential the shapes did not match in the text. Such text is withheld, as a value would be. Read only
// where the text holds an escape at all (`\`, `%`, `&` or NUL), since elsewhere the decoded view is the text.
const SHAPE_ANY = new RegExp(SHAPE_GROUPS.join('|'))
const ESCAPES = /[\\%&\0]/
export const escapedShape = (text, d) => ESCAPES.test(text) && SHAPE_ANY.test(d)
export const PRIVATE_KEY = new RegExp(['-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----', ...KEY_B64].join('|'))

// A response body is scrubbed as bytes, not as text (`bytes: true`): each byte is one character, as latin1 reads it,
// and every form and value is matched as its UTF-8 bytes. So an image or a PDF passes byte for byte, and a body that
// is not valid UTF-8 cannot hide a value behind a decoding error. Headers and MCP results are text.
// The escape that starts at `p`, if one does: what it stands for (nothing for a NUL) and where it ends. `c` is `meant`.
// `letter`: the other reading of `\\n` and the like, since a program may put a backslash before any character.
const ONE = new RegExp(ESCAPE.source, 'iys'), STARTS = '\\%&', isStart = c => c === 92 || c === 37 || c === 38
const HEX = new Int8Array(65536).fill(-1)
for (let i = 0; i < 16; i++) for (const c of [i.toString(16), i.toString(16).toUpperCase()]) HEX[c.charCodeAt(0)] = i
function escapeAt(s, p, c) {
  const a = s.charCodeAt(p)
  if (a === 37) {
    const h = HEX[s.charCodeAt(p + 1)], l = HEX[s.charCodeAt(p + 2)]      // past the end: NaN, and no digit
    return h >= 0 && l >= 0 ? { is: h || l ? String.fromCharCode(h << 4 | l) : '', end: p + 3 } : null
  }
  if (a !== 92 && a !== 38 || p + 1 >= s.length) return null
  if (a === 92 && !'uUxX0'.includes(s[p + 1])) return CONTROLS[s[p + 1]] ? { is: CONTROLS[s[p + 1]], end: p + 2, letter: s[p + 1] } : { is: s[p + 1], end: p + 2 }
  ONE.lastIndex = p
  const m = ONE.exec(s), is = m && c(...m)
  return !m || is === m[0] ? null : { is: is === '\0' ? '' : is, end: p + m[0].length }
}
// The most characters an escape has: an entity with fewer zeros than PADDED allows.
const LEFT = 44
// Whether an escape that begins with `t` may go on with one more character.
const goesOn = t => t[0] === '%' ? t.length < 3 : t[0] === '&' ? t.length < LEFT && (t.length < 2 || /[#0-9a-z]$/i.test(t))
  : t.length < 2 || (/u/i.test(t[1]) ? t.length < 6 : /x/i.test(t[1]) && t.length < 4)
// The same, and the escape that starts there once those in it are undone: `%5Cu0061` stands for `\u0061`, and that for
// `a`; `%%36%31` for `%61`.
function escapesAt(s, p, c) {
  const one = escapeAt(s, p, c)
  if (one && (!one.is || !STARTS.includes(one.is))) return [one]
  let text = one ? one.is : s[p], at = one ? one.end : p + 1
  const ends = [at]
  while (at < s.length && goesOn(text)) {
    const e = escapeAt(s, at, c), is = e ? e.is : s[at]
    at = e ? e.end : at + 1
    text += is
    for (let i = 0; i < is.length; i++) ends.push(at)
  }
  const two = escapeAt(text, 0, c), all = one ? [one] : []
  if (two) all.push({ is: two.is, end: ends[two.end - 1], letter: two.letter })
  return all
}
// `text` without NUL, raw or as a long run of one escape: one of the run reads the same, from inside it too.
const NOTHING = ['%00', '\\u0000', '\\x00', '&#0;'].map(z => [z, z + z, new RegExp(`(?:${escapeRe(z)}){2,}`, 'g')])
const something = text => NOTHING.reduce((s, [z, two, run]) => s.includes(two) ? s.replace(run, z) : s, text.replaceAll('\0', ''))
const CHARS = Array.from({ length: 256 }, (_, i) => String.fromCharCode(i))
// Text right before a value can end in the start of an escape (`%4`, `&#x`, `\u00`), which then takes the first characters
// of the value with it, and the rest would go out (16.15). So a value is also looked for from every place inside an
// escape on. It counts only when the whole of it is there, and the work done depends on the text alone: an answer, or a
// time, that depends on a part of a value tells a caller whether a guess at that part is right.
//
// Finds values without a `&`, `\` or `%`: from such a place on their characters are read in one way only, and within a few
// of them the reading goes on as that of the whole text does. What is read there is compared by its hash, of each length
// a value has, so that nothing of a value is looked at before all of it fits.
class Inside {
  constructor(lists, bytes) {
    this.c = meant(bytes ? cpBytes : cp)
    this.most = Math.max(0, ...lists.flat().map(v => v.length))
    this.pow = new Int32Array(this.most + 1).fill(1)
    for (let i = 1; i <= this.most; i++) this.pow[i] = Math.imul(this.pow[i - 1], BASE)
    // The lengths there are, the values by their hash, and a mark for each hash, which rules nearly every place out.
    this.lists = lists.map(l => {
      const of = Map.groupBy(new Set(l), v => this.#hash(v)[v.length]), some = new Uint8Array(1 << 18), first = new Uint8Array(1 << 18)
      for (const h of of.keys()) some[h >>> 14] = 1
      // The same for the first eight characters of each, so that a place takes one look and not one for each length.
      const w = Math.min(8, ...l.map(v => v.length))
      for (const v of l) first[this.#hash(v)[w] >>> 14] = 1
      return { ns: Int32Array.from(new Set(l.map(v => v.length))), of, some, first, w }
    })
  }
  // The hash of the first characters of `t`, for each number of them.
  #hash(t) {
    const h = new Int32Array(t.length + 1)
    for (let i = 0; i < t.length; i++) h[i + 1] = Math.imul(h[i], BASE) + t.charCodeAt(i)
    return h
  }
  // Is one of the first list readable in `text`, or one of the second in its flat view? `also` is asked of the whole text
  // read with `\n` and the like as the letter.
  in(text, low = t => t, also = () => false) {
    if (!this.most) return false
    const s = something(text), last = p => escapesAt(s, p, this.c).at(-1)
    // The escapes in the text: where each starts and ends, and where the reading goes on after it.
    const from = [], to = [], then = [], next = /[\\%&]/g
    let d = '', letters = null, at = 0
    for (let p = -1; ;) {
      if (!isStart(s.charCodeAt(p = p < at ? at : p + 1))) {
        next.lastIndex = p
        p = next.exec(s)?.index ?? -1
        if (p < 0) break
      }
      // `%20` and the like, which most escapes are, without a look for more.
      const n = s.charCodeAt(p) === 37 && p + 2 < s.length ? HEX[s.charCodeAt(p + 1)] << 4 | HEX[s.charCodeAt(p + 2)] : 0
      let is, end, letter
      if (n > 0 && !isStart(n)) { is = CHARS[n]; end = p + 3 }
      else { const e = last(p); if (!e) continue; ({ is, end, letter } = e) }
      const before = at < p ? s.slice(at, p) : ''
      if (letter) letters ??= d
      if (letters !== null) letters += before + low(letter ?? is)
      d += before + low(is); at = end
      from.push(p); to.push(at); then.push(d.length)
    }
    if (!from.length) return false
    d += s.slice(at)
    if (letters !== null && also(letters + s.slice(at))) return true
    const views = [{ list: this.lists[0], d, h: this.#hash(d), at: i => i }]
    if (this.lists[1]) {
      if (!FLAT_ANY.test(d)) views.push({ ...views[0], list: this.lists[1] })
      else {
        // How many characters are left out before each place, and where letters are left out with their backslashes.
        const gone = new Int32Array(d.length + 1), starts = []
        for (let i = 0, n = 0; i < d.length;) {
          const c = d.charCodeAt(i)
          let to = i + 1
          if (c === 92) {
            while (d.charCodeAt(to) === 92) to++
            const more = LETTERS_OF_END.exec(d.slice(to, to + 5))?.[0].length ?? 0
            if (more) starts.push(to, to += more)
          } else if (c !== 10 && c !== 13 && c !== 9) { gone[++i] = n; continue }
          while (i < to) gone[++i] = ++n
        }
        // `past`: where the letters that are left out at a place end.
        const flat = flatView(d), past = i => { while (i < d.length && gone[i + 1] > gone[i] && !FLAT_ANY.test(d[i])) i++; return i }
        const v = { list: this.lists[1], d: flat, h: this.#hash(flat), at: i => i - gone[i], past }
        // A value can start with those letters: a backslash right before its base64 makes a line end of an `n`.
        for (let i = 0; i < starts.length; i += 2) if (this.#startsIn(v, d, starts[i], starts[i + 1], starts[i + 1], v.at(starts[i + 1]))) return true
        views.push(v)
      }
    }
    for (let j = 0; j < from.length; j++) {
      const f = from[j] + 1, e = to[j]
      let plain = true
      for (let p = f; plain && p < e; p++) { const c = s.charCodeAt(p); plain = !isStart(c) && c !== 10 && c !== 13 && c !== 9 }
      // Mostly the rest of an escape is a few characters that stand for themselves. It can also be a number with any
      // count of zeros, so the hash goes along from its end, no further than a value is long: read again from each
      // place on, 200 KB of zeros took 12 seconds (16.15).
      if (plain) {
        for (const v of views) {
          if (e - f >= 8 && this.#within(v.list, s.slice(f, e))) return true
          if (this.#startsIn(v, s, f, e, e, v.at(then[j]))) return true
          // Where the reading goes on at letters the flat view leaves out, with them too: `%255` and then `Cn`.
          const on = v.past?.(then[j]) ?? 0
          if (on > then[j]) { const t = s.slice(f, e) + d.slice(then[j], on); if (this.#startsIn(v, t, 0, e - f, t.length, v.at(on))) return true }
        }
        continue
      }
      for (let a = f; a < e; a++) {
        let head = '', on = d.length
        for (let p = a, t = j; head.length <= this.most;) {
          while (t < to.length && to[t] <= p) t++
          if (t > j && (t === to.length || p <= from[t])) { on = then[t - 1] + p - to[t - 1]; break }
          const e = isStart(s.charCodeAt(p)) ? last(p) : { is: s[p], end: p + 1 }
          if (!e || e.is && STARTS.includes(e.is)) break     // no value here has such a character
          head += low(e.is); p = e.end
        }
        for (const v of views) {
          const h = v.past ? head.replace(/[\r\n\t]+/g, '') : head, to = v.past?.(on) ?? on
          for (const [t, i] of to > on ? [[h, on], [h + d.slice(on, to), to]] : [[h, on]]) {
            const hs = this.#hash(t)
            if (this.#goesOn(v, t, 0, t.length, hs[t.length], v.at(i), hs)) return true
          }
        }
      }
    }
    return false
  }
  // Does a value start in `t` from `f` to `m`, and go on in the view at `on` where `t` ends at `e`?
  #startsIn(v, t, f, m, e, on) {
    for (let a = e - 1, hash = 0; a >= f && e - a <= this.most; a--) {
      hash = hash + Math.imul(t.charCodeAt(a), this.pow[e - 1 - a]) | 0
      if (a < m && this.#goesOn(v, t, a, e, hash, on)) return true
    }
    return false
  }
  // Is a value there whole in `t`, the rest of an escape?
  #within({ ns, of, some, first, w }, t) {
    const h = this.#hash(t), pow = this.pow
    for (let a = 0; a + w <= t.length; a++) {
      if (!first[(h[a + w] - Math.imul(h[a], pow[w])) >>> 14]) continue
      for (let i = 0; i < ns.length; i++) {
        const n = ns[i]
        if (a + n > t.length) continue
        const x = h[a + n] - Math.imul(h[a], pow[n]) | 0
        if (some[x >>> 14] && of.get(x)?.includes(t.slice(a, a + n))) return true
      }
    }
    return false
  }
  // Does a value start with the characters of `t` from `a` to `e`, whose hash is `hash`, and go on at `on`? One that ends
  // before `e` does is looked for in `hs`, the hashes of the starts of `t`.
  #goesOn({ list: { ns, of, some, first, w }, d, h }, t, a, e, hash, on, hs) {
    const k = e - a, pow = this.pow, from = hash - h[on] | 0, end = d.length
    if (k <= w && (on + w - k > end || !first[(Math.imul(from, pow[w - k]) + h[on + w - k]) >>> 14])) return false
    for (let i = 0; i < ns.length; i++) {
      const n = ns[i], rest = n - k
      if (on + rest > end || (rest < 0 && !hs)) continue
      const x = rest < 0 ? hs[n] : (Math.imul(from, pow[rest]) + h[on + rest]) | 0
      if (some[x >>> 14] && of.get(x)?.includes((t.slice(a, e) + d.slice(on, on + Math.max(0, rest))).slice(0, n))) return true
    }
    return false
  }
}
const LETTERS_OF_END = /^(?:[nrt]|u000[9aAdD]|x0[9aAdD])/
const BASE = crypto.getRandomValues(new Int32Array(1))[0] | 1
// Finds the values that do hold a `&`, a `\` or a `%`, which undoing every escape in a text is not enough to find: it is
// itself read as part of an escape (`\` and then the `%6d` that stands for an `m`). They are read from every place on, each
// character as it is, as an escape or as an escape of one, and what decodes to nothing between them left out: a bit for
// each character of each value says whether the value was read that far, and every step moves all of them.
// `flat`: the values are as the flat view has them, and what is left out there is passed over in the text too. The letter of
// a line end is read both ways, so a second half of the bits says how far each value was read before a backslash.
// The letter an escape starts with ends no value (`own`) unless a backslash stands before it in the value too: what comes
// before `\x71` would be a guess at all but the last letter of a value that ends in x, and get an answer.
class Spelled {
  constructor(values, bytes, flat = false) {
    this.flat = flat
    this.c = meant(bytes ? cpBytes : cp)
    const as = flat ? values.map(flatView) : values
    const all = as.join(''), words = this.words = Math.ceil(all.length / 32), bits = () => new Uint32Array(words)
    const set = (b, i) => { b[i >>> 5] |= 1 << (i & 31) }
    this.first = bits(); this.last = bits(); this.own = bits(); this.none = bits(); this.by = new Map()
    let at = 0
    for (const [i, v] of as.entries()) {
      set(this.first, at); at += v.length; set(this.last, at - 1)
      if (!/[a-z]$/i.test(v) || values[i].includes('\\' + v.at(-1))) set(this.own, at - 1)
    }
    for (let i = 0; i < all.length; i++) { if (!this.by.has(all[i])) this.by.set(all[i], bits()); set(this.by.get(all[i]), i) }
  }
  // Reads one more character. Says whether a value ended with it: one of `ends`, which is `last` or `own`.
  #step(b, c, ends) {
    const by = this.by.get(c) ?? this.none, words = this.words
    if (this.flat && c === '\\') { b.copyWithin(words, 0, words); return false }
    if (this.flat && (c === '\r' || c === '\n' || c === '\t')) { b.fill(0, words); return false }
    let carry = 0, end = 0
    for (let i = 0; i < words; i++) {
      const w = b[i]
      b[i] = (w << 1 | carry | this.first[i]) & by[i]
      carry = w >>> 31; end |= b[i] & ends[i]
    }
    if (this.flat) {
      if (c === 'n' || c === 'r' || c === 't') for (let i = 0; i < words; i++) b[i] |= b[words + i]
      b.fill(0, words)
    }
    return end !== 0
  }
  in(text, low = t => t) {
    if (!this.words) return false
    const s = something(text), b = new Uint32Array(this.flat ? 2 * this.words : this.words), later = new Map()
    const join = (a, o) => { for (let i = 0; i < a.length; i++) a[i] |= o[i] }
    let ends = this.last
    for (let p = 0; p < s.length; p++) {
      const got = later.size && later.get(p), here = ends
      ends = this.last
      if (got) { join(b, got); later.delete(p) }
      if (STARTS.includes(s[p])) for (const e of escapesAt(s, p, this.c)) {
        if (this.flat && s[p] === '\\') ends = this.own
        for (const is of e.letter ? [e.is, e.letter] : [e.is]) {
          const o = b.slice()
          for (const c of low(is).split('')) if (this.#step(o, c, this.last)) return true
          if (later.has(e.end)) join(later.get(e.end), o)
          else later.set(e.end, o)
        }
      }
      if (this.#step(b, s[p], here)) return true
    }
    return false
  }
}

export class Scrubber {
  #secrets
  #bytes = null
  constructor(secrets, { bytes = false, inner: alone = false } = {}) {
    this.#secrets = secrets
    this.bytes = bytes
    // Each spelling with `value`, how it reads in the text this scrubber is for.
    if (!alone) secrets = secrets.flatMap(({ name, value }) => spellings(value).map(s => ({ ...s, name, value: bytes ? s.buf.toString('latin1') : s.text ?? s.buf.toString('latin1') })))
    this.mark = new Map()
    const list = []
    for (const s of secrets) for (const f of formsOf(s, bytes)) if (!this.mark.has(f)) { this.mark.set(f, `[secret ${s.name}]`); list.push(f) }
    list.sort((a, b) => b.length - a.length)
    // Forms first: at a place where a form and a shape both start, the value's own mark wins.
    this.re = new Union([...list.map(escapeRe), ...SHAPE_GROUPS])
    this.forms = new Union(list.map(escapeRe))
    this.longestForm = list[0]?.length ?? 0
    // A value with another key's value in it (`id:secret`, where `id` is a key too): where the inner one can be marked and
    // the outer one cannot, the outer one is there with that mark in it, so what the marks leave of it is looked for too.
    const inner = alone ? [] : secrets.map(({ value }) => secrets.filter(o => o.value && o.value !== value && value.includes(o.value)))
      .map(held => held.length ? new Scrubber(held, { bytes, inner: true }) : null)
    const asLeft = (i, v) => inner[i] ? [v, inner[i].marked(v).forms] : [v]
    const raw = [...new Set(secrets.flatMap((s, i) => asLeft(i, s.value)))]
    const anyOf = list => list.length ? new RegExp([...new Set(list)].map(escapeRe).join('|')) : /(?!)/
    this.raw = anyOf(raw)
    // Encoded forms (base64 cores + hex >= 8 chars) checked on decoded / CRLF-stripped views
    // so composed encodings (JSON-escaped base64 `\/`, URL-encoded base64, MIME-wrapped base64)
    // cannot slip past raw-only post-scrub verification.
    const encSet = new Set()
    for (const [i, { buf }] of secrets.entries()) {
      for (const e of [buf.toString('hex'), buf.toString('hex').toUpperCase(), ...base64Cores(buf)]) {
        for (const ve of asLeft(i, e)) if (ve.length >= 8) encSet.add(ve)
      }
    }
    const encList = [...encSet].sort((a, b) => b.length - a.length)
    // Use plain literal substring checks (V8 SIMD memmem) instead of compiling giant regexes over RSA PEM keys.
    this.encodedList = encList
    this.longestRead = Math.max(SHAPE_READ, ...raw.map(v => v.length), ...encList.map(v => v.length))
    const odd = v => /[&\\%]/.test(v), plain = l => l.filter(v => !odd(v)), low = l => [...new Set(l.map(v => v.toLowerCase()))]
    // What is looked for in the flat view: the encoded forms, and each value without what is left out there. A round undone in
    // the text undoes a `%41` in the value too, so a value that holds one is there after each round as well: with its
    // backslashes read, with them left out, and with only its percent escapes or only its entities undone.
    const once = v => unescapeOnce(v, bytes ? cpBytes : cp).replaceAll('\0', ''), only = (v, re) => v.replace(re, m => once(m))
    const undone = v => { const f = flatView(v), a = once(v), b = once(f); return odd(v) ? [f, a, once(a), b, once(b), only(f, /%[0-9a-f]{2}/gi), only(f, /&#x0*[0-9a-f]{1,6}(?![0-9a-f]);?|&#0*[0-9]{1,7}(?![0-9]);?|&[a-z][a-z0-9]{1,7};/gi)] : [f] }
    this.flatValues = [...new Set(raw.flatMap(undone).map(flatView))].filter(v => v.length >= 8)
    this.inside = new Inside([plain(raw), [...encList, ...plain(this.flatValues)]], bytes)
    this.spelled = new Spelled(raw.filter(odd), bytes)
    this.spelledFlat = new Spelled(raw.filter(v => flatView(v).length >= 8 && odd(flatView(v))), bytes, true)
    // For text whose case is not kept, such as header names: any form or value, in any case.
    // Plain lowercased literal array avoids V8's multi-second JIT compile of giant case-insensitive regexes over RSA PEM keys.
    this.anyCaseList = [...new Set([...list, ...raw].map(s => s.toLowerCase()))]
    this.anyCaseInside = new Inside([low(plain([...raw, ...encList]))], bytes)
    this.anyCaseSpelled = new Spelled(low(raw.filter(odd)), bytes)
  }
  // Does `text` hold a form or a value in any letter case, plainly or in its decoded view?
  holdsAnyCase(text) {
    if (!this.anyCaseList.length) return false
    const s = String(text)
    const has = (t, list = this.anyCaseList) => {
      const low = t.toLowerCase()
      return list.some(f => low.includes(f))
    }
    if (has(s)) return true
    const d = decodedView(s, this.bytes)
    const low = t => t.toLowerCase()
    if (d !== s && (has(d) || this.anyCaseInside.in(low(s), low) || this.anyCaseSpelled.in(low(s), low))) return true
    if (/[\r\n]/.test(d) && has(d.replace(/[\r\n]+/g, ''))) return true
    return false
  }

  // Does the decoded view or the flat one still show an encoded (base64 or hex) form, or the flat one a value? A value is
  // looked for in the flat view of the text as it is and after one round too: it can hold a `%41` itself.
  holdsEncodedIn(out, d, flat) {
    const has = s => this.encodedList.some(e => s.includes(e))
    const first = d === out ? null : flatFirst(out, this.bytes)
    if ((d !== out && has(d)) || (flat !== d && has(flat)) || (first !== null && has(first))) return true
    const views = d === out ? [flat] : [flat, flatView(out), flatView(unescapeOnce(out, this.bytes ? cpBytes : cp).replaceAll('\0', '')), first ?? '']
    return views.some(t => this.flatValues.some(v => t.includes(v)))
  }

  // The same keys, for bodies read as bytes. Built once.
  forBytes() { return this.bytes ? this : (this.#bytes ??= new Scrubber(this.#secrets, { bytes: true })) }

  // What is marked in `s` from `from` on, from the left: { at, end, mark }, with `more`, what goes on with a credential of
  // no greatest length that reaches `sure`. Forms come first, wherever they start: a shape ends where a form in it
  // starts, and is none if too little is left. In one pass from the left, a shape that started in the text right before
  // a value took the value's first characters with it and left the rest readable (16.15). For the same reason text in
  // which another key's form starts inside a form and goes on past its end is a `clash`: it is withheld.
  // A stream lets go of what comes before `limit`, and sees every form whole that starts before `sure`. Where that is too
  // little to tell, `hold` says that the text from `at` on must wait.
  *marks(s, from = 0, limit = s.length, sure = s.length) {
    const any = this.re.reader(s)
    let forms = null
    const form = pos => (forms ??= this.forms.reader(s))(pos)
    for (let pos = from, m; (m = any(pos)) && m.index < limit;) {
      const at = m.index, name = this.mark.get(m[0])
      let end = at + m[0].length
      if (name !== undefined) {
        if (end > sure) return yield { at, hold: true }
        let clash = false
        for (let f, p = at + 1; !clash && (f = form(p)) && f.index < end; p = f.index + 1) clash = f.index + f[0].length > end && this.mark.get(f[0]) !== name
        yield { at, end, mark: name, clash }
      } else {
        const f = form(at + 1)?.index ?? Infinity, edge = Math.min(f, sure)
        let more = null
        if (edge <= end) {
          const sh = shapeOf(s.slice(at, edge))
          if (!sh && f > sure) return yield { at, hold: true }
          if (!sh) { pos = at + 1; continue }
          end = at + sh.length
          if (end === sure) more = sh.more
        }
        yield { at, end, mark: CREDENTIAL, more }
      }
      pos = end
    }
  }

  // `s` with everything marked (`out`), and with only the forms marked (`forms`): a value in an encoding only the decoded
  // view reads may have lost its first characters to a shape, so values are looked for in the text before that.
  marked(s, seen = null) {
    let out = '', forms = '', at = 0, clash = false, shaped = false
    for (const m of this.marks(s)) {
      const before = s.slice(at, m.at), shape = m.mark === CREDENTIAL
      out += before + m.mark; forms += before + (shape ? s.slice(m.at, m.end) : m.mark); at = m.end
      clash ||= m.clash === true; shaped ||= shape
      if (seen) seen[shape ? 'credential' : 'value'] = true
    }
    if (!at) return { out: s, forms: s, clash }
    out += s.slice(at)
    return { out, forms: shaped ? forms + s.slice(at) : out, clash }
  }

  // Is a value readable in this text or in its decoded view, plainly or as base64 or hex? `d` is that view, `flat` the flat one.
  readable(text, d = decodedView(text, this.bytes), flat = flatView(d)) {
    const has = t => this.encodedList.some(e => t.includes(e)), shows = t => has(t) || PRIVATE_KEY.test(t)
    const also = t => this.raw.test(t) || has(t) || (FLAT_ANY.test(t) && shows(t.replace(/[\\\r\n\t]+/g, '')))
    return this.raw.test(d) || this.holdsEncodedIn(text, d, flat) || (d !== text && (this.inside.in(text, undefined, also) || this.spelled.in(text) || this.spelledFlat.in(text)))
  }

  // `seen`, when given, collects what was found: `value` (a form was marked), `credential` (a shape was).
  scrub(text, seen = null) {
    const s = String(text)
    const { out, forms, clash } = this.marked(s, seen)
    const left = this.re.test(out), d = decodedView(out, this.bytes), dFlat = flatView(d)
    if (left || clash || this.readable(out, d, dFlat) || (forms !== out && this.readable(forms)) || escapedShape(out, d)) { if (seen) seen.withheld = true; return WITHHELD }
    if (PRIVATE_KEY.test(out) || PRIVATE_KEY.test(d) || (dFlat !== d && PRIVATE_KEY.test(dFlat))) { if (seen) seen.withheld = true; return WITHHELD_KEY }
    return out
  }

  // A member of a receipt line that holds text an agent or a grant wrote (section 9). A value can be typed into a path, a
  // host, a method or a name, in any encoding: it is marked as in a response, and where it would still be readable the
  // whole member goes.
  receiptText(text) { const t = this.scrub(text); return t === WITHHELD || t === WITHHELD_KEY ? RECEIPT_WITHHELD : t }
}

export const scrub = (text, secrets) => new Scrubber(secrets).scrub(text)

// Streamed responses (section 7.5). Text is released as it arrives, except a tail one character shorter than the
// longest form: it may be the start of a form the next chunk completes. Any form that starts before the tail ends
// inside what is held, so the one-pass replace sees it whole. After each release the decoded view of the released
// text, with a window of the text released before, is checked; a value readable there throws, and the caller cuts
// the stream. What already went out held no form.
const MAX_TAIL = 1 << 20
// A NUL as the decoded view reads one: raw, or escaped once or twice in the usual ways. These decode to nothing.
const NUL_LEAD = /^(?:\0|%(?:25)?00|&#[xX]?0+;|\\u0000|\\x00)+/
// The start of an escape at the end of a text that may go on, and a text without it.
const OPEN = /(?:\\(?:u[0-9a-f]{0,3}|x[0-9a-f]?)?|%[0-9a-f]?|&(?:#(?:x[0-9a-f]*|[0-9]*)|[a-z]{0,8}))$/i
const closed = p => p.slice(0, Math.max(0, p.length - LEFT)) + p.slice(Math.max(0, p.length - LEFT)).replace(OPEN, '')
// A run of raw NULs longer than RUN is held as RUN of them and a count, so a file with a gigabyte of zeros in it is held
// in a few bytes for as long as it takes to see what follows. No form holds that many in a row and the decoded view
// drops them all, so a shorter run reads the same. The count stands at the middle of its run: a UTF-16 form that starts
// or ends in the run takes one NUL of it, not the count.
const RUN = 16, MIDDLE = 8, SHORT_RUN = '\0'.repeat(RUN), LONG_RUN = /\0{16,}/g, PIECE = 1 << 16, ZEROS = '\0'.repeat(PIECE)
// How much a caller lets wait for a slow reader before it stops writing.
export const QUEUE = 64 << 20
// A credential of a shape with no greatest length may still be arriving when its start must go out. Its mark then goes
// out at once, and every character that goes on with it is dropped until one that does not, or a form (`#more`).
export class StreamScrub {
  constructor(scrubber) {
    this.s = scrubber
    this.pending = ''
    this.window = ''
    this.keep = Math.max(SHAPE_MAX, scrubber.longestForm) - 1
    // The window plain text leaves is `least` long; one more than twice that holds text that decodes to little.
    this.least = Math.max(this.keep + 1, scrubber.longestRead + LEFT)
    this.large = Math.max(4096, 2 * this.least)
    // What the stream found so far, as Scrubber.scrub's `seen`.
    this.seen = {}
  }

  #held = 0
  #capped = false
  #more = null
  // The runs of NUL in `pending` that are held shorter than they are: where, and by how much.
  #runs = []
  // The window with its credentials still in it (Scrubber.marked's `forms`), when that is not the same text.
  #unshaped = null

  // What may go out: the text, and where in it a run of NUL is to be made `n` longer.
  #release(final) {
    const re = this.s.re
    const p = this.pending
    let boundary = final ? p.length : p.length - this.#hold(p)
    // A run of NUL goes out whole or not at all.
    while (boundary > 0 && boundary < p.length && p[boundary] === '\0' && p[boundary - 1] === '\0') boundary--
    const sure = final ? p.length : Math.min(p.length, Math.max(0, p.length - this.s.longestForm + 1))
    let out = '', forms = '', at = 0, run = 0, clash = false
    const longer = []
    const copy = to => {
      for (; run < this.#runs.length && this.#runs[run].at < to; run++) if (this.#runs[run].at >= at) longer.push({ at: out.length + this.#runs[run].at - at, n: this.#runs[run].n })
      out += p.slice(at, to); forms += p.slice(at, to); at = to
    }
    if (this.#more) {
      at = Math.min(this.#more.exec(p)?.[0].length ?? 0, this.s.forms.reader(p)(0)?.index ?? Infinity, sure)
      forms = p.slice(0, at)
      if (at < sure || final) this.#more = null
    }
    for (const m of this.s.marks(p, at, boundary, sure)) {
      if (m.hold) { boundary = m.at; break }
      copy(m.at)
      const shape = m.mark === CREDENTIAL
      this.seen[shape ? 'credential' : 'value'] = true
      out += m.mark; forms += shape ? p.slice(m.at, m.end) : m.mark; at = m.end
      clash ||= m.clash === true
      if (shape && !final) this.#more = m.more
    }
    copy(Math.max(at, boundary))
    this.pending = p.slice(at)
    this.#runs = this.#runs.slice(run).map(r => ({ at: r.at - at, n: r.n }))
    if (!at && !final && !this.#capped) { this.#held = this.pending.length; return { out, longer } }
    const seen = this.window + out
    const left = re.test(seen)
    // The held-back text is read too, marked as it will be: a value that has arrived whole in an encoding only the
    // decoded view reads is found before any of it goes out. An escape at its end that may go on is not read yet: `&#x4d`
    // is a character, and with the `;` that follows the end of a form.
    const held = this.s.marked(final ? this.pending : closed(this.pending)), before = (this.#unshaped ?? this.window) + forms
    const view = { padded: false }, combined = seen + held.out, d = decodedView(combined, this.s.bytes, view)
    const dFlat = flatView(d)
    const shaped = this.#unshaped !== null || forms !== out || held.forms !== held.out
    // Text that would have to go out before it holds a value's worth of characters (`#capped`) is cut, whatever it
    // says: a cut that depends on what it says tells the caller whether a guess at part of a value is right (16.15).
    if (left || this.s.readable(combined, d, dFlat) || clash || held.clash || (shaped && this.s.readable(before + held.forms)) || view.padded || PRIVATE_KEY.test(combined) || PRIVATE_KEY.test(d) || (dFlat !== d && PRIVATE_KEY.test(dFlat)) || escapedShape(combined, d) || (!final && this.#capped)) {
      this.seen.withheld = true
      throw new Error('a secret was still readable in a streamed response')
    }
    // The decoded view drops NUL first, so the window can too: a mostly-NUL body then keeps a small window instead
    // of a megabyte that is decoded again on every chunk.
    this.window = this.#tail(seen.replaceAll('\0', ''))
    const unshaped = shaped ? this.#tail(before.replaceAll('\0', '')) : this.window
    this.#unshaped = unshaped === this.window ? null : unshaped
    this.#held = this.pending.length
    return { out, longer }
  }

  // How many characters `t` counts for: those of its flat view, since what is left out there stands between a value's own
  // characters in any number and length. A line end or a tab that stands there as such counts: a server may keep a stream
  // open with bare line ends, and they must go through.
  #reads(t) { return Math.min(flatView(decodedView(t, this.s.bytes)).length, flatFirst(t, this.s.bytes)?.length ?? Infinity) + (t.match(/[\r\n\t]/g)?.length ?? 0) }

  // How much of the end of the pending text is held back: at least one character less than the longest form, and
  // enough that its decoded view holds the longest value, or its hex or base64, less one character. An encoding the forms
  // do not list but the decoded view reads (zero-padded entities, every other character escaped, characters spread over
  // runs of NUL) is longer than any form, so a tail measured in raw characters alone would let all but the end of such a
  // value out before the cut. Measured in what the decoded view reads, so NULs do not count, and LEFT more, since what is
  // left of an escape the cut went through reads as characters too: `mp;` of `&amp;#112;`, or most of a padded entity
  // whose own characters are escaped (16.15). When the pending text holds fewer characters than that, the NULs before
  // its first character go out and the rest waits, so a body of NULs is not held whole. When 1 MiB of it holds fewer,
  // the stream is `#capped`. UTF-16 needs no more: its form is one of the forms, so the raw hold covers it.
  #hold(p) {
    const need = this.s.longestRead - 1 + LEFT
    const reads = n => this.#reads(p.slice(-n))
    let n = Math.min(this.keep, p.length), short
    while ((short = reads(n) < need) && n < p.length && n < MAX_TAIL) n = Math.min(2 * n, p.length)
    const lead = NUL_LEAD.exec(p)?.[0].length ?? 0
    this.#capped = short && p.length - n > lead
    return short ? Math.min(n, p.length - lead) : n
  }

  // The text released before that the next check must see again: enough raw text that its decoded view holds the
  // longest value, or its base64 or hex, and then some, so an encoding of any length (zero-padded entities, say) is decoded whole across
  // releases, as the buffered check would decode it. Grows by doubling; most text stops at the first try.
  #tail(seen) {
    const need = this.s.longestRead + LEFT
    let n = this.least
    while (n < seen.length && n < MAX_TAIL && this.#reads(seen.slice(-n)) < need) n *= 2
    return seen.slice(-n)
  }

  // Adds what arrived to the pending text, its long runs of NUL shortened. The run the pending text ends in goes on in
  // the chunk, so it is taken out and counted again with what follows.
  #take(chunk) {
    let p = this.pending
    if (!chunk.includes('\0')) { this.pending = p + chunk; return }
    let nuls = 0, before = 0
    while (nuls < RUN && nuls < p.length && p[p.length - 1 - nuls] === '\0') nuls++
    if (nuls === RUN && this.#runs.at(-1)?.at === p.length - RUN + MIDDLE) before = this.#runs.pop().n
    p = p.slice(0, p.length - nuls)
    const text = SHORT_RUN.slice(0, nuls) + chunk
    let at = 0
    for (const m of text.matchAll(LONG_RUN)) {
      p += text.slice(at, m.index)
      const n = m[0].length - RUN + (m.index === 0 ? before : 0)
      if (n) this.#runs.push({ at: p.length + MIDDLE, n })
      p += SHORT_RUN; at = m.index + m[0].length
    }
    this.pending = p + text.slice(at)
  }

  // What goes out, in pieces of about 64 KB: a run of NUL can be longer than memory.
  *#pieces({ out, longer }) {
    let piece = '', at = 0
    for (const r of longer) {
      piece += out.slice(at, r.at); at = r.at
      for (let n = r.n; n > 0;) {
        const k = Math.min(n, PIECE - Math.min(piece.length, PIECE - 1))
        piece += ZEROS.slice(0, k); n -= k
        if (piece.length >= PIECE) { yield piece; piece = '' }
      }
    }
    piece += out.slice(at)
    if (piece) yield piece
  }

  // A large held tail (text that decodes to little, say) is checked again only once the pending text has grown by an
  // eighth, so a body that arrives a byte at a time costs a few passes over the tail, not one per byte.
  // A large window (text that decodes to little, such as a run of `%00`) costs a decode of up to a megabyte per check,
  // so the check then waits until the pending text is half the window's size: more held back, never less.
  // A long run of NUL at the start waits for nothing.
  *pieces(chunk) {
    this.#take(chunk)
    const p = this.pending.length
    if ((p <= this.keep && this.#runs[0]?.at !== MIDDLE) || (this.window.length > this.large && p < this.window.length >> 1)) return
    if (this.#held < 4096 || p - this.#held >= this.#held >> 3) yield* this.#pieces(this.#release(false))
  }
  *rest() { yield* this.#pieces(this.#release(true)) }

  // The same as one text, for a caller that knows it is short.
  push(chunk) { return [...this.pieces(chunk)].join('') }
  end() { return [...this.rest()].join('') }
}

// Fields a key's responses never show (section 7.5, `withhold_fields`): an upstream that hands out credentials
// without a prefix to find them by (Cloudflare's token `value`, an AWS secret key) names them in its JSON. The string
// value of any member so named is replaced by CREDENTIAL, wherever the member stands and whatever is around it: the
// text is not parsed, so a body that is not quite JSON (an event stream, JSON in text) is cut too. Every `"` may open
// a member: a name of 1 to 400 characters or escapes, its closing quote, up to 256 of space, tab, CR or LF, a colon,
// up to 256 more, and the quote that opens the value. The name matches with its JSON escapes undone (`"\u0076alue"` is
// `value`) and A to Z in either case. A value that never closes is cut to the end of the body. Only the plain level: a
// field inside a JSON string that is itself JSON (`"{\"value\":...}"`) is not seen.
export const FIELD_NAME = /^[A-Za-z0-9_-]{1,64}$/
const FIELD_CHAR = /^[A-Za-z0-9_-]$/
const JSON_WS = c => c === ' ' || c === '\t' || c === '\n' || c === '\r'
// The member name a quote at `i` opens, with where its value starts: { at, name } (name null when it cannot be a
// field name), 'no' when no opening starts here, 'more' when the text ends before that is known.
function opening(s, i) {
  let j = i + 1, units = 0, name = ''
  for (;; units++) {
    if (j >= s.length) return 'more'
    const c = s[j]
    if (c === '"') break
    if (units === 400) return 'no'
    if (c === '\\') {
      if (j + 1 >= s.length) return 'more'
      const e = s[j + 1]
      if (e === 'u') {
        if (j + 6 > s.length) return 'more'
        const h = s.slice(j + 2, j + 6)
        const ch = /^[0-9A-Fa-f]{4}$/.test(h) ? String.fromCharCode(parseInt(h, 16)) : ''
        name = name !== null && FIELD_CHAR.test(ch) ? name + ch : null
        j += /^[0-9A-Fa-f]{4}$/.test(h) ? 6 : 2
      } else { name = null; j += 2 }
    } else { name = name !== null && FIELD_CHAR.test(c) ? name + c : null; j++ }
  }
  if (units === 0) return 'no'
  j++
  for (const want of [':', '"']) {
    let ws = 0
    while (j < s.length && JSON_WS(s[j]) && ws < 256) { j++; ws++ }
    if (j >= s.length) return 'more'
    if (s[j] !== want) return 'no'
    j++
  }
  return { at: j, name: name !== null && name.length <= 64 ? name.replace(/[A-Z]+/g, m => m.toLowerCase()) : null }
}
// Where the JSON string body that starts at `i` ends: the index of its closing quote, -1 if the text ends first, -2
// if it ends inside an escape.
function closing(s, i) {
  for (; i < s.length; i++) { if (s[i] === '\\') { if (++i === s.length) return -2 } else if (s[i] === '"') return i }
  return -1
}
export class FieldCut {
  constructor(fields) {
    this.fields = new Set(fields.map(f => f.replace(/[A-Z]+/g, m => m.toLowerCase())))
    // A quote followed by a character no field name starts with (in either case) and not by an escape opens no field:
    // it is passed over without reading the member, which is most quotes in a JSON body.
    this.first = new Set([...this.fields].flatMap(f => [f[0], f[0].toUpperCase()]))
    this.pending = ''
    this.inValue = false   // inside a withheld value: what arrives is dropped until it closes
    this.seen = {}
  }
  #run(final) {
    const p = this.pending
    let out = '', at = 0
    if (this.inValue) {
      const c = closing(p, 0)
      if (c < 0) { this.pending = c === -2 && !final ? '\\' : ''; this.inValue = !final; return '' }
      this.inValue = false; at = c   // the closing quote goes out with the rest
    }
    for (let i = p.indexOf('"', at); i >= 0; i = p.indexOf('"', i + 1)) {
      if (i + 1 < p.length && p[i + 1] !== '\\' && !this.first.has(p[i + 1])) continue
      const o = opening(p, i)
      if (o === 'more') {
        if (final) continue
        this.pending = p.slice(i)
        return out + p.slice(at, i)
      }
      if (o === 'no' || !this.fields.has(o.name)) continue
      this.seen.credential = true
      out += p.slice(at, o.at) + CREDENTIAL
      const c = closing(p, o.at)
      if (c < 0) { this.inValue = !final; this.pending = c === -2 && !final ? '\\' : ''; return out }
      at = c; i = c - 1
    }
    this.pending = ''
    return out + p.slice(at)
  }
  push(chunk) { if (!chunk) return ''; this.pending += chunk; return this.#run(false) }
  end() { return this.#run(true) }
}
export function cutFields(text, fields, seen = null) {
  if (!fields?.length) return String(text)
  const f = new FieldCut(fields)
  const out = f.push(String(text)) + f.end()
  if (seen && f.seen.credential) seen.credential = true
  return out
}
