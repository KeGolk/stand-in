// Response duty (Stand-in section 7.5): an upstream that reflects the secret (an echo endpoint, an error that quotes the
// header) must not hand it to the agent. The forms are Hushporter's (VaultCore/Scrub.swift): plain; JSON-escaped
// once and twice, with or without `\/`; percent-encoded the RFC 3986 way and the encodeURIComponent way, in either
// hex case, with `+` for a space; hex in both cases; standard and URL-safe base64, whole and at all three alignments.
// Added after the 0.1 review: HTML escaping (PHP htmlspecialchars, and every character as a decimal or hex entity),
// and UTF-16 in either byte order as it reads after a UTF-8 decode. Encodings no list can foresee (half the
// characters escaped, say) are caught by the decoded view below, which withholds the response instead.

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

const jsonEsc = s => JSON.stringify(s).slice(1, -1).replaceAll('/', '\\/')
const rfc3986 = s => encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase())
const lowerHex = s => s.replace(/%[0-9A-F]{2}/g, m => m.toLowerCase())
const HTML = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }
const htmlForms = s => ["&#039;", "&#39;", "&#x27;", "&apos;"].map(q => s.replace(/[&<>"']/g, c => HTML[c] ?? q))
const entities = s => [[...s].map(c => `&#${c.codePointAt(0)};`).join(''), [...s].map(c => `&#x${c.codePointAt(0).toString(16)};`).join(''), [...s].map(c => `&#x${c.codePointAt(0).toString(16).toUpperCase()};`).join('')]
const utf16 = s => [[...s].map(c => c + '\0').join(''), [...s].map(c => '\0' + c).join('')]

export function forms(value) {
  const buf = Buffer.from(value)
  const all = [value, buf.toString('hex'), buf.toString('hex').toUpperCase(), ...base64Cores(buf)]
  let j = value
  for (let i = 0; i < 2; i++) { j = jsonEsc(j); all.push(j, j.replaceAll('\\/', '/')) }
  for (const p of [encodeURIComponent(value), rfc3986(value)]) for (const f of [p, lowerHex(p)]) all.push(f, f.replaceAll('%20', '+'))
  all.push(...htmlForms(value), ...entities(value), ...utf16(value))
  return [...new Set(all)].filter(f => f.length >= 8).sort((a, b) => b.length - a.length)
}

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
const cp = n => (n > 0 && n < 0x110000 ? String.fromCodePoint(n) : '')
// In the byte view (one character per byte, as latin1 reads them) a code point stands as its UTF-8 bytes.
export const asBytes = s => Buffer.from(s, 'utf8').toString('latin1')
const cpBytes = n => asBytes(cp(n))
// Numeric entities may carry any number of leading zeros (`&#00000097;` is "a" in every browser).
const ESCAPE = /&#x0*([0-9a-f]{1,6});?|&#0*([0-9]{1,7});?|&([a-z]{2,8});|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|\\(.)|%([0-9a-f]{2})/gis
// One regex, one pass: seven separate replaces cost seven scans of a large response. NUL bytes go first, in a native
// replaceAll: as a regex match each one would cost a callback, and a binary body can be mostly NUL.
// A `%00` the regex would read as a percent escape (any not right after a backslash, which `\\(.)` would take) is
// turned into the NUL it decodes to by a native replace first: a body of `%00` would otherwise cost one callback each.
const PCT_NUL = /(?<!\\)%00/g
const unescapeOnce = (s, c) => s.replaceAll('\0', '').replace(PCT_NUL, '\0').replace(ESCAPE, (m, hx, dec, named, u, x, any, pct) =>
  hx ? c(parseInt(hx, 16)) : dec ? c(Number(dec)) : named ? (NAMED[named.toLowerCase()] ?? m)
    : u ? c(parseInt(u, 16)) : x ? c(parseInt(x, 16)) : any !== undefined ? (any === '0' ? '\0' : any) : String.fromCharCode(parseInt(pct, 16)))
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
// the two cannot drift. Never less than 259, what 1.0 held back (one character less): a credential written with escapes
// is six times as long, and a longer hold sees more of it before any goes out.
const longestMatch = sh => [...sh.matchAll(/(?:\\.|\(\?:([^)]*)\)|\[[^\]]*\]|[^\\])(?:\{(\d+)(?:,(\d*))?\})?/g)]
  .reduce((n, [, words, min, max]) => n + (words ? Math.max(...words.split('|').map(w => w.length)) : 1) * Number(max || min || 1), 0)
export const SHAPE_MAX = Math.max(259, ...SHAPES.map(longestMatch))
// The class whose characters go on with a shape that has no greatest length, or null for the others.
const RUNS = SHAPES.map(sh => { const c = /(\[[^\]]*\])\{\d+,\}$/.exec(sh); return { re: new RegExp('^' + sh), more: c && new RegExp('^' + c[1] + '+') } })
// Which text goes on with this match, when more could follow: the first shape that matches there is the one that did.
const moreOf = m => RUNS.find(r => r.re.test(m))?.more ?? null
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
  // Every match from the start, in order.
  *matches(s) {
    const next = this.res.map(() => undefined)
    for (let pos = 0; ;) {
      let best = -1
      for (let i = 0; i < this.res.length; i++) {
        if (next[i] === undefined || (next[i] !== null && next[i].index < pos)) { this.res[i].lastIndex = pos; next[i] = this.res[i].exec(s) }
        if (next[i] !== null && (best < 0 || next[i].index < next[best].index)) best = i
      }
      if (best < 0) return
      const m = next[best]
      yield m
      pos = m.index + Math.max(1, m[0].length)
    }
  }
  test(s) { return this.res.some(re => { re.lastIndex = 0; const t = re.test(s); re.lastIndex = 0; return t }) }
  replace(s, fn) {
    let out = '', at = 0
    for (const m of this.matches(s)) { out += s.slice(at, m.index) + fn(m[0]); at = m.index + m[0].length }
    return at ? out + s.slice(at) : s
  }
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
export class Scrubber {
  #secrets
  #bytes = null
  #values
  #runs
  constructor(secrets, { bytes = false } = {}) {
    this.#secrets = secrets
    this.bytes = bytes
    const view = bytes ? asBytes : s => s
    this.mark = new Map()
    const list = []
    for (const { name, value } of secrets) for (const f of forms(value).map(view)) if (!this.mark.has(f)) { this.mark.set(f, `[secret ${name}]`); list.push(f) }
    list.sort((a, b) => b.length - a.length)
    // Forms first: at a place where a form and a shape both start, the value's own mark wins.
    this.re = new Union([...list.map(escapeRe), ...SHAPE_GROUPS])
    const raw = [...new Set(secrets.map(s => view(s.value)))]
    this.longestValue = Math.max(0, ...raw.map(v => v.length))
    this.raw = raw.length ? new RegExp(raw.map(escapeRe).join('|')) : /(?!)/
    // Encoded forms (base64 cores + hex >= 8 chars) checked on decoded / CRLF-stripped views
    // so composed encodings (JSON-escaped base64 `\/`, URL-encoded base64, MIME-wrapped base64)
    // cannot slip past raw-only post-scrub verification.
    const encSet = new Set()
    for (const { value } of secrets) {
      const buf = Buffer.from(value)
      for (const e of [buf.toString('hex'), buf.toString('hex').toUpperCase(), ...base64Cores(buf)]) {
        const ve = view(e)
        if (ve.length >= 8) encSet.add(ve)
      }
    }
    const encList = [...encSet].sort((a, b) => b.length - a.length)
    // Use plain literal substring checks (V8 SIMD memmem) instead of compiling giant regexes over RSA PEM keys.
    this.encodedList = encList
    this.#values = raw
    // For text whose case is not kept, such as header names: any form or value, in any case.
    // Plain lowercased literal array avoids V8's multi-second JIT compile of giant case-insensitive regexes over RSA PEM keys.
    this.anyCaseList = [...new Set([...list, ...raw].map(s => s.toLowerCase()))]
  }
  // Any 8 characters in a row of a value (the whole of a shorter one): what a stream that had to let a held-back tail
  // go before a value could be told from it is checked for (StreamScrub). Built the first time it is needed.
  get runs() {
    if (this.#runs === undefined) {
      const grams = new Set()
      for (const v of this.#values) for (let i = 0; i + Math.min(8, v.length) <= v.length; i++) grams.add(v.slice(i, i + Math.min(8, v.length)))
      this.#runs = grams.size ? new RegExp([...grams].map(escapeRe).join('|')) : null
    }
    return this.#runs
  }


  // Does `text` hold a form or a value in any letter case, plainly or in its decoded view?
  holdsAnyCase(text) {
    if (!this.anyCaseList.length) return false
    const s = String(text)
    const has = t => {
      const low = t.toLowerCase()
      return this.anyCaseList.some(f => low.includes(f))
    }
    if (has(s)) return true
    const d = decodedView(s, this.bytes)
    if (d !== s && has(d)) return true
    if (/[\r\n]/.test(d) && has(d.replace(/[\r\n]+/g, ''))) return true
    return false
  }

  // Does the decoded or MIME-unwrapped view still expose an encoded (base64/hex) form?
  holdsEncodedIn(out, d) {
    if (!this.encodedList.length) return false
    const has = s => this.encodedList.some(e => s.includes(e))
    if (d !== out && has(d)) return true
    if (out.includes('\r') || out.includes('\n') || out.includes('\\r') || out.includes('\\n')) {
      const flatOut = out.replace(/(?:\\r|\\n|\r|\n)+/g, '')
      if (flatOut !== out && has(flatOut)) return true
    }
    if (d !== out && (d.includes('\r') || d.includes('\n') || d.includes('\\r') || d.includes('\\n'))) {
      const flatD = d.replace(/(?:\\r|\\n|\r|\n)+/g, '')
      if (flatD !== d && has(flatD)) return true
    }
    return false
  }

  // The same keys, for bodies read as bytes. Built once.
  forBytes() { return this.bytes ? this : (this.#bytes ??= new Scrubber(this.#secrets, { bytes: true })) }

  // What a match is replaced by: the key's mark for a form, CREDENTIAL for a shape.
  markOf(m) { return this.mark.get(m) ?? CREDENTIAL }

  // `seen`, when given, collects what was found: `value` (a form was marked), `credential` (a shape was).
  scrub(text, seen = null) {
    const s = String(text)
    const out = this.re.replace(s, m => { const k = this.markOf(m); if (seen) seen[k === CREDENTIAL ? 'credential' : 'value'] = true; return k })
    const left = this.re.test(out), d = decodedView(out, this.bytes)
    if (left || this.raw.test(d) || this.holdsEncodedIn(out, d) || escapedShape(out, d)) { if (seen) seen.withheld = true; return WITHHELD }
    const dFlat = /[\r\n]/.test(d) ? d.replace(/[\r\n]+/g, '') : d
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
// A credential of a shape with no greatest length may still be arriving when its start must go out. Its mark then goes
// out at once, and every character that goes on with it is dropped until one that does not (`#more`).
export class StreamScrub {
  constructor(scrubber) {
    this.s = scrubber
    this.pending = ''
    this.window = ''
    this.#held = 0
    this.#capped = false
    this.keep = Math.max(SHAPE_MAX, ...[...scrubber.mark.keys()].map(f => f.length)) - 1
    // The window plain text leaves is `least` long; one more than twice that holds text that decodes to little.
    this.least = Math.max(this.keep + 1, 2 * scrubber.longestValue + 8)
    this.large = Math.max(4096, 2 * this.least)
    // What the stream found so far, as Scrubber.scrub's `seen`.
    this.seen = {}
  }

  #held
  #capped
  #more = null

  #release(final) {
    const re = this.s.re
    const p = this.pending, boundary = final ? p.length : p.length - this.#hold(p)
    let out = '', at = 0
    for (const m of re.matches(p)) {
      if (m.index >= boundary) break
      const k = this.s.markOf(m[0])
      this.seen[k === CREDENTIAL ? 'credential' : 'value'] = true
      out += p.slice(at, m.index) + k; at = m.index + m[0].length
      if (k === CREDENTIAL && at === p.length && !final) this.#more = moreOf(m[0])
    }
    const cut = Math.max(at, boundary, 0)
    out += p.slice(at, cut)
    this.pending = p.slice(cut)
    const seen = this.window + out
    const left = re.test(seen)
    // The held-back text is read too, with its forms marked as they will be: a value that has arrived whole in an
    // encoding only the decoded view reads is found before any of it goes out.
    const held = re.replace(this.pending, m => this.s.markOf(m))
    const view = { padded: false }, combined = seen + held, d = decodedView(combined, this.s.bytes, view)
    const dFlat = /[\r\n]/.test(d) ? d.replace(/[\r\n]+/g, '') : d
    // A tail that reached 1 MiB before it held a value's worth of characters went out anyway; then 8 characters of
    // a value in a row are enough to cut, so no more than that goes out however thinly the value is spread.
    if (left || this.s.raw.test(d) || this.s.holdsEncodedIn(combined, d) || view.padded || PRIVATE_KEY.test(combined) || PRIVATE_KEY.test(d) || (dFlat !== d && PRIVATE_KEY.test(dFlat)) || escapedShape(combined, d) || (!final && this.#capped && this.s.runs?.test(d))) {
      this.seen.withheld = true
      throw new Error('a secret was still readable in a streamed response')
    }
    // The decoded view drops NUL first, so the window can too: a mostly-NUL body then keeps a small window instead
    // of a megabyte that is decoded again on every chunk.
    this.window = this.#tail(seen.replaceAll('\0', ''))
    this.#held = this.pending.length
    return out
  }

  // How much of the end of the pending text is held back: at least one character less than the longest form, and
  // enough that its decoded view holds the longest value less one character. An encoding the forms do not list but
  // the decoded view reads (zero-padded entities, every other character escaped, characters spread over runs of NUL)
  // is longer than any form, so a tail measured in raw characters alone would let all but the end of such a value
  // out before the cut. Measured in what the decoded view reads, so NULs do not count, and without what is left of an
  // escape the cut went through, an entity name's end (`mp;` of `&amp;#112;`) and then digits: they would count as
  // text, and a double escape let 8 characters out (16.15). When the pending text holds fewer
  // characters than that, the NULs before its first character go out and the rest waits, so a body of NULs is not
  // held a megabyte at a time. UTF-16 needs no more: its form is one of the forms, so the raw hold covers it.
  #hold(p) {
    const need = this.s.longestValue - 1
    const reads = n => decodedView(p.slice(-n).replace(/^(?:[A-Za-z]{0,8};)?[#xX0-9a-fA-F]*;?/, ''), this.s.bytes).length
    let n = this.keep
    while (n < p.length && n < MAX_TAIL && reads(n) < need) n = Math.min(2 * n, p.length)
    n = Math.min(n, p.length)
    const lead = NUL_LEAD.exec(p)?.[0].length ?? 0, short = reads(n) < need
    this.#capped = short && p.length - n > lead
    return short ? Math.min(n, p.length - lead) : n
  }

  // The text released before that the next check must see again: enough raw text that its decoded view holds twice
  // the longest value and then some, so an encoding of any length (zero-padded entities, say) is decoded whole across
  // releases, as the buffered check would decode it. Grows by doubling; most text stops at the first try.
  #tail(seen) {
    const need = 2 * this.s.longestValue + 8
    let n = this.least
    while (n < seen.length && n < MAX_TAIL && decodedView(seen.slice(-n), this.s.bytes).length < need) n *= 2
    return seen.slice(-n)
  }

  // A large held tail (a body of mostly NUL, say) is checked again only once the pending text has grown by an eighth,
  // so a body that arrives a byte at a time costs a few passes over the tail, not one per byte.
  // A large window (text that decodes to little, such as a run of `%00`) costs a decode of up to a megabyte per check,
  // so the check then waits until the pending text is half the window's size: more held back, never less.
  push(chunk) {
    if (this.#more) {
      chunk = chunk.replace(this.#more, '')
      if (chunk === '') return ''
      this.#more = null
    }
    this.pending += chunk
    const p = this.pending.length
    if (p <= this.keep || (this.window.length > this.large && p < this.window.length >> 1)) return ''
    return this.#held < 4096 || p - this.#held >= this.#held >> 3 ? this.#release(false) : ''
  }
  end() { return this.#release(true) }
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
