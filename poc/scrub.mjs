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
const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", sol: '/', equals: '=', plus: '+', num: '#', colon: ':' }
const cp = n => (n > 0 && n < 0x110000 ? String.fromCodePoint(n) : '')
// Numeric entities may carry any number of leading zeros (`&#00000097;` is "a" in every browser).
const ESCAPE = /\0|&#x0*([0-9a-f]{1,6});?|&#0*([0-9]{1,7});?|&([a-z]{2,6});|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|\\(.)|%([0-9a-f]{2})/gis
// One regex, one pass: seven separate replaces cost seven scans of a large response.
const unescapeOnce = s => s.replace(ESCAPE, (m, hx, dec, named, u, x, any, pct) =>
  m === '\0' ? '' : hx ? cp(parseInt(hx, 16)) : dec ? cp(Number(dec)) : named ? (NAMED[named.toLowerCase()] ?? m)
    : u ? cp(parseInt(u, 16)) : x ? cp(parseInt(x, 16)) : any !== undefined ? any : String.fromCharCode(parseInt(pct, 16)))
// Text with none of the escape characters has nothing to undo; most responses skip the work.
export const decodedView = s => /[\0&\\%]/.test(s) ? unescapeOnce(unescapeOnce(s)) : s

// One pass over the text for every form of every key, instead of one pass per form: the cost no longer grows with
// the number of keys. Longest forms come first in the alternation, so an encoding that holds the raw value is taken
// whole. A second check runs after the replace; if any form is still there (overlapping values can cause that), the
// whole text is withheld rather than sent with part of a secret in it.
export const WITHHELD = '[response withheld: a secret was still readable in it after scrubbing]'

export class Scrubber {
  constructor(secrets) {
    this.mark = new Map()
    const list = []
    for (const { name, value } of secrets) for (const f of forms(value)) if (!this.mark.has(f)) { this.mark.set(f, `[secret ${name}]`); list.push(f) }
    list.sort((a, b) => b.length - a.length)
    this.re = list.length ? new RegExp(list.map(escapeRe).join('|'), 'g') : null
    const raw = [...new Set(secrets.map(s => s.value))]
    this.longestValue = Math.max(0, ...raw.map(v => v.length))
    this.raw = raw.length ? new RegExp(raw.map(escapeRe).join('|')) : null
  }

  scrub(text) {
    const s = String(text)
    if (!this.re) return s
    const out = s.replace(this.re, m => this.mark.get(m))
    this.re.lastIndex = 0
    const left = this.re.test(out)
    this.re.lastIndex = 0
    if (left || this.raw.test(decodedView(out))) return WITHHELD
    return out
  }
}

export const scrub = (text, secrets) => new Scrubber(secrets).scrub(text)

// Streamed responses (section 7.5). Text is released as it arrives, except a tail one character shorter than the
// longest form: it may be the start of a form the next chunk completes. Any form that starts before the tail ends
// inside what is held, so the one-pass replace sees it whole. After each release the decoded view of the released
// text, with a window of the text released before, is checked; a value readable there throws, and the caller cuts
// the stream. What already went out held no form.
const MAX_TAIL = 1 << 20
export class StreamScrub {
  constructor(scrubber) {
    this.s = scrubber
    this.pending = ''
    this.window = ''
    this.keep = Math.max(0, ...[...scrubber.mark.keys()].map(f => f.length)) - 1
  }

  #release(final) {
    const re = this.s.re
    if (!re) { const out = this.pending; this.pending = ''; return out }
    const p = this.pending, boundary = final ? p.length : p.length - this.keep
    let out = '', at = 0
    re.lastIndex = 0
    for (let m; (m = re.exec(p)) && m.index < boundary;) { out += p.slice(at, m.index) + this.s.mark.get(m[0]); at = m.index + m[0].length }
    re.lastIndex = 0
    const cut = Math.max(at, boundary, 0)
    out += p.slice(at, cut)
    this.pending = p.slice(cut)
    const seen = this.window + out
    re.lastIndex = 0
    const left = re.test(seen)
    re.lastIndex = 0
    if (left || this.s.raw.test(decodedView(seen))) throw new Error('a secret was still readable in a streamed response')
    this.window = this.#tail(seen)
    return out
  }

  // The text released before that the next check must see again: enough raw text that its decoded view holds twice
  // the longest value and then some, so an encoding of any length (zero-padded entities, say) is decoded whole across
  // releases, as the buffered check would decode it. Grows by doubling; most text stops at the first try.
  #tail(seen) {
    const need = 2 * this.s.longestValue + 8
    let n = Math.max(this.keep + 1, need)
    while (n < seen.length && n < MAX_TAIL && decodedView(seen.slice(-n)).length < need) n *= 2
    return seen.slice(-n)
  }

  push(chunk) { this.pending += chunk; return this.pending.length > this.keep ? this.#release(false) : '' }
  end() { return this.#release(true) }
}
