// Response duty (ASU section 7.5): an upstream that reflects the secret (an echo endpoint, an error that quotes the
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
const ESCAPE = /\0|&#x([0-9a-f]{1,6});?|&#([0-9]{1,7});?|&([a-z]{2,6});|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|\\(.)|%([0-9a-f]{2})/gis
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
