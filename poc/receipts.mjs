// Use receipts (ASU section 9): one value-free JSON line per decision, each carrying a hash of the line before,
// written before the request goes out. An edited, removed or reordered line breaks the chain.
//
// After the 0.1 review: a plain SHA-256 chain can be recomputed by anyone who can write the file, and a cut at the
// end leaves a valid chain. So when the swap point has a receipt key (held where the values are: the keychain for
// Hushporter), each link is an HMAC under it, every line carries its number `n`, and `head()` gives the count and
// last link to keep outside the file (the keychain again, or sent to the custodian). `verify` with the key and a
// head catches a rewrite and a cut.
import { appendFileSync, readFileSync, existsSync } from 'node:fs'
import { createHash, createHmac } from 'node:crypto'

const link = (key, s) => key ? createHmac('sha256', key).update(s).digest('hex') : createHash('sha256').update(s).digest('hex')

export class Receipts {
  constructor(path, { key = null } = {}) { this.path = path; this.key = key; this.last = null; this.n = 0 }

  write(entry) {
    if (this.last === null) {
      const lines = existsSync(this.path) ? readFileSync(this.path, 'utf8').split('\n').filter(Boolean) : []
      this.last = lines.length ? link(this.key, lines.at(-1)) : 'start'
      this.n = lines.length
    }
    // Strings an agent controls lose CR and LF so one entry is always one line.
    const clean = Object.fromEntries(Object.entries(entry).map(([k, v]) => [k, typeof v === 'string' ? v.replace(/[\r\n]/g, ' ') : v]))
    const line = JSON.stringify({ v: 'asu1', n: this.n, ts: new Date().toISOString(), ...clean, prev: this.last })
    appendFileSync(this.path, line + '\n', { mode: 0o600 })
    this.last = link(this.key, line)
    this.n++
  }

  // What to keep outside the file to detect a cut: how many lines, and the link over the last one.
  head() { return { count: this.n, last: this.last } }
}

// Index of the first line that breaks the chain, or -1 when every line holds. With `head`, a file shorter or longer
// than the head, or ending elsewhere, fails at the index where they part.
export function verify(text, { key = null, head = null } = {}) {
  let prev = 'start'
  const lines = text.split('\n').filter(Boolean)
  for (let i = 0; i < lines.length; i++) {
    let e
    try { e = JSON.parse(lines[i]) } catch { return i }
    if (e.prev !== prev || (e.n !== undefined && e.n !== i)) return i
    prev = link(key, lines[i])
  }
  if (head && (lines.length !== head.count || prev !== head.last)) return Math.min(lines.length, head.count)
  return -1
}
