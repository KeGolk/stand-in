// Use receipts (Stand-in section 9): one value-free JSON line per decision, each carrying a hash of the line before,
// written before the request goes out. An edited, removed or reordered line breaks the chain.
//
// After the 0.1 review: a plain SHA-256 chain can be recomputed by anyone who can write the file, and a cut at the
// end leaves a valid chain. So when the swap point has a receipt key (held where the values are: the keychain for
// Hushporter), each link is an HMAC under it, every line carries its number `n`, and `head()` gives the count and
// last link to keep outside the file (the keychain again, or sent to the custodian). `verify` with the key and a
// head catches a rewrite and a cut.
import { openSync, writeSync, fdatasyncSync, ftruncateSync, statSync, readFileSync, existsSync } from 'node:fs'
import { createHash, createHmac } from 'node:crypto'
import { signJWS, verifyJWS, sha256u } from './jose.mjs'

const link = (key, s) => key ? createHmac('sha256', key).update(s).digest('hex') : createHash('sha256').update(s).digest('hex')

// The log is read once, when it opens: a log that does not verify (an edited, removed or reordered line, or with
// `head`, a cut at the end) stops the swap point from starting, since the quotas it rebuilds from the log could
// otherwise be reset by deleting lines. `sync`: every line reaches the disk (fdatasync) before the request leaves,
// which a relay MUST do (section 9); a failed write or sync is `audit-failed`.
export class Receipts {
  // The log of a config (`receipts: { path, key_hex, head }`). Section 9: the key is at least 32 random bytes.
  // Buffer.from would stop at the first character that is not hex and go on with a shorter key.
  static open({ path, key_hex, head = null } = {}, o = {}) {
    if (typeof path !== 'string' || !path) throw new Error('receipts.path is the file to write receipts to')
    if (typeof key_hex !== 'string' || !/^(?:[0-9a-f]{2}){32,}$/i.test(key_hex)) throw new Error('receipts.key_hex is the receipt key in hex, at least 32 bytes')
    if (head !== null && !(Number.isSafeInteger(head?.count) && head.count >= 0 && typeof head.last === 'string')) throw new Error('receipts.head is {count, last}')
    return new Receipts(path, { ...o, key: Buffer.from(key_hex, 'hex'), head })
  }

  constructor(path, { key = null, head = null, sync = false } = {}) {
    Object.assign(this, { path, key, sync })
    const text = existsSync(path) ? readFileSync(path, 'utf8') : ''
    const bad = verify(text, { key, head })
    if (bad >= 0) throw new Error(`the receipt log does not verify at line ${bad}`)
    const lines = text.split('\n').filter(Boolean)
    this.#lines = lines
    this.last = lines.length ? link(key, lines.at(-1)) : 'start'
    this.n = lines.length
    this.size = existsSync(path) ? statSync(path).size : 0
    this._fsync = fd => fdatasyncSync(fd)
  }

  #lines

  // The entries the log held when it opened, for what must outlive a restart (once; the lines are dropped after).
  entries() { const out = this.#lines.map(l => JSON.parse(l)); this.#lines = []; return out }

  // `sync`: this line reaches the disk before the call returns, whatever the log does for the others (a custodian's
  // statement, section 5.5).
  write(entry, { sync = this.sync } = {}) {
    // Strings an agent controls lose CR and LF so one entry is always one line.
    const clean = Object.fromEntries(Object.entries(entry).map(([k, v]) => [k, typeof v === 'string' ? v.replace(/[\r\n]/g, ' ') : v]))
    const line = JSON.stringify({ v: 'sti1', n: this.n, ts: new Date().toISOString(), ...clean, prev: this.last })
    // One descriptor for the life of the log: opening the file for every line cost a fifth of a decision.
    this.fd ??= openSync(this.path, 'a', 0o600)
    const payload = line + '\n'
    const before = this.size
    try {
      writeSync(this.fd, payload)
      if (sync) this._fsync(this.fd)
    } catch (e) {
      try { ftruncateSync(this.fd, before) } catch { /* best-effort rollback */ }
      throw e
    }
    this.size = before + Buffer.byteLength(payload, 'utf8')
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

// Exportable receipts (section 9.1): lines `from` to `to` (by `n`), exactly as written, with an `sti-export+jwt`
// from the swap point's receipt key over their SHA-256. Anyone with the manifest's `receipt_jwk` can check that the
// swap point wrote these lines; the HMAC key never leaves it.
export function exportReceipts({ path, from, to, signer, issuer, now = Date.now() / 1000 }) {
  const lines = readFileSync(path, 'utf8').split('\n').filter(Boolean).filter(l => { const n = JSON.parse(l).n; return n >= from && n <= to })
  const jws = signJWS({ typ: 'sti-export+jwt' }, { iss: issuer, from, to, count: lines.length, lines_sha256: sha256u(lines.join('\n')), iat: Math.floor(now) }, signer.privateKey)
  return { lines, jws }
}

export function verifyExport({ lines, jws }, jwk) {
  const { header, claims } = verifyJWS(jws, jwk)
  if (header.typ !== 'sti-export+jwt') throw new Error('not a receipt export')
  if (claims.count !== lines.length || claims.lines_sha256 !== sha256u(lines.join('\n'))) throw new Error('the lines are not the ones signed')
  const ns = lines.map(l => JSON.parse(l).n)
  if (ns.some((n, i) => n !== claims.from + i) || ns.at(-1) !== claims.to) throw new Error('the lines are not a whole run')
  return claims
}
