// Use handles (Stand-in section 5.1). A handle stands where the secret would stand in a request. It is not a secret: it
// may sit in transcripts, logs and cloud sessions, and it only means something to the swap point that issued it.
import { randomBytes, createHash } from 'node:crypto'

const B62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
const NAME = /^[A-Z][A-Z0-9_]{0,63}$/

// One pattern for swap points and secret scanners alike. The lookarounds stop a match inside a longer word, but a
// vendor prefix that ends in `_` or `-` (`ghp_`, `sk-proj-`) may stand right before a handle (section 5.2).
export const HANDLE = /(?<![A-Za-z0-9])sti1_([A-Z][A-Z0-9_]{0,63})_([A-Za-z0-9]{24})([A-Za-z0-9]{6})(?![A-Za-z0-9])/g

function random62(n) {
  let out = ''
  while (out.length < n) {
    // 248 = 4 * 62: drop bytes above it so every character is equally likely.
    for (const b of randomBytes(n * 2)) if (b < 248 && out.length < n) out += B62[b % 62]
  }
  return out
}

// Six base62 characters (about 35 bits) over the rest, so a scanner can tell a real handle from a look-alike.
export function checksum(name, rand) {
  let x = createHash('sha256').update(`sti1_${name}_${rand}`).digest().readBigUInt64BE(0) % 62n ** 6n
  let s = ''
  for (let i = 0; i < 6; i++) { s = B62[Number(x % 62n)] + s; x /= 62n }
  return s
}

export function mint(name) {
  if (!NAME.test(name)) throw new Error('a key name is A-Z, 0-9 and _, starting with a letter, at most 64 characters')
  const rand = random62(24)
  return `sti1_${name}_${rand}${checksum(name, rand)}`
}

// Every well-formed handle in `text`, with `valid` false when the checksum does not match.
export function find(text) {
  return [...String(text).matchAll(HANDLE)].map(m => ({ handle: m[0], name: m[1], valid: checksum(m[1], m[2]) === m[3] }))
}
