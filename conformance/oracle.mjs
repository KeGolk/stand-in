// The reference's answer for one piece of the swap point, one JSON line in, one out, so another implementation's
// fuzz tests can check themselves against it (impl-go/fuzz_test.go). Bytes travel as base64 and are read as the
// reference reads a request or a body on the wire: one character per byte.
//
//   {"op":"denied","path":B64,"deny":[...]}        true or false
//   {"op":"handles","text":B64}                     [[start, end, valid], ...]
//   {"op":"cut","body":B64,"fields":[...],"chunks":[n, ...]}   {"out":B64,"found":bool}
//   {"op":"canonical","target":B64}                 true or false
import { createInterface } from 'node:readline'
import { denied } from '../poc/grant.mjs'
import { HANDLE, checksum } from '../poc/handle.mjs'
import { FieldCut } from '../poc/scrub.mjs'
import { canonicalTarget } from '../poc/sigv4.mjs'

const str = b => Buffer.from(b, 'base64').toString('latin1')
const ops = {
  denied: q => denied(str(q.path), q.deny),
  handles: q => [...str(q.text).matchAll(HANDLE)].map(m => [m.index, m.index + m[0].length, checksum(m[1], m[2]) === m[3]]),
  cut: q => {
    const body = str(q.body), f = new FieldCut(q.fields)
    let out = '', at = 0
    for (const n of q.chunks ?? []) { out += f.push(body.slice(at, at + n)); at += n }
    out += f.push(body.slice(at)) + f.end()
    return { out: Buffer.from(out, 'latin1').toString('base64'), found: !!f.seen.credential }
  },
  canonical: q => canonicalTarget(str(q.target)),
}
createInterface({ input: process.stdin }).on('line', l => {
  let r
  try { const q = JSON.parse(l); r = { ok: ops[q.op](q) } } catch (e) { r = { error: String(e?.message ?? e) } }
  process.stdout.write(JSON.stringify(r) + '\n')
})
