// The reference's answer for one piece of the swap point, one JSON line in, one out, so another implementation's
// fuzz tests can check themselves against it (impl-go/swappoint/fuzz_test.go). Bytes travel as base64 and are read as the
// reference reads a request or a body on the wire: one character per byte.
//
//   {"op":"denied","path":B64,"deny":[...]}        true or false
//   {"op":"handles","text":B64}                     [[start, end, valid], ...]
//   {"op":"cut","body":B64,"fields":[...],"chunks":[n, ...]}   {"out":B64,"found":bool}
//   {"op":"scrub","values":[STRING...],"body":B64,"chunks":[n, ...]}   {"out":B64,"found":[value,credential]}, out null
//                                                   when it is cut; with no "chunks", the text as a header value
//   {"op":"canonical","target":B64}                 true or false
//   {"op":"tokenurl","url":STRING}                  true or false
//   {"op":"tokenof","kind":K,"text":B64,"now":SECONDS}   {"token","life","refresh"} or null (text that is not UTF-8 is no answer)
//   {"op":"listed","name":PROGRAM,"args":[...]}    true when the run binding refuses those arguments (7.8)
//   {"op":"basic","value":B64}                      what a Basic header value decodes to (B64), or null (7.4 step 3)
//   {"op":"gunzip","codings":[B64...],"body":B64,"max":N}   the body as it decompresses (B64), or null
//   {"op":"override","type":STRING|null,"query":B64,"body":B64}   true when step 7 of 7.4 reads a method override in it
import { createInterface } from 'node:readline'
import { isUtf8 } from 'node:buffer'
import { denied } from '../poc/grant.mjs'
import { HANDLE, checksum } from '../poc/handle.mjs'
import { FieldCut, Scrubber, StreamScrub, WITHHELD, WITHHELD_KEY } from '../poc/scrub.mjs'
import { canonicalTarget } from '../poc/sigv4.mjs'
import { tokenURLOK, tokenOf } from '../poc/mint.mjs'
import { listedRefusal } from '../poc/runner.mjs'
import { basicCredential, gunzipped, overridesMethod } from '../poc/gate.mjs'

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
  scrub: q => {
    const body = str(q.body), s = new Scrubber(q.values.map((value, i) => ({ name: 'K' + i, value }))).forBytes(), st = new StreamScrub(s)
    let out = '', at = 0, seen = {}
    if (!q.chunks) {
      out = s.scrub(body, seen)
      if (out === WITHHELD || out === WITHHELD_KEY) out = null
    } else {
      seen = st.seen
      try {
        for (const n of q.chunks) { out += st.push(body.slice(at, at + n)); at += n }
        out += st.push(body.slice(at)) + st.end()
      } catch (e) { if (!seen.withheld) throw e; out = null }
    }
    return { out: out === null ? null : Buffer.from(out, 'latin1').toString('base64'), found: [!!seen.value, !!seen.credential] }
  },
  canonical: q => canonicalTarget(str(q.target)),
  basic: q => { const c = basicCredential(str(q.value)); return c === null ? null : Buffer.from(c, 'latin1').toString('base64') },
  gunzip: q => { const b = gunzipped(q.codings.map(c => ['Content-Encoding', str(c)]), Buffer.from(q.body, 'base64'), q.max); return b === null ? null : b.toString('base64') },
  override: q => overridesMethod(q.type === null ? [] : [['Content-Type', q.type]], '/x' + (q.query ? '?' + str(q.query) : ''), Buffer.from(q.body, 'base64')),
  tokenurl: q => tokenURLOK(q.url),
  listed: q => listedRefusal(q.name, q.args, '/nonexistent') !== null,
  tokenof: q => {
    let json = null
    const b = Buffer.from(q.text, 'base64')
    try { if (isUtf8(b)) json = JSON.parse(b.toString('utf8')) } catch { /* not JSON */ }
    return tokenOf({ kind: q.kind }, json, q.now)
  },
}
createInterface({ input: process.stdin }).on('line', l => {
  let r
  try { const q = JSON.parse(l); r = { ok: ops[q.op](q) } } catch (e) { r = { error: String(e?.message ?? e) } }
  process.stdout.write(JSON.stringify(r) + '\n')
})
