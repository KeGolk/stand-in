// Regression cases for the third round (2026-10-29): `deny_paths`, path scopes a key may never use, and
// `withhold_fields`, JSON fields whose values are cut from that key's responses (sections 5.3 and 7.5). Each failed
// against commit 68156a7. Values are random and never go into an assertion message.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { setup, req, refused, plant, truthy } from './helpers.mjs'
import { issue, derive, verifyChain, detail, narrower } from '../grant.mjs'
import { prove } from '../dpop.mjs'
import { newKey } from '../jose.mjs'
import { serve } from '../server.mjs'
import { Scrubber, StreamScrub, FieldCut, cutFields } from '../scrub.mjs'

const CF = () => ({ name: 'CF_PARENT', value: plant(), locations: ['https://api.cloudflare.com'], deny_paths: ['/client/v4/user/tokens', '/client/v4/accounts/*/tokens'], withhold_fields: ['value', 'secret'] })
const auth = h => [['Authorization', `Bearer ${h}`]]
const cf = (gate, handle, path, method = 'GET') => gate.decide(req({ method, host: 'api.cloudflare.com', path, headers: auth(handle('CF_PARENT')) }))

test('P1 a path under a deny path is refused, the rest of the key still works', async () => {
  const { gate, handle } = setup({ keys: [CF()] })
  refused(await cf(gate, handle, '/client/v4/user/tokens'), 'out-of-scope')
  refused(await cf(gate, handle, '/client/v4/user/tokens/abc/value', 'PUT'), 'out-of-scope')
  refused(await cf(gate, handle, '/client/v4/accounts/0123abcd/tokens'), 'out-of-scope')
  refused(await cf(gate, handle, '/client/v4/accounts/0123abcd/tokens?page=2'), 'out-of-scope')
  assert.ok((await cf(gate, handle, '/client/v4/zones')).forward)
  assert.ok((await cf(gate, handle, '/client/v4/user/tokens-help')).forward, 'a deny path matches whole segments')
  assert.ok((await cf(gate, handle, '/client/v4/accounts/0123abcd/workers')).forward)
})

test('P1 a deny path cannot be got round by case, escapes, parameters or dot segments', async () => {
  const { gate, handle } = setup({ keys: [CF()] })
  for (const p of ['/client/v4/User/Tokens', '/client/v4/user/%74okens', '/client/v4/user/%54OKENS', '/client/v4/user/tokens;x=1', '/client/v4/user;a/tokens', '/client/v4/user/tokens/', '/client/v4/accounts/X/TOKENS']) {
    const d = await cf(gate, handle, p)
    assert.equal(d.refuse?.code, 'out-of-scope', `${p} went through`)
  }
  for (const p of ['/client/v4/user/./tokens', '/client/v4/user/x/../tokens', '/client/v4/user//tokens', '/client/v4/user/%2e%2e/user/tokens', '/client/v4/user/%252e']) {
    const d = await cf(gate, handle, p)
    assert.ok(d.refuse, `${p} went through`)
  }
  const bad = await cf(gate, handle, '/client/v4/user/%zz')
  assert.ok(bad.refuse, 'an undecodable escape went through a key with deny paths')
})

test('P1 deny_paths and withhold_fields are checked when the key is loaded', () => {
  for (const bad of [{ deny_paths: 'x' }, { deny_paths: ['tokens'] }, { deny_paths: ['/a/../b'] }, { deny_paths: ['/a%2fb'] }, { deny_paths: ['/a/t*'] }, { deny_paths: ['//a'] }, { deny_paths: Array(65).fill('/a') },
    { withhold_fields: 'value' }, { withhold_fields: [] }, { withhold_fields: ['a b'] }, { withhold_fields: ['x'.repeat(65)] }, { withhold_fields: [7] }, { withhold_fields: Array(65).fill('a') }]) {
    assert.throws(() => setup({ keys: [{ ...CF(), deny_paths: undefined, withhold_fields: undefined, ...bad }] }), undefined, JSON.stringify(bad).slice(0, 60))
  }
  // withhold_fields is the custodian's own rule for its key: a grant detail cannot carry it.
  assert.throws(() => detail({ identifier: 'K', locations: ['https://a.example'], withhold_fields: ['value'] }))
})

test('P1 the manifest shows deny_paths and withhold_fields, so an agent knows them', () => {
  const { gate } = setup({ keys: [CF()] })
  const k = gate.manifest().keys[0]
  assert.deepEqual(k.deny_paths, CF().deny_paths)
  assert.deepEqual(k.withhold_fields, CF().withhold_fields)
})

const DET = { type: 'secret_use', identifier: 'CF_PARENT', locations: ['https://api.cloudflare.com'] }
test('P2 a grant detail with deny_paths refuses those paths; a child may add deny paths, never drop one', async () => {
  const s = setup({ keys: [{ ...CF(), deny_paths: undefined }] })
  const cloud = newKey()
  const chain = issue({ custodian: s.custodian, audience: 'https://gate.example', holder: cloud.jwk, agent: 'cloud', details: [{ ...DET, deny_paths: ['/client/v4/user/tokens'] }] })
  const call = (c, k, path) => {
    const url = `https://gate.example/api.cloudflare.com${path}`
    return s.gate.decide(req({ host: 'api.cloudflare.com', path, headers: auth(s.handle('CF_PARENT')), remote: { grant: c, url, proof: prove({ key: k, method: 'GET', url, chain: c }) } }))
  }
  refused(await call(chain, cloud, '/client/v4/user/tokens'), 'out-of-grant')
  refused(await call(chain, cloud, '/client/v4/user/%54okens'), 'out-of-grant')
  assert.ok((await call(chain, cloud, '/client/v4/zones')).forward)

  const p = detail({ ...DET, deny_paths: ['/client/v4/user/tokens'] })
  assert.ok(narrower(p, detail({ ...DET, deny_paths: ['/client/v4/user/tokens', '/client/v4/zones'] })))
  assert.ok(narrower(p, detail({ ...DET, deny_paths: ['/client/v4/user'] })), 'a wider deny path is narrower')
  assert.ok(narrower(p, detail({ ...DET, deny_paths: ['/client/*/user'] })))
  assert.ok(!narrower(p, detail(DET)), 'dropping a deny path widens')
  assert.ok(!narrower(p, detail({ ...DET, deny_paths: ['/client/v4/user/tokens/x'] })), 'a deeper deny path widens')
  assert.ok(!narrower(detail({ ...DET, deny_paths: ['/a/*'] }), detail({ ...DET, deny_paths: ['/a/b'] })), 'a literal does not cover *')
  const child = newKey()
  const wider = derive({ chain, holderKey: cloud.privateKey, child: child.jwk, agent: 'sub', details: [DET] })
  assert.throws(() => verifyChain(wider, { anchor: { id: s.custodian.id, jwk: s.custodian.jwk }, audience: 'https://gate.example' }), /wider/)
})

const STR = n => randomBytes(n).toString('base64url')
test('P3 a withheld field is cut, buffered: plain, spaced, escaped names, nested, several', () => {
  const v = [STR(40), STR(40), STR(40), STR(40)]
  const body = `{"result":{"id":"t1","value":"${v[0]}","name":"ok"},"list":[{"secret" : "${v[1]}"},{"\\u0076alue":"${v[2]}"}],"Value":"${v[3]}","valued":"keep","x":"value"}`
  const seen = {}
  const out = cutFields(body, ['value', 'secret'], seen)
  truthy(!v.some(x => out.includes(x)), 'a field value came back')
  assert.ok(out.includes('"valued":"keep"') && out.includes('"x":"value"') && out.includes('"name":"ok"') && out.includes('"id":"t1"'))
  assert.equal(out.split('[credential]').length - 1, 4)
  assert.ok(seen.credential)
  assert.deepEqual(JSON.parse(out).result.value, '[credential]')
  const esc = `{"value":"${v[0]}\\"${v[1]}","next":"n"}`
  const o2 = cutFields(esc, ['value'])
  truthy(!o2.includes(v[0]) && !o2.includes(v[1]), 'an escaped quote ended the cut early')
  assert.equal(JSON.parse(o2).next, 'n')
  assert.equal(cutFields('{"value": 42, "a":"b"}', ['value']), '{"value": 42, "a":"b"}')
})

test('P3 a withheld field is cut from a stream at every split, and an unclosed one runs to the end', () => {
  const v = STR(60), body = `{"a":"${'q'.repeat(50)}","value" :  "${v}\\\\","b":"keep"}`
  const want = cutFields(body, ['value'])
  for (let cut = 1; cut < body.length; cut++) {
    const f = new FieldCut(['value'])
    const out = f.push(body.slice(0, cut)) + f.push(body.slice(cut)) + f.end()
    assert.equal(out, want, `split at ${cut}`)
  }
  const f = new FieldCut(['value'])
  let out = ''
  for (const c of `{"value":"${v}`) out += f.push(c)
  out += f.end()
  truthy(!out.includes(v.slice(0, 8)), 'an unclosed field value streamed out')
})

async function upstream(body, piece) {
  const up = createServer((q, s) => {
    q.resume()
    q.on('end', async () => {
      s.writeHead(200, { 'content-type': 'application/json' })
      const b = Buffer.from(body)
      for (let i = 0; i < b.length; i += piece) { s.write(b.subarray(i, i + piece)); await new Promise(r => setImmediate(r)) }
      s.end()
    })
  })
  await new Promise(r => up.listen(0, '127.0.0.1', r))
  return up
}

test('P3 through the swap point: the field is cut for that key only, and written down', async () => {
  const keys = [CF(), { name: 'OTHER', value: plant(), locations: ['https://api.other.example'] }]
  const { gate, handle } = setup({ keys })
  const v = STR(40), body = `{"result":{"id":"x","value":"${v}"}}`
  for (const piece of [1, 7, 4096]) {
    const up = await upstream(body, piece)
    const server = await serve(gate, { dial: () => `http://127.0.0.1:${up.address().port}` })
    try {
      const r = await fetch(`http://127.0.0.1:${server.address().port}/api.cloudflare.com/client/v4/user/tokens-x`, { headers: { authorization: `Bearer ${handle('CF_PARENT')}` } })
      const t = await r.text()
      truthy(!t.includes(v), `the field came back (pieces of ${piece})`)
      await new Promise(r => setTimeout(r, 30))
      const last = readFileSync(gate.receipts.path, 'utf8').trim().split('\n').map(l => JSON.parse(l)).at(-1)
      assert.deepEqual([last.decision, last.name, last.notices], ['notice', 'CF_PARENT', ['credential-withheld']])
      const o = await fetch(`http://127.0.0.1:${server.address().port}/api.other.example/x`, { headers: { authorization: `Bearer ${handle('OTHER')}` } })
      assert.equal(await o.text(), body, 'another key\'s response was changed')
    } finally { server.close(); up.close() }
  }
})

test('P3 the value scrub and the field cut together: a reflected value inside a withheld field', () => {
  const k = CF()
  const s = new Scrubber([k]).forBytes()
  const st = new StreamScrub(s), f = new FieldCut(k.withhold_fields)
  const body = `{"value":"${k.value}","echo":"${k.value}"}`
  let out = ''
  for (let i = 0; i < body.length; i += 5) out += f.push(st.push(body.slice(i, i + 5)))
  out += f.push(st.end()) + f.end()
  truthy(!out.includes(k.value), 'the value came back')
  assert.equal(JSON.parse(out).value, '[credential]')
  assert.equal(JSON.parse(out).echo, '[secret CF_PARENT]')
})
