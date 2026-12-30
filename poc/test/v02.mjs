// 0.2 cases: signed approvals (C16), budgets shared down a chain (C17), revocation (C18), handle rotation and
// expiry (C19), one grant per agent (C20).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { setup, req, refused, truthy } from './helpers.mjs'
import { issue, derive } from '../grant.mjs'
import { prove } from '../dpop.mjs'
import { newKey, peekJWS, signJWS } from '../jose.mjs'
import { signApproval } from '../approve.mjs'
import { verify } from '../receipts.mjs'
import { serve } from '../server.mjs'

const GH = { identifier: 'GITHUB_TOKEN', locations: ['https://api.github.com'], actions: ['GET'], paths: ['/repos/kegolk/'] }

function remote(gate, { chain, key, h, path = '/repos/kegolk/hushporter' }) {
  const url = `https://gate.example/api.github.com${path}`
  return gate.decide(req({ path, headers: [['Authorization', `Bearer ${h}`]], remote: { grant: chain, url, proof: prove({ key, method: 'GET', url, chain }) } }))
}

test('C16 with device keys set, only a fresh approval signed by one of them, for this digest and swap point, counts', async () => {
  const device = newKey(), stranger = newKey()
  let sign = c => ({ jws: signApproval({ key: device, audience: 'https://gate.example', digest: c.digest }) })
  const { gate, handle } = setup({ approver: async c => sign(c), keys: [{ name: 'K', value: 'a-long-test-value-6', locations: ['https://api.example.com'], approval: 'each' }] })
  gate.approverKeys = [device.jwk]
  const go = () => gate.decide(req({ host: 'api.example.com', headers: [['Authorization', `Bearer ${handle('K')}`]] }))
  assert.ok((await go()).forward)
  const line = readFileSync(gate.receipts.path, 'utf8').trim().split('\n').map(JSON.parse).at(-1)
  assert.equal(peekJWS(line.approval).header.typ, 'sti-approval+jwt', 'the receipt carries the signed approval, checkable later')

  const cases = [
    c => ({ decision: 'allow', digest: c.digest }),                                                              // unsigned
    c => ({ jws: signApproval({ key: stranger, audience: 'https://gate.example', digest: c.digest }) }),         // wrong device
    c => ({ jws: signApproval({ key: device, audience: 'https://other.example', digest: c.digest }) }),          // other swap point
    c => ({ jws: signApproval({ key: device, audience: 'https://gate.example', digest: 'f'.repeat(64) }) }),     // other request
    c => ({ jws: signApproval({ key: device, audience: 'https://gate.example', digest: c.digest, now: Date.now() / 1000 - 600 }) }), // stale
    c => ({ jws: signApproval({ key: device, audience: 'https://gate.example', digest: c.digest, decision: 'deny' }), decision: 'allow' }), // unsigned field lies
  ]
  for (const s of cases) { sign = s; refused(await go(), 'approval-denied') }
  let saved
  sign = c => { saved = signApproval({ key: device, audience: 'https://gate.example', digest: c.digest }); return { jws: saved } }
  assert.ok((await go()).forward)
  sign = () => ({ jws: saved })
  refused(await go(), 'approval-denied')   // the same signed approval, replayed
})

test('C17 children share their parents\' budget: two sub-agents cannot spend more than the parent quota', async () => {
  const { gate, custodian, handle } = setup()
  const cloud = newKey(), s1 = newKey(), s2 = newKey()
  const root = issue({ custodian, audience: gate.audience, holder: cloud.jwk, agent: 'cloud', details: [{ ...GH, limits: { quota: 3 } }] })
  const c1 = derive({ chain: root, holderKey: cloud.privateKey, child: s1.jwk, agent: 'sub-1', details: [{ ...GH, limits: { quota: 3 } }] })
  const c2 = derive({ chain: root, holderKey: cloud.privateKey, child: s2.jwk, agent: 'sub-2', details: [{ ...GH, limits: { quota: 3 } }] })
  const h = handle('GITHUB_TOKEN')
  const results = []
  for (const [chain, key] of [[c1, s1], [c2, s2], [c1, s1], [c2, s2], [c1, s1]]) results.push(!!(await remote(gate, { chain, key, h })).forward)
  assert.deepEqual(results, [true, true, true, false, false])
})

test('C18 revoking a link stops it and everything derived from it, at once', async () => {
  const { gate, custodian, handle } = setup()
  const cloud = newKey(), sub = newKey()
  const root = issue({ custodian, audience: gate.audience, holder: cloud.jwk, agent: 'cloud', details: [GH] })
  const child = derive({ chain: root, holderKey: cloud.privateKey, child: sub.jwk, agent: 'sub', details: [GH] })
  const h = handle('GITHUB_TOKEN')
  assert.ok((await remote(gate, { chain: child, key: sub, h })).forward)
  gate.revoke(peekJWS(root).claims.jti)
  refused(await remote(gate, { chain: child, key: sub, h }), 'consumer-proof')
  refused(await remote(gate, { chain: root, key: cloud, h }), 'consumer-proof')
})

test('C49 a statement is on the disk before it counts, on a local swap point too: one that cannot be written is not taken, and can be sent again', async () => {
  const { gate, custodian, handle } = setup()
  const server = await serve(gate, { dial: () => 'http://127.0.0.1:9' })
  try {
    const send = async jws => { const r = await fetch(`http://127.0.0.1:${server.address().port}/.well-known/stand-in/statements`, { method: 'POST', body: jws }); return { status: r.status, code: r.headers.get('sti-refusal'), type: (await r.json()).type } }
    const holder = newKey(), chain = issue({ custodian, audience: gate.audience, holder: holder.jwk, agent: 'cloud', details: [GH] })
    const go = () => remote(gate, { chain, key: holder, h: handle('GITHUB_TOKEN') })
    const jws = signJWS({ typ: 'sti-revocation+jwt' }, { iss: custodian.id, aud: gate.audience, iat: Math.floor(Date.now() / 1000), seq: 1, revoked: [peekJWS(chain).claims.jti] }, custodian.privateKey)
    assert.ok((await go()).forward)
    const synced = gate.receipts._fsync, before = readFileSync(gate.receipts.path, 'utf8')
    gate.receipts._fsync = () => { throw new Error('EIO, a planted disk error') }
    assert.deepEqual(await send(jws), { status: 503, code: 'audit-failed', type: 'tag:ivanm.dev,2026-03:stand-in:refusal:audit-failed' })
    assert.equal(readFileSync(gate.receipts.path, 'utf8'), before, 'the line that did not reach the disk was left in the log')
    assert.ok((await go()).forward, 'a revocation that was not written down counted')
    gate.receipts._fsync = synced
    assert.equal((await send(jws)).status, 200, 'the same statement was refused when the disk was back')
    refused(await go(), 'consumer-proof')
    assert.deepEqual(await send(jws), { status: 400, code: 'bad-statement', type: 'tag:ivanm.dev,2026-03:stand-in:refusal:bad-statement' })
  } finally { server.close() }
})

test('C19 a rotated handle stops at once; an expired handle is refused until the manifest is read again', async () => {
  let t = new Date('2026-10-28T12:00:00Z')
  const { gate } = setup({ clock: () => t, keys: [{ name: 'K', value: 'a-long-test-value-7', locations: ['https://api.example.com'] }] })
  gate.handleTTL = 600
  const first = gate.rotate('K')
  const go = h => gate.decide(req({ host: 'api.example.com', headers: [['Authorization', `Bearer ${h}`]] }))
  assert.ok((await go(first)).forward)
  assert.ok(gate.manifest().keys[0].handle_exp > 0)
  const second = gate.rotate('K')
  refused(await go(first), 'unknown-handle')
  t = new Date(t.getTime() + 601_000)
  refused(await go(second), 'expired')
  assert.ok((await go(gate.rotate('K'))).forward)
})

test('C20 a grant names its agent; the receipt and the approval card say which agent spent the key', async () => {
  const cards = []
  const { gate, custodian, handle } = setup({ approver: async c => { cards.push(c); return { decision: 'allow', digest: c.digest } } })
  const cloud = newKey()
  const root = issue({ custodian, audience: gate.audience, holder: cloud.jwk, agent: 'ci-runner-7', details: [{ ...GH, approval: 'each' }] })
  assert.ok((await remote(gate, { chain: root, key: cloud, h: handle('GITHUB_TOKEN') })).forward)
  assert.match(cards[0].consumer, /^grant:ci-runner-7:/)
  const text = readFileSync(gate.receipts.path, 'utf8')
  assert.equal(verify(text), -1)
  truthy(text.includes('grant:ci-runner-7:'), 'the receipt names the agent')
  assert.throws(() => issue({ custodian, audience: gate.audience, holder: cloud.jwk, details: [GH] }), /names the agent/)
})
