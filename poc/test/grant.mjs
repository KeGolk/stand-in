// Conformance case C10 (Stand-in section 11): remote consumers with grant chains and DPoP proofs.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { setup, req, refused, header, truthy } from './helpers.mjs'
import { issue, derive, verifyChain } from '../grant.mjs'
import { prove } from '../dpop.mjs'
import { newKey } from '../jose.mjs'

const GH = { identifier: 'GITHUB_TOKEN', locations: ['https://api.github.com'], actions: ['GET'], paths: ['/repos/kegolk/'] }

function remoteCall(gate, { chain, key, method = 'GET', path = '/repos/kegolk/hushporter', h, proofURL, proof }) {
  const url = `https://gate.example/api.github.com${path}`
  return gate.decide(req({
    method, path, headers: [['Authorization', `Bearer ${h}`], ['STI-Grant', chain]],
    remote: { grant: chain, url, proof: proof ?? prove({ key, method, url: proofURL ?? url, chain }) },
  }))
}

function world() {
  const s = setup()
  const cloud = newKey()
  const chain = issue({ custodian: s.custodian, audience: 'https://gate.example', holder: cloud.jwk, agent: 'cloud-session', details: [GH] })
  return { ...s, cloud, chain, h: s.handle('GITHUB_TOKEN') }
}

test('C10 a valid grant and proof from the holder go through, narrowed by the grant', async () => {
  const { gate, values, cloud, chain, h } = world()
  const d = await remoteCall(gate, { chain, key: cloud, h })
  truthy(header(d, 'authorization') === `Bearer ${values.GITHUB_TOKEN}`, 'value not attached for a valid remote call')
  truthy(!header(d, 'sti-grant'), 'the grant must not travel upstream')
  refused(await remoteCall(gate, { chain, key: cloud, h, path: '/user' }), 'out-of-grant')
  refused(await remoteCall(gate, { chain, key: cloud, h, method: 'POST', path: '/repos/kegolk/x' }), 'out-of-grant')
})

test('C10 no proof, a replayed proof, another key, another URL or another grant: all refused', async () => {
  const { gate, cloud, chain, h, custodian } = world()
  refused(await remoteCall(gate, { chain, key: cloud, h, proof: '' }), 'consumer-proof')
  const url = 'https://gate.example/api.github.com/repos/kegolk/hushporter'
  const once = prove({ key: cloud, method: 'GET', url, chain })
  assert.ok((await remoteCall(gate, { chain, key: cloud, h, proof: once })).forward)
  refused(await remoteCall(gate, { chain, key: cloud, h, proof: once }), 'consumer-proof')
  refused(await remoteCall(gate, { chain, key: newKey(), h }), 'consumer-proof')
  // The suffix rule Hushporter's relay used would accept this one: a proof for /hushporter on /x/hushporter.
  refused(await remoteCall(gate, { chain, key: cloud, h, path: '/repos/kegolk/x/hushporter', proofURL: 'https://gate.example/hushporter' }), 'consumer-proof')
  const other = issue({ custodian, audience: 'https://gate.example', holder: cloud.jwk, agent: 'cloud-session', details: [GH] })
  refused(await remoteCall(gate, { chain, key: cloud, h, proof: prove({ key: cloud, method: 'GET', url, chain: other }) }), 'consumer-proof')
})

test('C10 a grant from another custodian, for another swap point, or expired is refused', async () => {
  const { gate, cloud, h } = world()
  const stranger = { id: 'https://custodian.example', ...newKey() }
  const forged = issue({ custodian: stranger, audience: 'https://gate.example', holder: cloud.jwk, agent: 'cloud-session', details: [GH] })
  refused(await remoteCall(gate, { chain: forged, key: cloud, h }), 'consumer-proof')
  const s2 = setup()
  const elsewhere = issue({ custodian: s2.custodian, audience: 'https://other-gate.example', holder: cloud.jwk, agent: 'cloud-session', details: [GH] })
  refused(await remoteCall(s2.gate, { chain: elsewhere, key: cloud, h: s2.handle('GITHUB_TOKEN') }), 'consumer-proof')
  const old = issue({ custodian: s2.custodian, audience: 'https://gate.example', holder: cloud.jwk, agent: 'cloud-session', details: [GH], now: Date.now() / 1000 - 7200 })
  refused(await remoteCall(s2.gate, { chain: old, key: cloud, h: s2.handle('GITHUB_TOKEN') }), 'consumer-proof')
})

test('C10 a holder narrows offline for a sub-agent; the sub-agent cannot widen or outlive it', async () => {
  const { gate, cloud, chain, h, values } = world()
  const sub = newKey()
  const narrow = derive({ chain, holderKey: cloud.privateKey, child: sub.jwk, agent: 'sub-agent', details: [{ ...GH, paths: ['/repos/kegolk/hushporter'], limits: { quota: 1 } }] })
  const d = await remoteCall(gate, { chain: narrow, key: sub, h })
  truthy(header(d, 'authorization') === `Bearer ${values.GITHUB_TOKEN}`, 'narrowed grant did not work')
  refused(await remoteCall(gate, { chain: narrow, key: sub, h }), 'quota')
  refused(await remoteCall(gate, { chain: narrow, key: cloud, h }), 'consumer-proof')

  const wider = [
    { ...GH, actions: ['GET', 'DELETE'] }, { ...GH, paths: ['/'] }, { ...GH, paths: [] }, { ...GH, locations: ['https://api.github.com', 'https://evil.example'] },
    { ...GH, identifier: 'OPENAI_API_KEY' },
  ]
  for (const w of wider) {
    const c = derive({ chain, holderKey: cloud.privateKey, child: sub.jwk, agent: 'sub-agent', details: [w] })
    assert.throws(() => verifyChain(c, { anchor: gate.anchor, audience: gate.audience }), /wider/)
  }
  const bad = derive({ chain, holderKey: sub.privateKey, child: sub.jwk, agent: 'sub-agent', details: [GH] })
  assert.throws(() => verifyChain(bad, { anchor: gate.anchor, audience: gate.audience }), /bad signature/)
  assert.throws(() => derive({ chain, holderKey: cloud.privateKey, child: sub.jwk, agent: 'sub-agent', details: [{ ...GH, extra: 'x' }] }), /unknown member/)
})

test('C10 depth is capped and a child never outlives its parent', () => {
  const { gate, custodian } = world()
  const a = newKey(), b = newKey(), c = newKey(), d = newKey()
  const root = issue({ custodian, audience: gate.audience, holder: a.jwk, agent: 'a', details: [GH], ttl: 600, maxDepth: 2 })
  const one = derive({ chain: root, holderKey: a.privateKey, child: b.jwk, agent: 'b', details: [GH], ttl: 99999 })
  const leaf = verifyChain(one, { anchor: gate.anchor, audience: gate.audience })
  assert.ok(leaf.exp <= JSON.parse(Buffer.from(root.split('.')[1], 'base64url')).exp)
  const two = derive({ chain: one, holderKey: b.privateKey, child: c.jwk, agent: 'c', details: [GH] })
  verifyChain(two, { anchor: gate.anchor, audience: gate.audience })
  const three = derive({ chain: two, holderKey: c.privateKey, child: d.jwk, agent: 'd', details: [GH] })
  assert.throws(() => verifyChain(three, { anchor: gate.anchor, audience: gate.audience }), /depth/)
})
