// Conformance cases C1 to C13 (Stand-in section 11), local consumer. Remote consumers are in grant.mjs.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { setup, req, refused, header, truthy } from './helpers.mjs'
import { verify } from '../receipts.mjs'
import { mint } from '../handle.mjs'

test('C1 the secret goes only into the bound site, for the bound origin', async () => {
  const { gate, values, handle } = setup()
  const d = await gate.decide(req({ headers: [['Authorization', `Bearer ${handle('GITHUB_TOKEN')}`], ['Accept', 'application/json']] }))
  assert.equal(d.forward.url, 'https://api.github.com/user')
  truthy(header(d, 'authorization') === `Bearer ${values.GITHUB_TOKEN}`, 'the value was not attached in the site')
  assert.equal(header(d, 'accept'), 'application/json')
})

test('C2 a host no key is bound to is refused', async () => {
  const { gate, handle } = setup()
  refused(await gate.decide(req({ host: 'evil.example', headers: [['Authorization', `Bearer ${handle('GITHUB_TOKEN')}`]] })), 'host-not-bound')
})

test('C3 host names are normalised before matching; odd forms are refused', async () => {
  const { gate, values, handle } = setup()
  const auth = [['Authorization', `Bearer ${handle('GITHUB_TOKEN')}`]]
  const d = await gate.decide(req({ host: 'API.GitHub.COM.', headers: auth }))
  truthy(header(d, 'authorization') === `Bearer ${values.GITHUB_TOKEN}`, 'normalised host did not match')
  for (const host of ['api.github.com@evil.example', 'api.github.com%2eevil', 'evil.example\\api.github.com', 'аpi.github.com', '.api.github.com', 'api..github.com']) {
    refused(await gate.decide(req({ host, headers: auth })), 'bad-host')
  }
})

test('C4 a handle outside its site is refused: body, URL, query, another header, two handles, other shape', async () => {
  const { gate, handle } = setup()
  const h = handle('GITHUB_TOKEN')
  refused(await gate.decide(req({ method: 'POST', path: '/repos/x/issues', body: Buffer.from(`{"body":"${h}"}`), headers: [['Authorization', `Bearer ${h}`]] })), 'handle-outside-site')
  refused(await gate.decide(req({ path: `/repos/${h}` })), 'handle-outside-site')
  refused(await gate.decide(req({ path: `/user?token=${h}` })), 'handle-outside-site')
  refused(await gate.decide(req({ headers: [['X-Debug', h]] })), 'handle-outside-site')
  refused(await gate.decide(req({ headers: [['Authorization', `Bearer ${h}`], ['X-Other', handle('OPENAI_API_KEY')]] })), 'one-handle')
  refused(await gate.decide(req({ headers: [['Authorization', `token ${h}`]] })), 'site-shape')
  refused(await gate.decide(req({ headers: [['Authorization', `Bearer ${mint('GITHUB_TOKEN')}`]] })), 'unknown-handle')
})

test('C5 a handle for one key sent to another key\'s host is refused', async () => {
  const { gate, handle } = setup()
  refused(await gate.decide(req({ host: 'api.openai.com', path: '/v1/models', headers: [['Authorization', `Bearer ${handle('GITHUB_TOKEN')}`]] })), 'not-bound-here')
})

test('C6 method and path scopes hold against dot segments, encoded dots and method overrides', async () => {
  const { gate, handle } = setup()
  const auth = [['Authorization', `Bearer ${handle('GITHUB_TOKEN')}`]]
  refused(await gate.decide(req({ method: 'DELETE', path: '/repos/x', headers: auth })), 'out-of-scope')
  refused(await gate.decide(req({ path: '/orgs/x', headers: auth })), 'out-of-scope')
  for (const path of ['/repos/../orgs/x', '/repos/%2e%2e/orgs', '/repos//x', '/repos/%2Forgs']) refused(await gate.decide(req({ path, headers: auth })), 'path-not-plain')
  refused(await gate.decide(req({ method: 'POST', path: '/repos/x', headers: [...auth, ['X-HTTP-Method-Override', 'DELETE']] })), 'method-override')
  refused(await gate.decide(req({ method: 'POST', path: '/repos/x?_method=DELETE', headers: auth })), 'method-override')
})

test('C7 rate and quota limits answer 429', async () => {
  const keys = v => [{ name: 'K', value: v, locations: ['https://api.example.com'], limits: { per_minute: 2, quota: 3 } }]
  const { gate } = setup({ keys: keys('a-long-test-value-1') })
  const r = () => gate.decide(req({ host: 'api.example.com', headers: [['Authorization', `Bearer ${gate.manifest().keys[0].handle}`]] }))
  assert.ok((await r()).forward); assert.ok((await r()).forward)
  const third = await r()
  refused(third, 'rate-limited'); assert.equal(third.refuse.status, 429)
})

test('C8 an expired key is refused; hours outside the window are refused', async () => {
  const past = Math.floor(Date.now() / 1000) - 10
  const { gate } = setup({ keys: [{ name: 'K', value: 'a-long-test-value-2', locations: ['https://api.example.com'], exp: past }] })
  refused(await gate.decide(req({ host: 'api.example.com', headers: [['Authorization', `Bearer ${gate.manifest().keys[0].handle}`]] })), 'expired')
  const noon = () => new Date(2026, 9, 28, 12)
  const g2 = setup({ clock: noon, keys: [{ name: 'K', value: 'a-long-test-value-3', locations: ['https://api.example.com'], limits: { hours: '22-06' } }] }).gate
  refused(await g2.decide(req({ host: 'api.example.com', headers: [['Authorization', `Bearer ${g2.manifest().keys[0].handle}`]] })), 'outside-hours')
})

test('C11 approval is bound to the request digest; a write is approved once; denial is final', async () => {
  const cards = []
  let answer = c => ({ decision: 'allow', digest: c.digest })
  const { gate, handle } = setup({
    approver: async c => { cards.push(c); return answer(c) },
    keys: [{ name: 'K', value: 'a-long-test-value-4', locations: ['https://api.example.com'], approval: 'writes' }],
  })
  const h = handle('K')
  const post = body => gate.decide(req({ method: 'POST', host: 'api.example.com', path: '/v1/x', body: Buffer.from(body), reason: 'agent wants\nthis', headers: [['Authorization', `Bearer ${h}`]] }))
  assert.ok((await gate.decide(req({ host: 'api.example.com', headers: [['Authorization', `Bearer ${h}`]] }))).forward, 'reads need no approval under "writes"')
  assert.ok((await post('{"a":1}')).forward)
  assert.equal(cards.length, 1)
  assert.equal(cards[0].agent_says, 'agent wants this', 'control characters are gone from the card')
  assert.ok((await post('{"a":1}')).forward)
  assert.equal(cards.length, 2, 'a write is approved once, never remembered')
  answer = c => ({ decision: 'allow', digest: 'f'.repeat(64) })
  refused(await post('{"a":2}'), 'approval-denied')
  answer = () => ({ decision: 'deny' })
  refused(await post('{"a":3}'), 'approval-denied')
  answer = () => ({ decision: 'later' })
  refused(await post('{"a":4}'), 'approval-timeout')
})

test('C11 a remembered read covers that method and path only, and runs out', async () => {
  let asked = 0
  const { gate, handle } = setup({
    approver: async c => { asked++; return { decision: 'allow', digest: c.digest, remember: 600, uses: 2 } },
    keys: [{ name: 'K', value: 'a-long-test-value-5', locations: ['https://api.example.com'], approval: 'each' }],
  })
  const get = path => gate.decide(req({ host: 'api.example.com', path, headers: [['Authorization', `Bearer ${handle('K')}`]] }))
  await get('/a'); await get('/a'); assert.equal(asked, 1)
  await get('/a'); assert.equal(asked, 2, 'two uses, then ask again')
  await get('/b'); assert.equal(asked, 3, 'another path asks')
})

test('C12 receipts are chained, value-free, written for refusals too, and an edit breaks the chain', async () => {
  const { gate, values, handle } = setup()
  await gate.decide(req({ headers: [['Authorization', `Bearer ${handle('GITHUB_TOKEN')}`]] }))
  await gate.decide(req({ host: 'evil.example' }))
  const text = readFileSync(gate.receipts.path, 'utf8')
  assert.equal(verify(text), -1)
  truthy(!Object.values(values).some(v => text.includes(v)), 'a value reached the receipts')
  const lines = text.trim().split('\n').map(JSON.parse)
  assert.deepEqual(lines.map(l => l.decision), ['forward', 'refuse'])
  assert.equal(verify(text.replace('"forward"', '"refuse"')), 1)
})

test('C12 when the receipt cannot be written, nothing is sent', async () => {
  const { gate, handle } = setup()
  gate.receipts.write = () => { throw new Error('disk full') }
  refused(await gate.decide(req({ headers: [['Authorization', `Bearer ${handle('GITHUB_TOKEN')}`]] })), 'audit-failed')
})

test('C13 the manifest never holds a value', () => {
  const { gate, values } = setup()
  const m = JSON.stringify(gate.manifest())
  truthy(!Object.values(values).some(v => m.includes(v)), 'a value reached the manifest')
  assert.equal(gate.manifest().keys[0].exposure, 'E0')
})

test('keys without locations, short values or a template without {secret} are refused at load', () => {
  assert.throws(() => setup({ keys: [{ name: 'K', value: 'a-long-test-value', locations: [] }] }))
  assert.throws(() => setup({ keys: [{ name: 'K', value: 'short', locations: ['https://a.example'] }] }))
  assert.throws(() => setup({ keys: [{ name: 'K', value: 'a-long-test-value', locations: ['http://a.example'] }] }))
  assert.throws(() => setup({ keys: [{ name: 'K', value: 'a-long-test-value', locations: ['https://a.example'], site: { template: 'Bearer' } }] }))
})

test('C4 a site with a vendor prefix takes prefix plus handle, and swaps the whole of it', async () => {
  const { gate, values, handle } = setup({ keys: [{ name: 'K', value: 'sk-proj-a-long-test-value', locations: ['https://api.example.com'], site: { prefix: 'sk-proj-' } }] })
  const d = await gate.decide(req({ host: 'api.example.com', headers: [['Authorization', `Bearer sk-proj-${handle('K')}`]] }))
  truthy(header(d, 'authorization') === 'Bearer sk-proj-a-long-test-value', 'prefixed handle not swapped whole')
  refused(await gate.decide(req({ host: 'api.example.com', headers: [['Authorization', `Bearer ${handle('K')}`]] })), 'site-shape')
  assert.ok(values)
})
