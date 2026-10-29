// SigV4 sites (section 5.2, 1.1). The vectors in sigv4-vectors.json come from botocore 1.35.0 (an independent
// implementation) with a made-up key and a fixed time; the swap point must sign what it sends exactly as botocore
// would, for the headers both sign.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { setup, req, refused, truthy } from './helpers.mjs'
import { signV4, canonicalTarget } from '../sigv4.mjs'

const V = JSON.parse(readFileSync(new URL('./sigv4-vectors.json', import.meta.url), 'utf8'))
const parts = c => { const u = new URL(c.url); return { host: u.host, target: c.url.slice(`https://${u.host}`.length) } }
const signedBy = c => c.signed.Authorization.match(/SignedHeaders=([^,]+)/)[1].split(';')

test('S1 the signer gives botocore\'s signature for every vector', () => {
  for (const c of V.cases) {
    const { host, target } = parts(c)
    const headers = [...Object.entries(c.headers), ['X-Amz-Date', c.signed['X-Amz-Date']], ...(c.signed['X-Amz-Content-SHA256'] ? [['X-Amz-Content-SHA256', c.signed['X-Amz-Content-SHA256']]] : [])]
    const got = signV4({ method: c.method, host, target, headers, body: Buffer.from(c.body), accessKeyId: V.access_key_id, secret: V.test_secret, region: c.region, service: c.service, amzDate: V.when, sign: signedBy(c) })
    assert.equal(got, c.signed.Authorization, `${c.service} ${c.method}`)
    assert.ok(canonicalTarget(target))
  }
})

const key = c => ({ name: 'AWS_' + c.service.toUpperCase().replace(/-/g, '_'), value: V.test_secret, locations: [`https://${parts(c).host}`], site: { sigv4: { access_key_id: V.access_key_id, region: c.region, service: c.service } } })
const clock = () => new Date(Date.UTC(2026, 9, 29, 8, 30, 0))
const agentAuth = (h, c) => `AWS4-HMAC-SHA256 Credential=${h}/20261029/${c.region}/${c.service}/aws4_request, SignedHeaders=host;x-amz-date, Signature=${'0'.repeat(64)}`

test('S2 the swap point signs the request again with the real key, as botocore would', async () => {
  for (const c of V.cases.filter(c => !signedBy(c).includes('accept'))) {
    const k = key(c), { gate, handle } = setup({ keys: [k], clock })
    const { host, target } = parts(c)
    const headers = [...Object.entries(c.headers), ['Authorization', agentAuth(handle(k.name), c)], ['X-Amz-Date', '20200101T000000Z'], ...(c.service === 's3' ? [['X-Amz-Content-SHA256', 'UNSIGNED-PAYLOAD']] : [])]
    const d = await gate.decide(req({ method: c.method, host, path: target, headers, body: Buffer.from(c.body) }))
    assert.ok(d.forward, `${c.service}: ${d.refuse?.code}`)
    const got = Object.fromEntries(d.forward.headers.map(([h, v]) => [h.toLowerCase(), v]))
    assert.equal(got.authorization, c.signed.Authorization, `${c.service} ${c.method}`)
    assert.equal(got['x-amz-date'], V.when)
    truthy(!d.forward.headers.some(([, v]) => v.includes(V.test_secret)), 'the secret went into a header')
    truthy(!d.forward.headers.some(([, v]) => v.includes(handle(k.name))), 'the handle went upstream')
  }
})

test('S3 a SigV4 request in any other shape is refused', async () => {
  const c = V.cases[0], k = key(c), { gate, handle } = setup({ keys: [k], clock })
  const h = handle(k.name), { host } = parts(c)
  const go = (headers, path = '/my-bucket/x') => gate.decide(req({ host, path, headers }))
  refused(await go([['Authorization', agentAuth(h, { ...c, region: 'us-east-1' })]]), 'site-shape')
  refused(await go([['Authorization', agentAuth(h, { ...c, service: 'sqs' })]]), 'site-shape')
  refused(await go([['Authorization', `Bearer ${h}`]]), 'site-shape')
  refused(await go([['X-Token', h]]), 'handle-outside-site')
  refused(await go([['Authorization', agentAuth(h, c)], ['authorization', agentAuth(h, c)]]), 'one-handle')
  refused(await go([['Authorization', agentAuth(h, c)], ['X-Amz-Security-Token', 'x']]), 'site-shape')
  refused(await go([['Authorization', agentAuth(h, c)], ['X-Amz-Content-SHA256', 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD']]), 'encoded-body')
  for (const p of ['/my-bucket/a%2a', '/my-bucket/a*b', '/my-bucket/%7Euser', '/my-bucket/x?=1', '/my-bucket/x?a=%e2%82%ac', '/my-bucket/x/../y'])
    assert.ok((await go([['Authorization', agentAuth(h, c)]], p)).refuse, `${p} went through`)
  assert.ok((await go([['Authorization', agentAuth(h, c)]], '/my-bucket/x?a=%E2%82%AC&b=')).forward)
  assert.throws(() => setup({ keys: [{ ...k, site: { sigv4: { ...k.site.sigv4, extra: 1 } } }] }))
  assert.throws(() => setup({ keys: [{ ...k, site: { sigv4: k.site.sigv4, header: 'X' } }] }))
  assert.throws(() => setup({ keys: [{ ...k, site: { sigv4: { ...k.site.sigv4, region: 'EU' } } }] }))
})

test('S4 the manifest shows the region and service, never the access key id', () => {
  const c = V.cases[0], k = key(c), { gate } = setup({ keys: [k], clock })
  const m = JSON.stringify(gate.manifest())
  assert.ok(m.includes('"sigv4":{"region":"eu-central-1","service":"s3"}'))
  truthy(!m.includes(V.access_key_id) && !m.includes(V.test_secret), 'the manifest holds the access key id or the secret')
})
