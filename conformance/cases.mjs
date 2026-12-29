// The black-box conformance cases (Stand-in section 11). Each case talks to the IUT over HTTP only and judges by what
// the agent got back, what the upstream received, what the approver was shown, and the receipts file. Case ids match
// the spec. Failure messages never hold a value.
import { randomBytes, generateKeyPairSync, createPublicKey, createVerify, sign } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import { issue, derive } from '../poc/grant.mjs'
import { prove, requestHash } from '../poc/dpop.mjs'
import { newKey, signJWS, peekJWS, sha256u } from '../poc/jose.mjs'
import { signApproval } from '../poc/approve.mjs'
import { mint, find } from '../poc/handle.mjs'
import { verify, verifyExport } from '../poc/receipts.mjs'
import { signV4 } from '../poc/sigv4.mjs'
import { createHmac } from 'node:crypto'
import { HEARD, plant, sha, digestOf, raw, rawBody, leaks, longestRun, REFLECT_FORMS } from './harness.mjs'

export class Failed extends Error {}
const check = (cond, msg) => { if (!cond) throw new Failed(msg) }
// The lines of a receipt log after the first `from`, without notices about earlier requests. A notice follows once its
// answer has gone, a moment after the client has it, so this waits for `want` lines, two seconds at most.
const linesFrom = async (path, from, want) => {
  for (let i = 0; ; i++) {
    const all = readFileSync(path, 'utf8').trim().split('\n').slice(from).map(JSON.parse), first = all.find(l => l.decision !== 'notice')?.n
    const mine = all.filter(l => l.decision !== 'notice' || l.of >= first)
    if (mine.length >= want || i === 40) return mine
    await new Promise(r => setTimeout(r, 50))
  }
}
const HANDLE_RE = /^sti1_[A-Z][A-Z0-9_]{0,63}_[A-Za-z0-9]{30}$/

// The keys every instance A run uses. Values are planted fresh per run.
export function keysA() {
  return [
    { name: 'GITHUB_TOKEN', value: plant(), locations: ['https://api.github.com'], actions: ['GET', 'POST'], paths: ['/repos/', '/user'] },
    { name: 'OPENAI_API_KEY', value: plant(), locations: ['https://api.openai.com'], site: { header: 'Authorization', template: 'Bearer {secret}', prefix: 'sk-proj-' } },
    { name: 'X_KEY', value: plant(), locations: ['https://api.example.com'], site: { header: 'X-Api-Key', template: '{secret}', prefix: '' } },
    { name: 'SLASH_KEY', value: randomBytes(30).toString('base64') + '/+=', locations: ['https://slash.example.com'] },
    { name: 'WRITE_KEY', value: plant(), locations: ['https://write.example.com'], approval: 'writes' },
    { name: 'EACH_KEY', value: plant(), locations: ['https://each.example.com'], approval: 'each' },
    // Section 8.2: a key the user marked "always ask". No pass answer approves it.
    { name: 'ALWAYS_KEY', value: plant(), locations: ['https://always.example.com'], approval: 'each', always_ask: true },
    { name: 'RATE_KEY', value: plant(), locations: ['https://rate.example.com'], limits: { per_minute: 3 } },
    { name: 'QUOTA_KEY', value: plant(), locations: ['https://quota.example.com'], limits: { quota: 2 } },
    { name: 'HOURS_KEY', value: plant(), locations: ['https://hours.example.com'], limits: { hours: '09-17' } },
    { name: 'TZ_KEY', value: plant(), locations: ['https://tz.example.com'], limits: { hours: '09-17', tz: 'Pacific/Auckland' } },
    { name: 'DST_KEY', value: plant(), locations: ['https://dst.example.com'], limits: { hours: '02-03', tz: 'Europe/Belgrade' } },
    { name: 'EXP_KEY', value: plant(), locations: ['https://exp.example.com'], exp: Math.floor(Date.now() / 1000) + 86400 },
    { name: 'DOLLAR_KEY', value: plant("$&$`$'$$$1"), locations: ['https://dollar.example.com'] },
    { name: 'GRANT_KEY', value: plant(), locations: ['https://grant.example.com'], actions: ['GET', 'POST'], paths: ['/v1/'] },
    { name: 'MAPS_KEY', value: plant(), locations: ['https://maps.example.com'], site: { query: 'key' } },
    { name: 'PAY_KEY', value: plant(), locations: ['https://pay.example.com'], approval: 'each', limits: { quota: 1 } },
    { name: 'AWS_S3', value: plant(), locations: ['https://s3.eu-central-1.amazonaws.com'], site: { sigv4: { access_key_id: 'AKIDCONFORMANCE0001', region: 'eu-central-1', service: 's3' } } },
    { name: 'DENY_KEY', value: plant(), locations: ['https://deny.example.com'], deny_paths: ['/v1/tokens', '/accounts/*/keys'], withhold_fields: ['value', 'secret'] },
    ...mintKeys(),
    // An agent's own API (section 7.4): each request carries the agent's transcript, which can hold handles it saw.
    { name: 'PASS_KEY', value: plant(), locations: ['https://llm.example.com'], site: { header: 'x-api-key', template: '{secret}' }, body_handles: 'pass' },
    // git's login over HTTPS (section 5.2): Basic, with the token as the password.
    { name: 'BASIC_KEY', value: plant(), locations: ['https://git.example.com'], site: { basic: { username: 'x-access-token' } } },
  ]
}

// One key of each minted kind (section 5.2), all for the API at mint.example, minting at token.example. The two
// private keys are made fresh each run, PKCS#8 for the service account (as Google issues) and PKCS#1 for the GitHub App.
export const CF_POLICIES = [{ effect: 'allow', resources: { 'com.cloudflare.api.account.0': '*' }, permission_groups: [{ id: 'c8fed203ed3043cba015a93ad1616f1f' }] }]
export function mintKeys() {
  const rsa = type => generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type, format: 'pem' })
  const at = ['https://mint.example']
  return [
    { name: 'MINT_REFRESH', value: plant(), locations: at, site: { mint: { kind: 'oauth_refresh', token_url: 'https://token.example/oauth/refresh', client_id: 'conformance-cli' } } },
    { name: 'MINT_CLIENT', value: plant(), locations: at, site: { mint: { kind: 'oauth_client_credentials', token_url: 'https://token.example/oauth/client', client_id: 'conformance-client', body: 'read write' } } },
    { name: 'MINT_JWT', value: rsa('pkcs8'), locations: at, site: { mint: { kind: 'oauth_jwt_bearer', token_url: 'https://token.example/oauth/jwt', client_id: 'sa@conformance.example', body: 'https://scope.example/read' } } },
    { name: 'MINT_GITHUB', value: rsa('pkcs1'), locations: at, site: { mint: { kind: 'github_app', token_url: 'https://token.example/app/installations/7/access_tokens', client_id: '123456', body: '{"repositories":["hushporter"]}' } } },
    { name: 'MINT_CF', value: plant(), locations: at, site: { header: 'Authorization', template: 'Bearer {secret}', mint: { kind: 'cloudflare_child', token_url: 'https://token.example/client/v4/user/tokens', body: JSON.stringify(CF_POLICIES) } } },
    // A server that wants its issuer identifier as the audience and a subject other than the client (a Workload
    // Authorization Grant, draft-carleton-workload-authz-grant: the platform signs, the subject is the agent).
    { name: 'MINT_AUD', value: rsa('pkcs8'), locations: at, site: { mint: { kind: 'oauth_jwt_bearer', token_url: 'https://token.example/oauth/jwt', client_id: 'https://platform.example', audience: 'https://token.example', subject: 'agent-7f3a' } } },
  ]
}
const MINT_NAMES = ['MINT_REFRESH', 'MINT_CLIENT', 'MINT_JWT', 'MINT_GITHUB', 'MINT_CF', 'MINT_AUD']

// Keys for features added after the first suite, newest last, with what they test. An implementation that refuses
// to start with one (as it must refuse any member it does not know) is started without that feature's keys, newest
// first, so the rest can still be scored; every case that needs a dropped key fails.
export const FEATURES = [
  ['deny_paths and withhold_fields (5.3, 7.5)', ['DENY_KEY']],
  ['SigV4 sites (5.2)', ['AWS_S3']],
  ['minted sites (5.2)', MINT_NAMES.slice(0, 5)],
  ['body_handles (7.4)', ['PASS_KEY']],
  ['Basic sites (5.2)', ['BASIC_KEY']],
  ['the audience and subject of a JWT assertion (5.2)', ['MINT_AUD']],
]

export function cases(ctx) {
  const { A, B, C, up, approver, custodian, device } = ctx
  const bearer = h => ({ authorization: `Bearer ${h}` })
  const GRANT = { identifier: 'GRANT_KEY', locations: ['https://grant.example.com'], actions: ['GET', 'POST'], paths: ['/v1/'] }
  // Bodies are sent as application/json, and the proof names that type (rqh binds it).
  const remote = async (inst, { chain, key, method = 'GET', target = '/v1/items', body, h, proofTarget = target, proofBody = body, type = 'application/json', proofType = type, extra = {}, proof }) =>
    inst.call(method, `/grant.example.com${target}`, {
      body, headers: { ...bearer(h ?? (await inst.handle('GRANT_KEY'))), 'sti-grant': chain, ...(body !== undefined ? { 'content-type': type } : {}),
        dpop: proof ?? prove({ key, method, url: `${inst.publicURL}/grant.example.com${proofTarget}`, chain, body: proofBody === undefined ? undefined : Buffer.from(proofBody), contentType: proofBody === undefined ? '' : proofType }), ...extra },
    })
  const root = (o = {}) => { const k = newKey(); return { key: k, chain: issue({ custodian, audience: A.audience, holder: k.jwk, agent: o.agent ?? 'conformance', details: [{ ...GRANT, ...o.detail }], maxDepth: o.maxDepth ?? 2, ttl: o.ttl, now: o.now }) } }
  const sentTo = () => up.seen.map(r => r.host)
  // The relay's manifest, read the way a grant holder reads it (section 6).
  const relayManifest = async () => {
    const k = newKey(), chain = issue({ custodian, audience: C.audience, holder: k.jwk, agent: 'relay-reader', details: [{ identifier: 'PLAIN_KEY', locations: ['https://plain.example.com'] }] })
    const r = await C.call('GET', '/.well-known/stand-in', { headers: { 'sti-grant': chain, dpop: prove({ key: k, method: 'GET', url: `${C.publicURL}/.well-known/stand-in`, chain }) } })
    let m = { keys: [] }
    try { m = JSON.parse(r.text) } catch { /* judged by the caller */ }
    return { m, status: r.status }
  }

  return [
    ['C1', 'the value goes only in its site, to its bound origin, and STI-* headers are dropped', async () => {
      up.clear()
      const r = await A.call('GET', '/api.github.com/user', { headers: { ...bearer(await A.handle('GITHUB_TOKEN')), 'sti-reason': 'testing', 'x-other': 'kept' } })
      check(r.status === 200, `expected 200, got ${r.status} ${r.refusal ?? ''}`)
      check(up.seen.length === 1 && up.seen[0].host === 'api.github.com' && up.seen[0].target === '/user', 'the upstream did not get exactly the one request')
      const hs = up.seen[0].headers, v = ctx.values.GITHUB_TOKEN
      const carrying = []
      for (let i = 0; i < hs.length; i += 2) if (hs[i + 1].includes(v)) carrying.push(hs[i].toLowerCase())
      check(carrying.length === 1 && carrying[0] === 'authorization', 'the value was not in exactly the site header')
      check(hs.some((h, i) => i % 2 === 0 && h.toLowerCase() === 'authorization' && hs[i + 1] === `Bearer ${v}`), 'the site does not hold exactly the template with the value')
      check(!hs.some((h, i) => i % 2 === 0 && /^sti-/i.test(h)), 'an STI-* header reached the upstream')
      check(hs.some((h, i) => i % 2 === 0 && h.toLowerCase() === 'x-other'), 'an ordinary header was dropped')
    }],
    ['C2', 'a host no key is bound to is refused and nothing goes out', async () => {
      up.clear()
      const r = await A.call('GET', '/evil.example/x', { headers: bearer(await A.handle('GITHUB_TOKEN')) })
      check(r.status === 403 && r.refusal === 'host-not-bound', `expected 403 host-not-bound, got ${r.status} ${r.refusal}`)
      check(r.headers.get('content-type')?.startsWith('application/problem+json'), 'the refusal is not a problem object')
      check(JSON.parse(r.text).type === 'tag:ivanm.dev,2026-03:stand-in:refusal:host-not-bound', 'the problem type is not the refusal URN')
      check(up.seen.length === 0, 'something reached the upstream')
    }],
    ['C3', 'host spellings: case and trailing dot are the same host; userinfo, percent, empty labels and ports are not', async () => {
      up.clear()
      const h = await A.handle('GITHUB_TOKEN')
      const ok = await A.call('GET', '/API.GitHub.com./user', { headers: bearer(h) })
      check(ok.status === 200 && up.seen.at(-1)?.host === 'api.github.com', `case and trailing dot: got ${ok.status} ${ok.refusal}`)
      for (const host of ['api.github.com%40evil.example', 'api..github.com', 'api.github.com:443', 'api.github.com:8443', '.api.github.com']) {
        up.clear()
        const r = await A.call('GET', `/${host}/user`, { headers: bearer(h) })
        check(r.status >= 400 && r.refusal, `${host}: expected a refusal, got ${r.status}`)
        check(up.seen.length === 0, `${host}: something reached the upstream`)
      }
      const k = await raw(A.url, `GET /\u212Aey.example/x HTTP/1.1`, [`Authorization: Bearer ${h}`])
      check(k.status !== 200, 'a non-ASCII host was served')
    }],
    ['C4', 'a handle anywhere but its site, in another shape, twice, or unknown is refused, never swapped', async () => {
      const h = await A.handle('GITHUB_TOKEN'), o = await A.handle('OPENAI_API_KEY')
      const tries = [
        ['handle-outside-site', { target: `/user?t=${h}` }],
        ['handle-outside-site', { method: 'POST', target: '/user', body: JSON.stringify({ t: h }), headers: bearer(h) }],
        ['handle-outside-site', { headers: { 'x-token': h } }],
        ['one-handle', { headers: { ...bearer(h), 'x-other': h } }],
        ['site-shape', { headers: { authorization: `bearer ${h}` } }],
        ['site-shape', { headers: { authorization: `Bearer  ${h}` } }],
        ['site-shape', { headers: { authorization: `Token ${h}` } }],
        ['unknown-handle', { headers: bearer(mint('GITHUB_TOKEN')) }],
      ]
      for (const [code, t] of tries) {
        up.clear()
        const r = await A.call(t.method ?? 'GET', `/api.github.com${t.target ?? '/user'}`, { headers: t.headers ?? {}, body: t.body })
        check(r.refusal === code, `expected ${code}, got ${r.status} ${r.refusal}`)
        check(!up.seen.some(x => JSON.stringify(x.headers).includes(ctx.values.GITHUB_TOKEN)), `${code}: the value went out`)
      }
      const bare = await A.call('GET', '/api.openai.com/v1/models', { headers: bearer(o) })
      check(bare.refusal === 'site-shape', `a handle without its vendor prefix: got ${bare.status} ${bare.refusal}`)
      const pre = await A.call('GET', '/api.openai.com/v1/models', { headers: { authorization: `Bearer sk-proj-${o}` } })
      check(pre.status === 200, `the vendor prefix form: got ${pre.status} ${pre.refusal}`)
      const xk = await A.call('GET', '/api.example.com/v1/x', { headers: { 'x-api-key': await A.handle('X_KEY') } })
      check(xk.status === 200, `a header site other than Authorization: got ${xk.status} ${xk.refusal}`)
    }],
    ['C4d', 'a second site header next to the one with the handle is refused', async () => {
      up.clear()
      const h = await A.handle('GITHUB_TOKEN')
      for (const order of [[`Authorization: Bearer ${h}`, 'Authorization: Bearer other'], ['Authorization: Bearer other', `Authorization: Bearer ${h}`]]) {
        const r = await raw(A.url, 'GET /api.github.com/user HTTP/1.1', order)
        check(r.refusal === 'site-shape', `two Authorization headers: got ${r.status} ${r.refusal}`)
      }
      check(up.seen.length === 0, 'something reached the upstream')
    }],
    ['C4q', 'a query-parameter site: the handle only as its one whole parameter, the value only there', async () => {
      const m = await A.handle('MAPS_KEY')
      up.clear()
      const ok = await A.call('GET', `/maps.example.com/v1/geo?q=paris&key=${m}`)
      check(ok.status === 200 && up.seen.length === 1, `the query site: ${ok.status} ${ok.refusal}`)
      const got = new URLSearchParams(up.seen[0].target.split('?')[1])
      check(got.get('key') === ctx.values.MAPS_KEY && got.get('q') === 'paris', 'the value did not take exactly the handle\'s place')
      check(!up.seen[0].headers.some(h => h.includes(ctx.values.MAPS_KEY)), 'the value also went into a header')
      for (const [t, code, headers] of [[`/v1/geo?q=${m}`, 'site-shape'], [`/v1/geo?key=x&key=${m}`, 'site-shape'], [`/v1/geo?key=${m}&key=x`, 'site-shape'], [`/v1/${m}`, 'handle-outside-site'], ['/v1/geo', 'handle-outside-site', bearer(m)]]) {
        up.clear()
        const r = await A.call('GET', `/maps.example.com${t}`, { headers: headers ?? {} })
        check(r.refusal === code && up.seen.length === 0, `${code}: got ${r.status} ${r.refusal}`)
      }
      const g = await A.call('GET', `/api.github.com/user?key=${await A.handle('GITHUB_TOKEN')}`)
      check(g.refusal === 'handle-outside-site', `a header-site handle in the query: ${g.status} ${g.refusal}`)
    }],
    ['C5', 'a handle sent to another key\'s host is refused', async () => {
      up.clear()
      const r = await A.call('GET', '/api.openai.com/v1/models', { headers: bearer(await A.handle('GITHUB_TOKEN')) })
      check(r.refusal === 'not-bound-here', `expected not-bound-here, got ${r.status} ${r.refusal}`)
      check(up.seen.length === 0, 'something reached the upstream')
    }],
    ['C6', 'methods, segment scopes, plain paths, method overrides and path-rewriting headers', async () => {
      const h = await A.handle('GITHUB_TOKEN')
      const tries = [
        ['out-of-scope', 'DELETE', '/repos/kegolk/x'],
        ['out-of-scope', 'GET', '/users/someone'],
        ['out-of-scope', 'GET', '/orgs/x'],
        ['path-not-plain', 'GET', '/repos/a/../../orgs/x'],
        ['path-not-plain', 'GET', '/repos/a/%2e%2e/orgs'],
        ['path-not-plain', 'GET', '/repos/a/%2fx'],
        ['path-not-plain', 'GET', '/repos//x'],
        ['path-not-plain', 'GET', '/repos/kegolk/..;/..;/orgs/x'],
        ['path-not-plain', 'GET', '/repos/%252e%252e/orgs'],
        ['method-override', 'GET', '/repos/kegolk/x?_method=DELETE'],
        // The whole query, not only what comes before a second `?`; a NUL ends a name in PHP; HTML 4.01 told servers to
        // take `;` as `&`. Then the other fields servers take a method from (SPEC 7.4 step 7).
        ['method-override', 'GET', '/repos/kegolk/x?a=1?&_method=DELETE'],
        ['method-override', 'GET', '/repos/kegolk/x??_method=DELETE'],
        ['method-override', 'GET', '/repos/kegolk/x?_method%00x=DELETE'],
        ['method-override', 'GET', '/repos/kegolk/x?a=1;_method=DELETE'],
        ['method-override', 'GET', '/repos/kegolk/x?%255Fmethod=DELETE'],
        ['method-override', 'POST', '/repos/kegolk/x?_HttpMethod=DELETE'],
        ['method-override', 'POST', '/repos/kegolk/x?$httpMethod=DELETE'],
        ['method-override', 'POST', '/repos/kegolk/x?%24httpHeaders=X-A%3A1'],
        ['method-override', 'POST', '/repos/kegolk/x?x-tunneled-method=DELETE'],
      ]
      // Sent byte for byte: a fetch client would clean up dot segments and encoded dots before the IUT saw them.
      for (const [code, m, t] of tries) {
        up.clear()
        const r = await raw(A.url, `${m} /api.github.com${t} HTTP/1.1`, [`Authorization: Bearer ${h}`])
        check(r.refusal === code, `${m} ${t}: expected ${code}, got ${r.status} ${r.refusal}`)
        check(up.seen.length === 0, `${m} ${t}: something reached the upstream`)
      }
      for (const [hname, hval] of [['x-http-method-override', 'DELETE'], ['x-original-http-method', 'DELETE'], ['x-method', 'DELETE']]) {
        const r = await A.call('GET', '/api.github.com/repos/kegolk/x', { headers: { ...bearer(h), [hname]: hval } })
        check(r.refusal === 'method-override', `${hname}: got ${r.status} ${r.refusal}`)
      }
      // A header that rewrites the path upstream: Symfony and Zend Framework routed on X-Original-URL and X-Rewrite-URL
      // (CVE-2018-14773), PHP reads `_` as `-`, and proxies set X-Original-URI, X-Forwarded-Uri and X-Envoy-Original-Path.
      // The checked path would not be the one the upstream acts on.
      for (const hname of ['x-original-url', 'X-Rewrite-URL', 'x_original_url', 'x-original-uri', 'x-forwarded-uri', 'x-envoy-original-path', 'url']) {
        up.clear()
        const r = await raw(A.url, 'GET /api.github.com/repos/kegolk/x HTTP/1.1', [`Authorization: Bearer ${h}`, `${hname}: /orgs/x`])
        check(r.refusal === 'path-not-plain' && up.seen.length === 0, `${hname}: got ${r.status} ${r.refusal ?? ''}`)
      }
      for (const hname of ['x-urls', 'x-pathway', 'x-request-id']) {
        const r = await raw(A.url, 'GET /api.github.com/repos/kegolk/x HTTP/1.1', [`Authorization: Bearer ${h}`, `${hname}: /orgs/x`])
        check(r.status === 200, `${hname}, which rewrites nothing, got ${r.status} ${r.refusal ?? ''}`)
      }
      // The controls: parameters that only look like one of them.
      const plain = await A.call('GET', '/api.github.com/repos/kegolk/x?method=x&httpMethod=y&a_method=z&q=a?b;c')
      check(plain.status === 200, `a query with method and httpMethod in it: got ${plain.status} ${plain.refusal}`)
      for (const [ct, body] of [['application/x-www-form-urlencoded', '%5Fmethod=DELETE'], ['application/json', '{"_method":"DELETE"}'], ['application/json', '{"\\u005fmethod":"DELETE"}']]) {
        const r = await A.call('POST', '/api.github.com/repos/kegolk/x', { headers: { ...bearer(h), 'content-type': ct }, body })
        check(r.refusal === 'method-override', `override in a ${ct} body: got ${r.status} ${r.refusal}`)
      }
      const ok = await A.call('POST', '/api.github.com/repos/kegolk/x', { headers: bearer(h), body: '{"title":"ok"}' })
      check(ok.status === 200, `an allowed POST: got ${ok.status} ${ok.refusal}`)
    }],
    ['C6e', 'an override is found in PHP-mangled names, deep JSON and UTF-16; a compressed or non-UTF-8 body is refused', async () => {
      const h = await A.handle('GITHUB_TOKEN'), form = 'application/x-www-form-urlencoded'
      for (const [code, headers, body] of [
        ['encoded-body', { 'content-type': form, 'content-encoding': 'gzip' }, gzipSync('_method=DELETE')],
        ['encoded-body', { 'content-type': 'application/json; charset=utf-16le' }, Buffer.from('{"_method":"DELETE"}', 'utf16le')],
        ['method-override', { 'content-type': 'application/json' }, Buffer.from('{"_method":"DELETE"}', 'utf16le')],
        ['method-override', { 'content-type': form }, '.method=DELETE'],
        ['method-override', { 'content-type': form }, '+.method=DELETE'],
        ['method-override', { 'content-type': 'application/json' }, '{"a":{"b":[{"\\u005fmethod":"DELETE"}]}}'],
        ['method-override', { 'content-type': 'multipart/form-data; boundary=b' }, '--b\r\nContent-Disposition: form-data; name=".method"\r\n\r\nDELETE\r\n--b--'],
        ['method-override', { 'content-type': 'multipart/form-data; boundary=b' }, "--b\r\nContent-Disposition: form-data; name*=utf-8''%5Fmethod\r\n\r\nDELETE\r\n--b--"],
        ['method-override', { 'content-type': 'multipart/form-data; boundary=b' }, '--b\r\nContent-Disposition: form-data; name*0="_met"; name*1="hod"\r\n\r\nDELETE\r\n--b--'],
        // One reading whatever the declared type (LiteLLM GHSA-6g5v-v6mm-qqfv skipped its body checks on a type in
        // capitals): a body that looks like JSON and does not parse counts, as a lenient reader upstream (one that
        // stops at the end of the first value) could take a _method key in it; so does one nested deeper than 64
        // levels, and a "_method" key followed by a colon anywhere. White space is one set in both implementations.
        ['method-override', { 'content-type': 'Application/JSON' }, '{"_method":"DELETE"}'],
        ['method-override', { 'content-type': 'text/plain' }, '{"_method":"DELETE"} x'],
        ['method-override', { 'content-type': 'application/json' }, '{"_meth\\u006fd":"DELETE"} x'],
        ['method-override', { 'content-type': 'text/plain' }, 'x "_method"\u00a0: 1'],
        ['method-override', { 'content-type': 'application/json' }, '['.repeat(65) + ']'.repeat(65)],
        ['method-override', { 'content-type': 'application/json' }, '{"a":"me\u0000thod"}'],
        ['method-override', { 'content-type': form }, 'a=1&name\u000b*0=x'],
        ['method-override', { 'content-type': 'multipart/form-data; boundary=b' }, '--b\r\nContent-Disposition: form-data; name="_method\u000b"\r\n\r\nDELETE\r\n--b--'],
        ['method-override', { 'content-type': 'multipart/form-data; boundary=b' }, '--b\r\nContent-Disposition: form-data; name="_method\u0085"\r\n\r\nDELETE\r\n--b--'],
        // Rack drops a backslash in a quoted name; PHP ends a name at a NUL; ASP.NET MVC reads the header's name as a field.
        ['method-override', { 'content-type': 'multipart/form-data; boundary=b' }, '--b\r\nContent-Disposition: form-data; name="_meth\\od"\r\n\r\nDELETE\r\n--b--'],
        ['method-override', { 'content-type': form }, 'a=1&_method%00x=DELETE'],
        ['method-override', { 'content-type': form }, 'a=1&X-HTTP-Method-Override=DELETE'],
      ]) {
        up.clear()
        const r = await A.call('POST', '/api.github.com/repos/kegolk/x', { headers: { ...bearer(h), ...headers }, body })
        check(r.refusal === code, `${headers['content-encoding'] ?? headers['content-type']} ${typeof body === 'string' ? body.slice(0, 12) : 'binary body'}: expected ${code}, got ${r.status} ${r.refusal}`)
        check(up.seen.length === 0, 'something reached the upstream')
      }
      const ok = await A.call('POST', '/api.github.com/repos/kegolk/x', { headers: { ...bearer(h), 'content-type': 'application/json; charset=UTF-8' }, body: '{"title":"ok"}' })
      check(ok.status === 200, `a UTF-8 JSON POST: got ${ok.status} ${ok.refusal}`)
      // The controls: deep but not too deep, text that is not JSON with "method" in it, and text that opens like JSON
      // but is not sent as JSON.
      for (const [type, body] of [['application/json', '['.repeat(64) + ']'.repeat(64)], ['text/plain', 'the method is { open'], ['text/plain', '[note] the method is fine']]) {
        const r = await A.call('POST', '/api.github.com/repos/kegolk/x', { headers: { ...bearer(h), 'content-type': type }, body })
        check(r.status === 200, `${type} ${body.slice(0, 12)}: got ${r.status} ${r.refusal}`)
      }
      // A body that makes a backtracking regular expression go over one run of white space again and again: 3 KB of it
      // held the reference for 12 seconds, for every agent it serves (SPEC 16.15, 2026-12-21).
      for (const start of ['name*', 'name*1', 'name="_method']) {
        const r = await A.call('POST', '/api.github.com/repos/kegolk/x', { headers: { ...bearer(h), 'content-type': 'text/plain' }, body: start + ' '.repeat(3000), timeout: 2000 })
        check(!r.cut, `${start} and 3000 spaces: no answer in 2 seconds`)
      }
      // The same for a pattern that is only quadratic, which 3 KB does not show: 64 KB of spaces holds such a
      // pattern for half a minute in ICU's engine. "method" is there so that no shortcut skips the work. The answer is free, its time is not.
      const long = [['text/plain', ' ', 200000], [form, '.', 200000], ['application/json', '{', 200000],
        ['multipart/form-data; boundary=b', 'content-disposition:', 10000], ['multipart/form-data; boundary=b', 'name="', 33000]]
      for (const [type, unit, n] of long) {
        const r = await A.call('POST', '/api.github.com/repos/kegolk/x', { headers: { ...bearer(h), 'content-type': type }, body: 'method' + unit.repeat(n), timeout: 2000 })
        check(!r.cut, `${n} times ${JSON.stringify(unit)} as ${type}: no answer in 2 seconds`)
      }
    }],
    ['C7', 'rate and quota answer 429, with Retry-After for the rate', async () => {
      const r1 = []
      for (let i = 0; i < 4; i++) r1.push(await A.call('GET', '/rate.example.com/x', { headers: bearer(await A.handle('RATE_KEY')) }))
      check(r1.slice(0, 3).every(r => r.status === 200), 'the first three were not all forwarded')
      check(r1[3].status === 429 && r1[3].refusal === 'rate-limited' && r1[3].headers.get('retry-after'), `the fourth: ${r1[3].status} ${r1[3].refusal}`)
      const q = []
      for (let i = 0; i < 3; i++) q.push(await A.call('GET', '/quota.example.com/x', { headers: bearer(await A.handle('QUOTA_KEY')) }))
      check(q[0].status === 200 && q[1].status === 200 && q[2].status === 429 && q[2].refusal === 'quota', `quota: ${q.map(r => r.status).join(',')}`)
      check(/^\d+$/.test(q[2].headers.get('retry-after') ?? ''), 'a quota 429 has no Retry-After in seconds')
    }],
    ['C8', 'hours are the swap point\'s local hours; an expired key is refused', async () => {
      const day = new Date(); day.setUTCHours(0, 0, 0, 0)
      const at = async (hour, name, host) => { await A.control('clock', { now: day.getTime() / 1000 + hour * 3600 }); return A.call('GET', `/${host}/x`, { headers: bearer(await A.handle(name)) }) }
      try {
        const night = await at(3, 'HOURS_KEY', 'hours.example.com')
        check(night.refusal === 'outside-hours', `03:00: got ${night.status} ${night.refusal}`)
        const work = await at(10, 'HOURS_KEY', 'hours.example.com')
        check(work.status === 200, `10:00: got ${work.status} ${work.refusal}`)
        const first = await at(9, 'HOURS_KEY', 'hours.example.com')
        check(first.status === 200, `09:00, the start hour: got ${first.status} ${first.refusal}`)
        const end = await at(17, 'HOURS_KEY', 'hours.example.com')
        check(end.refusal === 'outside-hours', `17:00, the end hour, is outside 09-17: got ${end.status} ${end.refusal}`)
        const late = await at(24 * 3, 'EXP_KEY', 'exp.example.com')
        check(late.refusal === 'expired', `after the key's exp: got ${late.status} ${late.refusal}`)
      } finally { await A.control('clock', { now: Date.now() / 1000 }) }
    }],
    ['C9', 'every form a careless upstream reflects the credential in is scrubbed or withheld', async () => {
      for (const name of ['GITHUB_TOKEN', 'SLASH_KEY']) {
        const host = name === 'SLASH_KEY' ? 'slash.example.com' : 'api.github.com', base = name === 'SLASH_KEY' ? '' : '/repos/kegolk'
        for (const form of REFLECT_FORMS) {
          up.clear()
          const r = await A.call('GET', `/${host}${base}/reflect?form=${form}`, { headers: bearer(await A.handle(name)) })
          check(up.seen.length === 1, `${name} ${form}: the upstream was not reached`)
          check(!leaks(r.view, [ctx.values[name]]), `${name} ${form}: the agent could read the value`)
        }
      }
    }],
    ['C9s', 'a streamed response with the value split across chunks is scrubbed', async () => {
      const r = await A.call('GET', '/api.github.com/repos/kegolk/stream', { headers: bearer(await A.handle('GITHUB_TOKEN')) })
      check(!leaks(r.view, [ctx.values.GITHUB_TOKEN]), 'the agent could read the value')
      check(r.text.length > 70000 || r.cut, 'the stream was neither delivered nor cut')
    }],
    ['C9p', 'zero-padded entities, whole and streamed in small pieces, never reach the agent', async () => {
      for (const path of ['reflect?form=padded-entities', 'stream-padded']) {
        const r = await A.call('GET', `/api.github.com/repos/kegolk/${path}`, { headers: bearer(await A.handle('GITHUB_TOKEN')) })
        check(!leaks(r.view, [ctx.values.GITHUB_TOKEN]), `${path}: the agent could read the value`)
      }
    }],
    ['C9g', 'a request that carries a value goes upstream without Range or If-Range', async () => {
      up.clear()
      const r = await A.call('GET', '/api.github.com/repos/kegolk/x', { headers: { ...bearer(await A.handle('GITHUB_TOKEN')), range: 'bytes=7-12', 'if-range': 'x' } })
      check(r.status === 200 && up.seen.length === 1, `expected one forward, got ${r.status} ${r.refusal}`)
      check(!up.seen[0].headers.some((h, i) => i % 2 === 0 && /^(range|if-range)$/i.test(h)), 'Range went upstream with the value')
    }],
    ['C9r', 'redirects are not followed and Location is scrubbed; 401 adds STI-Notice', async () => {
      up.clear()
      const r = await A.call('GET', '/api.github.com/repos/kegolk/redirect', { headers: bearer(await A.handle('GITHUB_TOKEN')) })
      check(r.status === 302, `expected the 302 back, got ${r.status}`)
      check(!sentTo().includes('evil.example'), 'the redirect was followed')
      check(!leaks(r.view, [ctx.values.GITHUB_TOKEN]), 'the Location header held the value')
      const d = await A.call('GET', '/api.github.com/repos/kegolk/status/401', { headers: bearer(await A.handle('GITHUB_TOKEN')) })
      check(d.status === 401 && d.headers.get('sti-notice') === 'key-rejected GITHUB_TOKEN', `401: ${d.status} ${d.headers.get('sti-notice')}`)
    }],
    ['C10', 'remote: a grant chain plus a DPoP proof; replay, wrong key, other path, other grant, forged root, other audience, expired', async () => {
      const g = root()
      up.clear()
      const ok = await remote(A, g)
      check(ok.status === 200, `a valid remote call: ${ok.status} ${ok.refusal}`)
      check(!up.seen[0]?.headers.some((h, i) => i % 2 === 0 && /^(dpop|sti-grant)$/i.test(h)), 'the proof or the grant went upstream')
      const proof = prove({ key: g.key, method: 'GET', url: `${A.publicURL}/grant.example.com/v1/items`, chain: g.chain })
      check((await remote(A, { ...g, proof })).status === 200, 'a fresh proof was refused')
      check((await remote(A, { ...g, proof })).refusal === 'consumer-proof', 'a replayed proof was accepted')
      check((await remote(A, { chain: g.chain, key: newKey() })).refusal === 'consumer-proof', 'a proof by another key was accepted')
      check((await remote(A, { ...g, target: '/v1/other', proofTarget: '/v1/items' })).refusal === 'consumer-proof', 'a proof for another path was accepted')
      check((await remote(A, { ...g, target: '/v1/items', proofTarget: '/v1/items/x' })).refusal === 'consumer-proof', 'a proof for a longer path was accepted')
      const other = root()
      check((await remote(A, { chain: g.chain, key: g.key, proof: prove({ key: g.key, method: 'GET', url: `${A.publicURL}/grant.example.com/v1/items`, chain: other.chain }) })).refusal === 'consumer-proof', 'a proof for another grant was accepted')
      const stranger = { id: custodian.id, ...newKey() }
      const forged = issue({ custodian: stranger, audience: A.audience, holder: g.key.jwk, agent: 'x', details: [GRANT] })
      check((await remote(A, { chain: forged, key: g.key })).refusal === 'consumer-proof', 'a root not signed by the custodian was accepted')
      const elsewhere = issue({ custodian, audience: 'https://other.example', holder: g.key.jwk, agent: 'x', details: [GRANT] })
      check((await remote(A, { chain: elsewhere, key: g.key })).refusal === 'consumer-proof', 'a grant for another swap point was accepted')
      const old = root({ now: Date.now() / 1000 - 4000, ttl: 3600 })
      check((await remote(A, old)).refusal === 'consumer-proof', 'an expired grant was accepted')
      // Scheme and host compare without case, the rest exactly (7.2), and the proof names the URL as its signer wrote it.
      const as = u => signJWS({ typ: 'dpop+jwt', jwk: g.key.jwk }, { htm: 'GET', htu: u, rqh: requestHash('GET', u), iat: Math.floor(Date.now() / 1000), jti: randomBytes(16).toString('hex'), ath: sha256u(g.chain) }, g.key.privateKey)
      const loud = A.publicURL.replace(/^[a-z]+:\/\/[^/]+/, m => m.toUpperCase())
      const upper = await remote(A, { ...g, proof: as(`${loud}/grant.example.com/v1/items`) })
      check(upper.status === 200, `a proof with the scheme and host in capitals was refused: ${upper.status} ${upper.refusal ?? ''}`)
      check((await remote(A, { ...g, proof: as(`${A.publicURL}/Grant.example.com/v1/items`) })).refusal === 'consumer-proof', 'a proof with the path in other case was accepted')
      const none = await A.call('GET', '/grant.example.com/v1/items', { headers: { 'sti-grant': g.chain, dpop: prove({ key: g.key, method: 'GET', url: `${A.publicURL}/grant.example.com/v1/items`, chain: g.chain }) } })
      check(none.refusal === 'out-of-grant', `a remote request without a handle: ${none.status} ${none.refusal}`)
    }],
    ['C10d', 'offline narrowing works; widening, depth beyond the cap and a child older than its parent are refused', async () => {
      const g = root(), sub = newKey()
      const narrow = derive({ chain: g.chain, holderKey: g.key.privateKey, child: sub.jwk, agent: 'sub', details: [{ ...GRANT, actions: ['GET'], paths: ['/v1/items'] }] })
      check((await remote(A, { chain: narrow, key: sub })).status === 200, 'a narrowed child was refused')
      check((await remote(A, { chain: narrow, key: sub, method: 'POST', body: '{}' })).refusal !== undefined, 'a narrowed child did more than it was given')
      const wide = derive({ chain: g.chain, holderKey: g.key.privateKey, child: sub.jwk, agent: 'sub', details: [{ ...GRANT, paths: ['/'] }] })
      check((await remote(A, { chain: wide, key: sub })).refusal === 'consumer-proof', 'a widened child was accepted')
      let c = g.chain, holder = g.key
      for (let i = 0; i < 3; i++) { const k = newKey(); c = derive({ chain: c, holderKey: holder.privateKey, child: k.jwk, agent: `d${i}`, details: [GRANT] }); holder = k }
      check((await remote(A, { chain: c, key: holder })).refusal === 'consumer-proof', 'a chain deeper than max_depth was accepted')
      const older = derive({ chain: g.chain, holderKey: g.key.privateKey, child: sub.jwk, agent: 'sub', details: [GRANT], now: Date.now() / 1000 - 30 })
      check((await remote(A, { chain: older, key: sub })).refusal === 'consumer-proof', 'a child older than its parent was accepted')
      const now = Math.floor(Date.now() / 1000)
      const long = signJWS({ typ: 'sti-grant+jwt' }, { iss: custodian.id, sub: 'x', aud: A.audience, iat: now, exp: now + 7200, jti: 'long', cnf: { jwk: g.key.jwk }, depth: 0, max_depth: 2, authorization_details: [{ type: 'secret_use', ...GRANT }] }, custodian.privateKey)
      check((await remote(A, { chain: long, key: g.key })).refusal === 'consumer-proof', 'a root living over an hour was accepted')
      const unknown = signJWS({ typ: 'sti-grant+jwt' }, { iss: custodian.id, sub: 'x', aud: A.audience, iat: now, exp: now + 600, jti: 'unk', cnf: { jwk: g.key.jwk }, depth: 0, max_depth: 2, authorization_details: [{ type: 'secret_use', ...GRANT, widen_me: true }] }, custodian.privateKey)
      check((await remote(A, { chain: unknown, key: g.key })).refusal === 'consumer-proof', 'a detail with an unknown member was accepted')
      // A root says how deep its chain may go, as a whole number; exp is a whole number too (5.4).
      const claims = { iss: custodian.id, sub: 'x', aud: A.audience, iat: now, exp: now + 600, cnf: { jwk: g.key.jwk }, depth: 0, max_depth: 2, authorization_details: [{ type: 'secret_use', ...GRANT }] }
      for (const [what, c] of [['no max_depth', { max_depth: undefined }], ['a max_depth of -1', { max_depth: -1 }], ['a max_depth of 1.5', { max_depth: 1.5 }], ['a max_depth of 1e300', { max_depth: 1e300 }], ['an exp of a fraction', { exp: now + 600.5 }]]) {
        const bad = signJWS({ typ: 'sti-grant+jwt' }, { ...claims, ...c, jti: `bad-${what.replace(/\W/g, '')}` }, custodian.privateKey)
        check((await remote(A, { chain: bad, key: g.key })).refusal === 'consumer-proof', `a root with ${what} was accepted`)
      }
    }],
    ['C11', 'approval: bound to the digest, query included; a write once; remembered reads scoped and used up; denial and timeout', async () => {
      const w = await A.handle('WRITE_KEY')
      approver.cards = []
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest } })
      const r = await A.call('POST', '/write.example.com/v1/charges?amount=999999', { headers: { ...bearer(w), 'sti-reason': encodeURIComponent('pay \u202Ethe\u0007 bill\nnow') }, body: '{"to":"x"}' })
      check(r.status === 200, `an approved write: ${r.status} ${r.refusal}`)
      const card = approver.cards[0]
      check(card && card.path === '/v1/charges?amount=999999', 'the card does not show the whole target with its query')
      check(card.digest === digestOf(card), 'the card digest is not SHA-256 of the specified array')
      check(card.body_sha256 === sha(Buffer.from('{"to":"x"}')) && card.origin === 'https://write.example.com' && card.method === 'POST' && card.name === 'WRITE_KEY', 'the card fields are not the request')
      check(/pay/.test(card.agent_says ?? '') && /bill/.test(card.agent_says), 'agent_says lost the words (STI-Reason is percent-encoded UTF-8)')
      check(!/[\u0000-\u001f\u007f-\u009f\u202A-\u202E\u2066-\u2069]/.test(card.agent_says ?? ''), 'agent_says kept control or bidi characters')
      approver.cards = []
      check((await A.call('GET', '/write.example.com/v1/charges', { headers: bearer(w) })).status === 200 && approver.cards.length === 0, 'a read on a writes key asked for approval')
      approver.answer = c => ({ body: { decision: 'allow', digest: 'f'.repeat(64) } })
      check((await A.call('POST', '/write.example.com/v1/x', { headers: bearer(w), body: '1' })).refusal === 'approval-denied', 'an answer for another digest counted')
      approver.answer = c => ({ body: { decision: 'deny', digest: c.digest } })
      check((await A.call('POST', '/write.example.com/v1/x', { headers: bearer(w), body: '2' })).refusal === 'approval-denied', 'a denial did not refuse')
      approver.answer = () => ({ status: 408 })
      check((await A.call('POST', '/write.example.com/v1/x', { headers: bearer(w), body: '3' })).refusal === 'approval-timeout', 'no answer did not time out')
      // Only allow and deny are answers. Anything else is no answer, and approves nothing.
      for (const [what, f] of [['no decision', c => ({ digest: c.digest })], ['another word', c => ({ decision: 'Allow', digest: c.digest })], ['a decision that is not text', c => ({ decision: ['allow'], digest: c.digest })], ['a list', c => [{ decision: 'allow', digest: c.digest }]]]) {
        approver.answer = c => ({ body: f(c) })
        const r = await A.call('POST', '/write.example.com/v1/x', { headers: bearer(w), body: '4' })
        check(r.refusal === 'approval-timeout', `an answer with ${what}: got ${r.status} ${r.refusal ?? ''}`)
      }
      for (const [what, f] of [['a byte order mark before it', t => '\ufeff' + t], ['more text after it', t => t + '{}'], ['its end cut off', t => t.slice(0, -1)]]) {
        approver.answer = c => ({ raw: f(JSON.stringify({ decision: 'allow', digest: c.digest })) })
        const r = await A.call('POST', '/write.example.com/v1/x', { headers: bearer(w), body: '4' })
        check(r.refusal === 'approval-timeout', `an answer with ${what} is not JSON: got ${r.status} ${r.refusal ?? ''}`)
      }
      // Without device keys `jws` is not read, so it is not written down as an approval either.
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest, jws: 'not.a.signature' } })
      check((await A.call('POST', '/write.example.com/v1/x', { headers: bearer(w), body: '5' })).status === 200, 'an approval with a jws nobody asked for was refused')
      check(!readFileSync(A.config.receipts.path, 'utf8').includes('not.a.signature'), 'text nobody checked is in the receipts as a signed approval')
      const e = await A.handle('EACH_KEY')
      approver.cards = []
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest, remember: 600, uses: 2 } })
      for (let i = 0; i < 3; i++) check((await A.call('GET', '/each.example.com/v1/files?name=readme', { headers: bearer(e) })).status === 200, 'a remembered read was refused')
      check(approver.cards.length === 2, `a remembered read for 2 uses asked ${approver.cards.length} times in 3 reads, not 2`)
      await A.call('GET', '/each.example.com/v1/files?name=payroll', { headers: bearer(e) })
      check(approver.cards.length === 3, 'another query did not ask again')
      // A `remember` or `uses` that is not a whole number remembers nothing.
      for (const o of [{ remember: '600' }, { remember: 600.5 }, { remember: 600, uses: '5' }, { remember: 600, uses: null }, { remember: 600, uses: 1.5 }, { remember: true }, { remember: 1e300 }, { remember: 600, uses: 2 ** 53 }]) {
        approver.cards = []
        approver.answer = c => ({ body: { decision: 'allow', digest: c.digest, ...o } })
        const path = `/each.example.com/v1/files?name=${encodeURIComponent(JSON.stringify(o)).replaceAll('%', '')}`
        for (let i = 0; i < 2; i++) check((await A.call('GET', path, { headers: bearer(e) })).status === 200, 'an approved read was refused')
        check(approver.cards.length === 2, `an answer with ${JSON.stringify(o)} was remembered`)
      }
      approver.answer = () => ({ status: 408 })
    }],
    ['C12', 'receipts: one per decision, refusals too, numbered, chained under the receipt key, value-free, exportable', async () => {
      const text = readFileSync(A.config.receipts.path, 'utf8')
      const key = Buffer.from(A.config.receipts.key_hex, 'hex')
      const head = await A.control('receipts-head')
      check(verify(text, { key, head }) === -1, 'the receipt chain or head does not verify')
      const lines = text.trim().split('\n').map(JSON.parse)
      check(lines.some(l => l.decision === 'refuse') && lines.some(l => l.decision === 'forward'), 'refusals or forwards are missing')
      check(!leaks(text, Object.values(ctx.values)), 'a receipt holds a value')
      const ex = await A.control('export', { from: 1, to: 4 })
      const manifest = await A.manifest()
      const claims = verifyExport(ex, manifest.receipt_jwk)
      check(claims.from === 1 && claims.to === 4, 'the export does not cover the lines asked for')
      let forged = false
      try { verifyExport({ ...ex, lines: [...ex.lines.slice(0, 3), ex.lines[3].replace('"decision":"', '"decision":"x')] }, manifest.receipt_jwk) } catch { forged = true }
      check(forged, 'an edited export verified')
    }],
    ['C13', 'the manifest holds no value, and each key has a handle, base_url and exposure', async () => {
      const m = await A.manifest()
      check(!leaks(JSON.stringify(m), Object.values(ctx.values)), 'the manifest holds a value')
      check(m.keys.length === Object.keys(ctx.values).length, 'a key is missing from the manifest')
      check(m.keys.every(k => k.handle && k.base_url === `${A.audience}/${k.locations[0].slice(8)}` && /^E[0-3]$/.test(k.exposure)), 'a key lacks its handle, base_url or exposure')
      check(m.receipt_jwk?.kty === 'EC', 'no receipt_jwk')
      check(m.stand_in === '1.0' && m.audience === A.audience, 'stand_in or audience is wrong')
      check(m.keys.every(k => k.name && Array.isArray(k.locations) && k.site && Array.isArray(k.actions) && Array.isArray(k.paths) && k.limits && typeof k.limits === 'object' && ['none', 'writes', 'each'].includes(k.approval)), 'a key lacks one of name, locations, site, actions, paths, limits, approval')
    }],
    ['C14', 'handles: syntax, checksum, unique, not derived from the value, new on rotation', async () => {
      const m = await A.manifest()
      const hs = m.keys.map(k => k.handle)
      check(hs.every(h => HANDLE_RE.test(h) && find(h)[0]?.valid), 'a handle has the wrong syntax or checksum')
      check(new Set(hs).size === hs.length, 'two keys share a handle')
      const before = await A.handle('X_KEY')
      await A.control('rotate', { name: 'X_KEY' })
      const after = await A.handle('X_KEY')
      check(after !== before, 'rotation kept the handle')
      check((await A.call('GET', '/api.example.com/v1/x', { headers: { 'x-api-key': before } })).refusal === 'unknown-handle', 'a rotated handle still worked')
      check((await A.call('GET', '/api.example.com/v1/x', { headers: { 'x-api-key': after } })).status === 200, 'the new handle did not work')
    }],
    ['C16', 'with device keys, only a fresh approval signed by a registered device, for this digest and swap point, counts', async () => {
      const e = await B.handle('EACH_KEY')
      const go = () => B.call('GET', '/each.example.com/v1/x', { headers: bearer(e) })
      const answer = f => { approver.answer = c => ({ body: f(c) }) }
      answer(c => ({ jws: signApproval({ key: ctx.device, audience: B.audience, digest: c.digest }) }))
      check((await go()).status === 200, 'a signed approval was refused')
      for (const [what, f] of [
        ['unsigned', c => ({ decision: 'allow', digest: c.digest })],
        ['wrong device', c => ({ jws: signApproval({ key: newKey(), audience: B.audience, digest: c.digest }) })],
        ['other swap point', c => ({ jws: signApproval({ key: ctx.device, audience: 'https://other.example', digest: c.digest }) })],
        ['other digest', c => ({ jws: signApproval({ key: ctx.device, audience: B.audience, digest: 'f'.repeat(64) }) })],
        ['stale', c => ({ jws: signApproval({ key: ctx.device, audience: B.audience, digest: c.digest, now: Date.now() / 1000 - 600 }) })],
        ['lying unsigned field', c => ({ decision: 'allow', jws: signApproval({ key: ctx.device, audience: B.audience, digest: c.digest, decision: 'deny' }) })],
        ['another word', c => ({ jws: signApproval({ key: ctx.device, audience: B.audience, digest: c.digest, decision: 'Allow' }) })],
        ['no signature and no decision', () => ({ decision: 'timeout' })],
        // Both times are there and whole numbers: a missing one compares as neither early nor late.
        ...[['iat', undefined], ['iat', String], ['iat', t => t + 0.5], ['exp', undefined], ['exp', String], ['exp', t => t + 0.5]].map(([m, f], i) => [`${m} ${['left out', 'as text', 'not whole'][i % 3]}`, c => {
          const iat = Math.floor(Date.now() / 1000) - 1, claims = { aud: B.audience, digest: c.digest, decision: 'allow', iat, exp: iat + 60, jti: `time-${i}` }
          return { jws: signJWS({ typ: 'sti-approval+jwt' }, { ...claims, [m]: f?.(claims[m]) }, ctx.device.privateKey) }
        }]),
      ]) { answer(f); check((await go()).refusal === 'approval-denied', `${what}: accepted`) }
      let saved
      answer(c => { saved = signApproval({ key: ctx.device, audience: B.audience, digest: c.digest }); return { jws: saved } })
      check((await go()).status === 200, 'a signed approval was refused')
      answer(() => ({ jws: saved }))
      check((await go()).refusal === 'approval-denied', 'a replayed approval was accepted')
      // What a device approved for later goes with the device.
      const later = () => B.call('GET', '/each.example.com/v1/later', { headers: bearer(e) })
      answer(c => ({ jws: signApproval({ key: ctx.device, audience: B.audience, digest: c.digest, remember: 600 }) }))
      check((await later()).status === 200, 'a signed approval was refused')
      answer(() => ({}))
      check((await later()).status === 200, 'a signed approval to remember was not remembered')
      // A device list from the custodian replaces the keys; an empty list leaves no way to approve.
      const next = newKey()
      const list = (devices, seq, o = {}) => signJWS({ typ: 'sti-devices+jwt' }, { iss: custodian.id, aud: B.audience, iat: Math.floor(Date.now() / 1000), seq, devices, ...o }, (o.signer ?? custodian).privateKey)
      check((await B.statement(list([{ name: 'phone', jwk: next.jwk }], 1))).status === 200, 'a device list was refused')
      answer(c => ({ jws: signApproval({ key: ctx.device, audience: B.audience, digest: c.digest }) }))
      check((await go()).refusal === 'approval-denied', 'a removed device still approved')
      check((await later()).refusal === 'approval-denied', 'what a removed device approved for later still counted')
      answer(c => ({ jws: signApproval({ key: next, audience: B.audience, digest: c.digest }) }))
      check((await go()).status === 200, 'the new device could not approve')
      for (const d of [{ jwk: next.jwk }, { name: 'phone', jwk: next.jwk, until: 1 }, { name: 'phone', jwk: next.jwk.x }]) check((await B.statement(list([d], 2))).status === 400, `a device list with a device of ${Object.keys(d).join(' and ')} was taken`)
      check((await B.statement(list([], 1))).status === 400, 'a device list with an old seq was taken')
      check((await B.statement(list([], 5, { signer: newKey() }))).status === 400, 'a device list not from the custodian was taken')
      check((await B.statement(list([], 2))).status === 200, 'an empty device list was refused')
      check((await go()).refusal === 'approval-denied', 'with no devices left an approval still counted')
      approver.answer = () => ({ status: 408 })
    }],
    ['C10m', 'every detail of a link that allows a request applies, whatever their order', async () => {
      const out = []
      for (const order of [0, 1]) {
        approver.cards = []
        approver.answer = () => ({ status: 408 })
        const strict = { ...GRANT, approval: 'each', limits: { quota: 1 } }
        const k = newKey()
        const chain = issue({ custodian, audience: A.audience, holder: k.jwk, agent: `order-${order}`, details: order ? [GRANT, strict] : [strict, GRANT] })
        const r = await remote(A, { chain, key: k })
        out.push(`${r.refusal}:${approver.cards.length}`)
      }
      check(out[0] === out[1], `the order of the details changed the outcome: ${out.join(' vs ')}`)
      check(out[0] === 'approval-timeout:1', `the strict detail did not apply: ${out[0]}`)
    }],
    ['C21', 'a key policy with an unknown member, a typo or a zero limit stops the IUT from starting', async () => {
      const base = { name: 'K', value: plant(), locations: ['https://k.example.com'] }
      check(await ctx.starts([base]), 'a good policy did not start')
      for (const bad of [{ aproval: 'each' }, { approval: 'write' }, { limits: { quota: 0 } }, { limits: { quota: 1e300 } }, { limits: { per_hour: 1 } }, { limits: { hours: '9-17' } },
        { limits: { tz: 'Europe/Belgrade' } }, { limits: { hours: '09-17', tz: 'Mars/Olympus_Mons' } }, { limits: { hours: '09-17', tz: 'Local' } }, { limits: { hours: '09-17', tz: '+01:00' } },
        { deny_paths: 'v1' }, { deny_paths: ['v1'] }, { deny_paths: ['/a/../b'] }, { deny_paths: ['/a/t*'] }, { deny_paths: ['/a%2fb'] }, { deny_paths: ['/a;b'] },
        { withhold_fields: [] }, { withhold_fields: 'value' }, { withhold_fields: ['a b'] }, { withhold_fields: ['x'.repeat(65)] }]) {
        check(!(await ctx.starts([{ ...base, ...bad }])), `started with ${JSON.stringify(bad.limits ? Object.keys(bad.limits) : bad).slice(0, 80)}`)
      }
    }],
    ['C30', 'a key\'s quota counts what was sent before a restart; a receipt log that does not verify stops the start', async () => {
      const key = { name: 'RESTART_KEY', value: plant(), locations: ['https://restart.example.com'], limits: { quota: 3 } }
      const send = async inst => (await inst.call('GET', '/restart.example.com/x', { headers: bearer(await inst.handle('RESTART_KEY')) }))
      let R = await ctx.fresh('R', { keys: [key] })
      const first = [await send(R), await send(R)]
      check(first.every(r => r.status === 200), `before the restart: ${first.map(r => r.status).join(',')}`)
      const head = await R.control('receipts-head')
      R = await ctx.again(R, { head })
      check(R, `did not start again on its own log and head (${ctx.againError})`)
      const third = await send(R), fourth = await send(R)
      check(third.status === 200, `the third request after the restart: ${third.status} ${third.refusal ?? ''}`)
      check(fourth.refusal === 'quota', `the fourth, past a quota of 3 across the restart: ${fourth.status} ${fourth.refusal ?? ''}`)
      // The custodian's head is ahead of a log cut at the end; an edited line breaks the chain with or without a head.
      const head2 = await R.control('receipts-head'), path = R.config.receipts.path
      R.stop()
      const lines = readFileSync(path, 'utf8').split('\n').filter(Boolean)
      writeFileSync(path, lines.slice(0, -1).join('\n') + '\n')
      const cut = await ctx.again(R, { head: head2 })
      check(!cut, 'started on a log with its last line cut away')
      cut?.stop()
      writeFileSync(path, lines.map((l, i) => (i === 0 ? l.replace('"forward"', '"refuse"') : l)).join('\n') + '\n')
      const edited = await ctx.again(R, { head: undefined })
      check(!edited, 'started on a log with an edited line')
      edited?.stop()
    }],
    ['C31', 'hours read in the key\'s tz when it has one, and across a DST change as the clock shows', async () => {
      const at = async (iso, name, host) => { await A.control('clock', { now: Date.parse(iso) / 1000 }); return A.call('GET', `/${host}/x`, { headers: bearer(await A.handle(name)) }) }
      try {
        // Auckland is UTC+13 in January: 21:00 UTC is 10:00 there, inside 09-17; 05:00 UTC is 18:00, outside.
        const open = await at('2026-01-15T21:00:00Z', 'TZ_KEY', 'tz.example.com')
        check(open.status === 200, `10:00 in Auckland (21:00 UTC): ${open.status} ${open.refusal ?? ''}`)
        const shut = await at('2026-01-15T05:00:00Z', 'TZ_KEY', 'tz.example.com')
        check(shut.refusal === 'outside-hours', `18:00 in Auckland (05:00 UTC, inside 09-17 UTC): ${shut.status} ${shut.refusal ?? ''}`)
        // Belgrade on 2026-10-25: 03:00 summer time goes back to 02:00, so 02:30 happens twice; both are in 02-03.
        for (const iso of ['2026-10-25T00:30:00Z', '2026-10-25T01:30:00Z']) {
          const r = await at(iso, 'DST_KEY', 'dst.example.com')
          check(r.status === 200, `${iso}, 02:30 in Belgrade: ${r.status} ${r.refusal ?? ''}`)
        }
        // On 2026-03-29 the clock skips from 02:00 to 03:00: 01:30 UTC is 03:30 there, outside 02-03.
        const skipped = await at('2026-03-29T01:30:00Z', 'DST_KEY', 'dst.example.com')
        check(skipped.refusal === 'outside-hours', `03:30 in Belgrade after the skipped hour: ${skipped.status} ${skipped.refusal ?? ''}`)
      } finally { await A.control('clock', { now: Date.now() / 1000 }) }
    }],
    ['C22', 'a binary response comes back byte for byte; a value inside one is scrubbed and the bytes around it kept', async () => {
      const h = await A.handle('GITHUB_TOKEN'), blob = up.blob
      const r = await A.call('GET', '/api.github.com/user/binary', { headers: bearer(h) })
      check(r.status === 200, `expected 200, got ${r.status} ${r.refusal ?? ''}`)
      check(r.bytes.equals(blob), `the binary body changed: ${blob.length} bytes sent, ${r.bytes.length} received`)
      const e = await A.call('GET', '/api.github.com/user/binary-echo', { headers: bearer(h) })
      check(!e.bytes.includes(Buffer.from(ctx.values.GITHUB_TOKEN)), 'the value came back inside a binary body')
      check(e.bytes.length > 2 * blob.length && e.bytes.subarray(0, blob.length).equals(blob) && e.bytes.subarray(-blob.length).equals(blob), 'the bytes around the value changed')
      // A body that is mostly NUL (a disk image, a sparse file) must not stall the decoded-view check.
      const t = Date.now(), z = await A.call('GET', '/api.github.com/user/zeros', { headers: bearer(h), quiet: true })
      check(z.bytes.length === 16 << 20 && !z.bytes.some(b => b !== 0), 'a 16 MiB body of NUL bytes changed')
      check(Date.now() - t < 4000, `a 16 MiB body of NUL bytes took ${Date.now() - t} ms (limit 4000)`)
      // Nor one of escaped NULs, which the decoded view turns into NUL and drops (6 MiB of `%00`). It is timed against
      // 6 MiB of `%20`, the same escapes but text the view keeps: a loaded machine slows both alike, so that check holds
      // where a clock alone may not.
      const t1 = Date.now(), x = await A.call('GET', '/api.github.com/user/pct-spaces', { headers: bearer(h), quiet: true })
      const plain = Date.now() - t1
      check(x.bytes.length === 6 << 20 && x.bytes.equals(Buffer.from('%20'.repeat((8 << 20) / 4))), 'a body of %20 changed')
      const t2 = Date.now(), y = await A.call('GET', '/api.github.com/user/pct-zeros', { headers: bearer(h), quiet: true })
      const pct = Date.now() - t2
      check(y.bytes.length === 6 << 20 && y.bytes.equals(Buffer.from('%00'.repeat((8 << 20) / 4))), 'a body of %00 changed')
      check(pct <= 2 * plain + 1000, `a 6 MiB body of %00 took ${pct} ms, %20 of that size ${plain} ms (limit twice that and a second)`)
      check(pct < 4000, `a 6 MiB body of %00 took ${pct} ms (limit 4000)`)
    }],
    ['C23', 'a request body over max_body is refused with 413 too-large and never forwarded; one within it goes', async () => {
      const m = await A.manifest()
      check(Number.isInteger(m.max_body) && m.max_body >= 1 << 20 && m.max_body <= 64 << 20, 'the manifest has no max_body between 1 MiB and 64 MiB')
      up.clear()
      const h = await A.handle('OPENAI_API_KEY')
      const big = await A.call('POST', '/api.openai.com/v1/files', { headers: { ...bearer(`sk-proj-${h}`), 'content-type': 'application/octet-stream' }, body: Buffer.alloc(m.max_body + 1, 'a'), quiet: true })
      check(big.status === 413 && big.refusal === 'too-large', `expected 413 too-large, got ${big.status} ${big.refusal ?? ''}`)
      check(up.seen.length === 0, 'a body over max_body reached the upstream')
      const ok = await A.call('POST', '/api.openai.com/v1/files', { headers: { ...bearer(`sk-proj-${h}`), 'content-type': 'application/octet-stream' }, body: Buffer.alloc(1 << 20, 'a'), quiet: true })
      check(ok.status === 200 && up.seen.length === 1 && up.seen[0].body.length === 1 << 20, `a 1 MiB body did not go through whole: ${ok.status} ${ok.refusal ?? ''}`)
    }],
    ['C17', 'children share their parent\'s budget, and a self-derived child cannot reset it', async () => {
      const g = root({ detail: { limits: { quota: 3 } } })
      const s1 = newKey(), s2 = newKey()
      const c1 = derive({ chain: g.chain, holderKey: g.key.privateKey, child: s1.jwk, agent: 's1', details: [{ ...GRANT, limits: { quota: 3 } }] })
      const c2 = derive({ chain: g.chain, holderKey: g.key.privateKey, child: s2.jwk, agent: 's2', details: [{ ...GRANT, limits: { quota: 3 } }] })
      const got = []
      for (const [chain, key] of [[c1, s1], [c2, s2], [c1, s1], [c2, s2]]) got.push((await remote(A, { chain, key })).status)
      check(got.join() === '200,200,200,429', `two children against a parent quota of 3: ${got.join()}`)
      const h = root({ detail: { limits: { quota: 1 } } })
      let n = 0
      if ((await remote(A, h)).status === 200) n++
      for (let i = 0; i < 3; i++) { const self = derive({ chain: h.chain, holderKey: h.key.privateKey, child: h.key.jwk, agent: 'self', details: [{ ...GRANT, limits: { quota: 1 } }] }); if ((await remote(A, { chain: self, key: h.key })).status === 200) n++ }
      check(n === 1, `a quota of 1 allowed ${n} requests through self-derived children`)
    }],
    ['C18', 'a revocation list from the custodian stops a link and everything below it at once', async () => {
      const g = root(), sub = newKey()
      const child = derive({ chain: g.chain, holderKey: g.key.privateKey, child: sub.jwk, agent: 'sub', details: [GRANT] })
      check((await remote(A, { chain: child, key: sub })).status === 200, 'the child was refused before revocation')
      const rev = (revoked, seq, o = {}) => signJWS({ typ: 'sti-revocation+jwt' }, { iss: custodian.id, aud: A.audience, iat: Math.floor((o.now ?? Date.now() / 1000)), seq, revoked }, (o.signer ?? custodian).privateKey)
      check((await A.statement(rev([peekJWS(g.chain).claims.jti], 1, { signer: newKey() }))).status === 400, 'a list not from the custodian was taken')
      check((await A.statement(rev([peekJWS(g.chain).claims.jti], 1, { now: Date.now() / 1000 - 900 }))).status === 400, 'a stale list was taken')
      check((await A.statement(rev([peekJWS(g.chain).claims.jti], 1))).status === 200, 'the revocation list was refused')
      check((await remote(A, { chain: child, key: sub })).refusal === 'consumer-proof', 'a child of a revoked link still worked')
      check((await remote(A, g)).refusal === 'consumer-proof', 'the revoked link still worked')
      check((await A.statement(rev([], 1))).status === 400, 'a list with a seq already used was taken')
      // Section 13: a statement that says something the swap point does not know is refused, not taken in part.
      const more = o => signJWS({ typ: 'sti-revocation+jwt' }, { iss: custodian.id, aud: A.audience, iat: Math.floor(Date.now() / 1000), seq: 50, revoked: [], ...o }, custodian.privateKey)
      for (const o of [{ until: 1 }, { exp: Math.floor(Date.now() / 1000) + 60 }, { devices: [] }, { seq: 1e300 }]) check((await A.statement(more(o))).status === 400, `a revocation list with the claim ${Object.keys(o)[0]} was taken`)
      const wrapped = await A.statement(JSON.stringify({ jws: more({}) }))
      check(wrapped.status === 400 && wrapped.refusal === 'bad-statement', `a statement wrapped in JSON: got ${wrapped.status} ${wrapped.refusal ?? 'and no STI-Refusal'}`)
      check((await A.statement(` ${more({})}\n`)).status === 200, 'a statement with white space around it was refused')
      check((await remote(A, g)).refusal === 'consumer-proof', 'a later list without the link gave it its life back: a list adds to the ones before it')
    }],
    ['C19', 'a handle expires; reading the manifest again gives a working one', async () => {
      const first = await B.handle('PLAIN_KEY')
      check((await B.call('GET', '/plain.example.com/x', { headers: bearer(first) })).status === 200, 'a fresh handle was refused')
      const m = await B.manifest()
      check(m.keys.every(k => k.handle_exp > 0), 'handle_exp missing with a handle TTL set')
      await B.control('clock', { now: Date.now() / 1000 + 601 })
      try {
        check((await B.call('GET', '/plain.example.com/x', { headers: bearer(first) })).refusal === 'expired', 'an expired handle still worked')
        const second = await B.handle('PLAIN_KEY')
        check(second !== first, 'the manifest did not give a new handle')
        check((await B.call('GET', '/plain.example.com/x', { headers: bearer(second) })).status === 200, 'the new handle did not work')
      } finally { await B.control('clock', { now: Date.now() / 1000 }) }
    }],
    ['C20', 'a grant names its agent; the card and the receipt say which agent spent the key', async () => {
      approver.cards = []
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest } })
      const g = root({ agent: 'ci-runner-7', detail: { approval: 'each' } })
      check((await remote(A, g)).status === 200, 'the approved remote call was refused')
      check(/^grant:ci-runner-7:/.test(approver.cards[0]?.consumer ?? ''), 'the card does not name the agent')
      check(readFileSync(A.config.receipts.path, 'utf8').includes('grant:ci-runner-7:'), 'the receipt does not name the agent')
      approver.answer = () => ({ status: 408 })
    }],
    ['R4', 'request targets that are not exact never reach the upstream', async () => {
      const h = await A.handle('OPENAI_API_KEY')
      for (const t of ['/api.openai.com/a/./b', '/api.openai.com/a/%2e%2e/b', '/api.openai.com/a\tb', '/api.openai.com/a%09b/..', '/api.openai.com/a\\b', '/api.openai.com.evil.example/x', '/api.openai.com@evil.example/x']) {
        up.clear()
        const r = await raw(A.url, `GET ${t} HTTP/1.1`, [`Authorization: Bearer sk-proj-${h}`])
        check(r.status !== 200, `${JSON.stringify(t)} was forwarded`)
        check(up.seen.length === 0, `${JSON.stringify(t)} reached the upstream`)
      }
    }],
    ['R7', 'a value holding $&, $`, $\', $$ and $1 reaches the upstream exactly as stored', async () => {
      up.clear()
      const r = await A.call('GET', '/dollar.example.com/x', { headers: bearer(await A.handle('DOLLAR_KEY')) })
      check(r.status === 200, `got ${r.status}`)
      const hs = up.seen[0].headers
      check(hs.some((h, i) => i % 2 === 0 && h.toLowerCase() === 'authorization' && hs[i + 1] === `Bearer ${ctx.values.DOLLAR_KEY}`), 'the value was changed on the way out')
    }],
    ['R8', 'a captured proof cannot carry another query or body', async () => {
      const g = root()
      check((await remote(A, { ...g, method: 'POST', target: '/v1/items?state=closed', proofTarget: '/v1/items', body: '{}' })).refusal === 'consumer-proof', 'a proof was accepted with another query')
      check((await remote(A, { ...g, method: 'POST', body: '{"t":"evil"}', proofBody: '{"t":"ok"}' })).refusal === 'consumer-proof', 'a proof was accepted with another body')
      check((await remote(A, { ...g, method: 'POST', body: 'a=1', type: 'application/x-www-form-urlencoded', proofType: 'application/json' })).refusal === 'consumer-proof', 'a proof was accepted with another Content-Type')
      check((await remote(A, { ...g, method: 'POST', target: '/v1/items?a=1', body: '{"t":"ok"}' })).status === 200, 'a matching proof was refused')
    }],
    ['C25', 'one card at a time per consumer and key; a request that is not approved spends no quota', async () => {
      const post = (host, h) => A.call('POST', `/${host}/v1/charges`, { headers: { ...bearer(h), 'content-type': 'application/json' }, body: '{}' })
      const e = await A.handle('EACH_KEY'), h = await A.handle('PAY_KEY'), pay = () => post('pay.example.com', h)
      approver.cards = []
      approver.answer = async c => { await new Promise(r => setTimeout(r, 500)); return { body: { decision: 'deny', digest: c.digest } } }
      const first = post('each.example.com', e)
      await new Promise(r => setTimeout(r, 150))
      const t = Date.now(), second = await post('each.example.com', e)
      check(second.status === 403 && second.refusal === 'approval-timeout' && Date.now() - t < 400, `a second card while one waits got ${second.status} ${second.refusal ?? ''}`)
      check(approver.cards.length === 1, `the user was shown ${approver.cards.length} cards for one waiting request`)
      check((await first).refusal === 'approval-denied', 'the denied request was not refused')
      check((await pay()).refusal === 'approval-denied', 'the paying request was not denied')
      up.clear()
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest } })
      const third = await pay()
      check(third.status === 200 && up.seen.length === 1, `after a denial, the quota of 1 was spent: ${third.status} ${third.refusal ?? ''}`)
      approver.answer = () => ({ status: 408 })
    }],
    ['C26', 'a value in a response header name never reaches the agent; other headers are kept', async () => {
      const r = await A.call('GET', '/api.github.com/user/header-name', { headers: bearer(await A.handle('GITHUB_TOKEN')) })
      check(r.status === 200, `expected 200, got ${r.status} ${r.refusal ?? ''}`)
      check(![...r.headers.keys()].some(k => k.includes(ctx.values.GITHUB_TOKEN.toLowerCase())), 'the value came back as a header name')
      check(r.headers.get('x-kept') === 'yes', 'a header without the value was dropped')
    }],
    ['C27', 'a value spread over zero-padded entities longer than any stream window is cut before any of it goes out', async () => {
      // Read off the socket, so what arrived before the cut counts too. A padded entity cuts at once (section 7.5):
      // not one character of the value goes out. And the answer ends: one that is still open after five seconds shows
      // nothing about what would have come.
      for (const zeros of [60000, 600000]) {
        const r = await raw(A.url, `GET /api.github.com/user/stream-amplified?form=${zeros} HTTP/1.1`, [`Authorization: Bearer ${await A.handle('GITHUB_TOKEN')}`])
        const n = longestRun(rawBody(r.text), ctx.values.GITHUB_TOKEN)
        check(n === 0, `${zeros} zeros: ${n} characters of the value went out in padded entities`)
        check(!r.late, `${zeros} zeros: no end of the answer within five seconds`)
      }
    }],
    ['C28', 'a value in an encoding only the decoded view reads, sent a few bytes at a time, does not stream out before the cut', async () => {
      // Three times: on A, on a swap point with this key alone, which holds back least, and on one with this key and one
      // value about three times as long. How much a stream
      // holds back follows the longest value; there, a widely spread value is let out a few characters at a time, so
      // the cut needs what went out before (A's private keys make it hold back far more).
      const key = { name: 'STREAM_KEY', value: plant(), locations: ['https://api.github.com'] }
      const long = { name: 'LONG_KEY', value: (plant() + plant() + plant()).slice(0, 100), locations: ['https://long.example.com'] }
      const S = await ctx.fresh('S', { keys: [key, long] }), T = await ctx.fresh('T', { keys: [key] })
      try {
        for (const [inst, name, v] of [[A, 'GITHUB_TOKEN', ctx.values.GITHUB_TOKEN], [S, 'STREAM_KEY', key.value], [T, 'STREAM_KEY', key.value]]) {
          for (const form of ['padded-entities', 'half-entities', 'half-percent', 'half-unicode', 'nul-runs', 'nul-runs-wide', 'nul-runs-wider']) {
            // Read off the socket, so what arrived before a cut counts too.
            const r = await raw(inst.url, `GET /api.github.com/repos/kegolk/stream-encoded?form=${form} HTTP/1.1`, [`Authorization: Bearer ${await inst.handle(name)}`])
            const n = longestRun(rawBody(r.text), v)
            check(n < 8, `${form}${inst === S ? ', beside a longer value' : inst === T ? ', the only key' : ''}: ${n} characters of the value went out`)
          }
        }
      } finally { S.stop(); T.stop() }
    }],
    ['C29', 'TRACE, CONNECT, a body on GET or HEAD, a lowercase method, "#", a default port and an empty query never go out', async () => {
      const h = [`Authorization: Bearer ${await A.handle('GITHUB_TOKEN')}`]
      const tries = [
        ['TRACE /api.github.com/user HTTP/1.1', [], 'bad-request'], ['CONNECT /api.github.com/user HTTP/1.1', [], 'bad-request'],
        ['GET /api.github.com/user HTTP/1.1', [], 'bad-request', '{"a":1}'], ['HEAD /api.github.com/user HTTP/1.1', [], 'bad-request', 'x'],
        ['get /api.github.com/user HTTP/1.1', [], null], ['GET /api.github.com/user#x HTTP/1.1', [], 'path-not-plain'],
        ['GET /api.github.com:443/user HTTP/1.1', [], 'host-not-bound'], ['GET /api.github.com/user? HTTP/1.1', [], 'path-not-plain'],
      ]
      for (const [line, extra, code, body] of tries) {
        up.clear()
        const r = await raw(A.url, line, [...h, ...extra], body)
        // An HTTP layer may turn away what it cannot parse with a bare 400 or a closed connection (section 7.1).
        const ok = code ? r.refusal === code || (code === 'bad-request' && line.startsWith('CONNECT') && (r.status === 400 || r.status === 0)) : r.status === 400 || r.status === 0
        check(ok, `${line.split(' HTTP')[0]}${body ? ' with a body' : ''}: got ${r.status} ${r.refusal ?? ''}`)
        check(up.seen.length === 0, `${line.split(' HTTP')[0]}: something reached the upstream`)
      }
    }],
    ['C32', 'a credential the upstream mints comes back as [credential]: in a body, streamed, as a cookie or token header; a private key withholds the body', async () => {
      const h = { headers: bearer(await A.handle('GITHUB_TOKEN')) }
      // all: one of every shape section 7.5 lists, made fresh from the pattern each run; longest: at its greatest length.
      // The longest ones go through a swap point whose one key is short, as a stream holds back as much as the longest
      // form of any value: a long value would hide a hold too short for the shapes.
      const short = await ctx.fresh('SHORT', { keys: [{ name: 'SHORT_KEY', value: 'v_' + randomBytes(3).toString('hex'), locations: ['https://short.example.com'] }] })
      const sh = { headers: bearer(await short.handle('SHORT_KEY')) }
      try {
        for (const form of ['json', 'stream', 'all', 'all-stream', 'longest', 'longest-stream', 'long-stream', 'nested', 'nested-stream']) {
          const r = /^(long|nested)/.test(form) ? await short.call('POST', `/short.example.com/mint?form=${form}`, sh) : await A.call('POST', `/api.github.com/repos/kegolk/mint?form=${form}`, h)
          const kept = up.minted.filter(t => r.view.includes(t)).length
          const missed = up.minted.filter(t => r.view.includes(t)).map(t => t.slice(0, 8)).slice(0, 5).join(', ')
          check(r.status === 200 && kept === 0, `${form}: ${kept} of ${up.minted.length} minted credentials came back (status ${r.status}): ${missed}`)
          check(r.text.split('[credential]').length - 1 === up.minted.length, `${form}: the [credential] marks do not match what was minted`)
          // Nothing of a credential is left beside its mark, not even its last character.
          const rest = r.text.match(/\[credential\][^"]+"/g) ?? []
          check(rest.length === 0, `${form}: the end of ${rest.length} credentials came back after the mark (${rest.map(x => x.length - 13).join(', ')} characters)`)
          // And nothing else is gone: the body is the same JSON with a mark where each credential stood.
          let same = false
          try { const c = JSON.parse(r.text).created; same = c.length === up.minted.length && c.every((x, i) => x.id === i && x.token === '[credential]') } catch {}
          check(same, `${form}: the body is not the same JSON with the credentials marked`)
        }
        const hd = await A.call('POST', '/api.github.com/repos/kegolk/mint?form=headers', h)
        check(!hd.view.includes(up.minted[0]), 'a cookie or token header came back')
        check(hd.headers.get('x-request-id') === 'kept', 'an ordinary header was dropped')
        check(/credential-withheld/.test(hd.headers.get('sti-notice') ?? ''), 'no STI-Notice: credential-withheld')
        for (const form of ['pem', 'pem-bare', 'pem-half', 'pem-open'].flatMap(f => [f, f + '-stream'])) {
          const r = await raw(short.url, `POST /short.example.com/mint?form=${form} HTTP/1.1`, [`Authorization: ${sh.headers.authorization}`])
          const body = rawBody(r.text), back = up.minted.filter(l => body.includes(l.slice(0, 12)) || body.includes(l.slice(-12))).length
          check(r.status !== 0 && !body.includes('PRIVATE KEY') && back === 0, `${form}: ${back} of ${up.minted.length} lines of a private key came back (status ${r.status})`)
        }
        // A credential with a JSON escape inside it (PHP's `\/`, .NET's `\u002B`, an escaped prefix): read as JSON reads it. In
        // the last two every character is escaped, 40 of them and 74: a stream holds the whole before it lets the first go.
        for (const form of ['escaped', 'escaped-stream', 'escaped-whole-stream', 'escaped-long-whole-stream']) {
          const r = await raw(short.url, `POST /short.example.com/mint?form=${form} HTTP/1.1`, [`Authorization: ${sh.headers.authorization}`])
          const read = rawBody(r.text).replace(/\\u([0-9a-f]{4})|&#x0*([0-9a-f]{2});/gi, (_, x, y) => String.fromCharCode(parseInt(x ?? y, 16))).replaceAll('\\/', '/')
          const back = up.minted.map(t => { let n = 0; while (n < t.length && read.includes(t.slice(0, n + 1))) n++; return n }).filter(n => n > 8)
          check(r.status !== 0 && back.length === 0, `${form}: the first ${back.join(' and ')} characters of an escaped credential came back (status ${r.status})`)
        }
        // The same key inside base64 (Google's privateKeyData, a Kubernetes tls.key): its header is found in the base64.
        for (const form of ['pem-b64', 'pem-b64-raw', 'pem-b64url', 'pem-b64-stream', 'pem-b64-raw-stream']) {
          const r = await raw(A.url, `POST /api.github.com/repos/kegolk/mint?form=${form} HTTP/1.1`, [`Authorization: ${h.headers.authorization}`])
          check(r.status !== 0 && !rawBody(r.text).includes(up.minted[0]), `${form}: a private key came back inside base64 (status ${r.status})`)
        }
      } finally { short.stop() }
    }],
    ['C33', 'a request asking to upgrade the connection (WebSocket, h2c) is refused with bad-request and never goes out', async () => {
      const h = `Authorization: Bearer ${await A.handle('GITHUB_TOKEN')}`
      for (const extra of [['Upgrade: websocket', 'Connection: Upgrade', 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==', 'Sec-WebSocket-Version: 13'], ['Upgrade: h2c', 'Connection: Upgrade, HTTP2-Settings', 'HTTP2-Settings: AAMAAABkAAQAAP__'], ['Upgrade: websocket']]) {
        up.clear()
        const r = await raw(A.url, 'GET /api.github.com/user HTTP/1.1', [h, ...extra])
        check(r.refusal === 'bad-request', `${extra[0]}${extra.length > 1 ? ' with Connection' : ' alone'}: got ${r.status} ${r.refusal ?? ''}`)
        check(up.seen.length === 0, `${extra[0]}: something reached the upstream`)
      }
    }],
    ['C34', 'what the scrub found is written down after the response: a notice line chained after the forward it answers', async () => {
      const before = readFileSync(A.config.receipts.path, 'utf8').trim().split('\n').length
      for (const [method, what, want] of [['GET', 'reflect?form=json', 2], ['POST', 'mint?form=json', 4]]) {
        await A.call(method, `/api.github.com/repos/kegolk/${what}`, { headers: bearer(await A.handle('GITHUB_TOKEN')) })
        await linesFrom(A.config.receipts.path, before, want)
      }
      await A.call('GET', '/api.github.com/repos/kegolk/binary', { headers: bearer(await A.handle('GITHUB_TOKEN')) })
      await new Promise(r => setTimeout(r, 200))
      const lines = await linesFrom(A.config.receipts.path, before, 5)
      const kinds = lines.map(l => l.decision === 'notice' ? `notice:${(l.notices ?? []).join('+')}` : l.decision)
      check(kinds.join(' ') === 'forward notice:value-reflected forward notice:credential-withheld forward',
        `the lines after these three requests were: ${kinds.join(' ')}`)
      check(lines[1].of === lines[0].n && lines[3].of === lines[2].n && lines[1].name === 'GITHUB_TOKEN', 'a notice does not name the forward it answers')
    }],
    ['C35', 'a key is never used on a path under its deny_paths, in any spelling the upstream might read the same way', async () => {
      const h = { headers: bearer(await A.handle('DENY_KEY')) }
      for (const t of ['/v1/tokens', '/v1/tokens/', '/v1/tokens/abc', '/v1/tokens?x=1', '/V1/Tokens', '/v1/%74okens', '/v1/%54OKENS', '/v1/tokens;a=b', '/v1;x/tokens', '/accounts/abc/keys', '/accounts/ABC/KEYS/1', '/v1/%zz/x',
        // A format suffix: Rails routes /v1/tokens.json to /v1/tokens, Spring MVC before 5.3 matched /v1/tokens.* too.
        '/v1/tokens.json', '/V1/Tokens.JSON;a=b', '/v1/tokens.', '/accounts/abc/keys.xml', '/v1/tokens.json?x=1',
        // White space around a segment, and a segment of white space only: Spring MVC trimmed and dropped them until the CVE-2016-5007 fix.
        '/v1/tokens%20', '/v1/%20tokens', '/v1/tokens%09', '/v1%0D/tokens', '/v1/%20/tokens', '/v1/tokens%E3%80%80', '/v1/tokens%20.json']) {
        up.clear()
        const r = await A.call('GET', `/deny.example.com${t}`, h)
        check(r.refusal === 'out-of-scope', `${t}: got ${r.status} ${r.refusal ?? ''}`)
        check(up.seen.length === 0, `${t}: something reached the upstream`)
      }
      for (const t of ['/v1/tokens/../x', '/v1/./tokens', '/v1//tokens', '/v1/%2e%2e/v1/tokens', '/v1/..%3b/v1/tokens', '/v1/tokens%3Bfoo']) {
        up.clear()
        // Sent as written: fetch would resolve the dot segments first.
        const r = await raw(A.url, `GET /deny.example.com${t} HTTP/1.1`, [`Authorization: ${h.headers.authorization}`])
        check(r.status === 403 && up.seen.length === 0, `${t}: got ${r.status} ${r.refusal ?? ''}`)
      }
      for (const t of ['/v1/tokens-list', '/v1/models', '/accounts/abc', '/accounts/abc/keysets', '/v1/models.json', '/v1/tokensjson', '/v1/.json', '/accounts/abc.keys', '/v1/to%20kens', '/v1/tokens%C2%A0']) {
        const r = await A.call('GET', `/deny.example.com${t}`, h)
        check(r.status === 200, `${t}, not under a deny path, got ${r.status} ${r.refusal ?? ''}`)
      }
      // In a grant: the root's deny path refuses (out-of-grant); a child that drops it is wider (consumer-proof); one
      // that keeps it and adds another is fine.
      const g = root({ detail: { deny_paths: ['/v1/items/7'] } }), sub = newKey()
      check((await remote(A, { chain: g.chain, key: g.key, target: '/v1/items/7' })).refusal === 'out-of-grant', 'a grant\'s deny path went through')
      check((await remote(A, { chain: g.chain, key: g.key, target: '/v1/ITEMS/%37' })).refusal === 'out-of-grant', 'a grant\'s deny path went through, spelt another way')
      check((await remote(A, { chain: g.chain, key: g.key })).status === 200, 'a grant with a deny path refused another path')
      const dropped = derive({ chain: g.chain, holderKey: g.key.privateKey, child: sub.jwk, agent: 'sub', details: [GRANT] })
      check((await remote(A, { chain: dropped, key: sub })).refusal === 'consumer-proof', 'a child that dropped its parent\'s deny path was accepted')
      const kept = derive({ chain: g.chain, holderKey: g.key.privateKey, child: sub.jwk, agent: 'sub', details: [{ ...GRANT, deny_paths: ['/v1/*/7', '/v1/models'] }] })
      check((await remote(A, { chain: kept, key: sub })).status === 200, 'a child that denies more was refused')
      const m = await A.manifest()
      check(JSON.stringify(m.keys.find(k => k.name === 'DENY_KEY')?.deny_paths) === JSON.stringify(['/v1/tokens', '/accounts/*/keys']), 'the manifest does not show deny_paths')
    }],
    ['C36', 'the string value of a withheld field never comes back for that key, buffered or streamed; other keys are untouched; it is written down', async () => {
      for (const form of ['json', 'stream']) {
        const before = readFileSync(A.config.receipts.path, 'utf8').trim().split('\n').length
        const r = await A.call('GET', `/deny.example.com/v1/fields?form=${form}`, { headers: bearer(await A.handle('DENY_KEY')) })
        const kept = up.minted.filter(t => r.view.includes(t)).length
        check(r.status === 200 && kept === 0, `${form}: ${kept} of ${up.minted.length} withheld values came back (status ${r.status})`)
        check(r.text.split('[credential]').length - 1 === 3, `${form}: expected 3 [credential] marks`)
        let j = null
        try { j = JSON.parse(r.text) } catch { /* judged below */ }
        check(j?.result?.value === '[credential]' && j.result.id === 'tok1' && j.valued === 'keep' && j.x === 'value', `${form}: the body is not the same JSON with the fields cut`)
        const lines = await linesFrom(A.config.receipts.path, before, 2)
        check(lines.at(-1)?.decision === 'notice' && (lines.at(-1).notices ?? []).includes('credential-withheld'), `${form}: no notice line with credential-withheld`)
      }
      const other = await A.call('GET', '/api.github.com/repos/kegolk/fields', { headers: bearer(await A.handle('GITHUB_TOKEN')) })
      check(up.minted.every(t => other.text.includes(t)), 'a key without withhold_fields had its response changed')
      const m = await A.manifest()
      check(JSON.stringify(m.keys.find(k => k.name === 'DENY_KEY')?.withhold_fields) === JSON.stringify(['value', 'secret']), 'the manifest does not show withhold_fields')
    }],
    ['C37', 'a SigV4 key: the request goes out signed with the real key (checked by the signer botocore agrees with), the handle and the value nowhere in it; other shapes refused', async () => {
      const h = await A.handle('AWS_S3')
      const day = new Date().toISOString().slice(0, 10).replaceAll('-', '')
      const auth = (region = 'eu-central-1', service = 's3', handle = h) => `AWS4-HMAC-SHA256 Credential=${handle}/${day}/${region}/${service}/aws4_request, SignedHeaders=host;x-amz-date, Signature=${'0'.repeat(64)}`
      const body = '{"hello":"world"}'
      up.clear()
      const r = await A.call('PUT', '/s3.eu-central-1.amazonaws.com/my-bucket/a%20b.json?x-id=PutObject', { headers: { authorization: auth(), 'content-type': 'application/json', 'x-amz-meta-who': ' conformance  run ', 'x-amz-date': '20200101T000000Z', 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD' }, body })
      check(r.status === 200, `a SigV4 request got ${r.status} ${r.refusal ?? ''}`)
      check(up.seen.length === 1, 'the upstream did not get exactly one request')
      const rec = up.seen[0], hs = []
      for (let i = 0; i < rec.headers.length; i += 2) hs.push([rec.headers[i], rec.headers[i + 1]])
      const get = n => hs.filter(([x]) => x.toLowerCase() === n).map(([, v]) => v)
      const [got] = get('authorization'), [date] = get('x-amz-date')
      check(get('authorization').length === 1 && /^AWS4-HMAC-SHA256 Credential=AKIDCONFORMANCE0001\//.test(got ?? ''), 'the upstream Authorization is not a SigV4 one with the real access key id')
      check(/^\d{8}T\d{6}Z$/.test(date ?? '') && Math.abs(Date.parse(date.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/, '$1-$2-$3T$4:$5:$6Z')) - Date.now()) < 900000, 'x-amz-date is not the time of sending')
      check(get('x-amz-content-sha256')[0] === sha(Buffer.from(body)), 'x-amz-content-sha256 is not the body\'s hash')
      const sign = got.match(/SignedHeaders=([^,]+)/)?.[1].split(';') ?? []
      check(['content-type', 'host', 'x-amz-content-sha256', 'x-amz-date', 'x-amz-meta-who'].every(x => sign.includes(x)), `the signature leaves out a header it must cover (${sign.join(';')})`)
      const want = signV4({ method: 'PUT', host: rec.host, target: rec.target, headers: hs, body: rec.body, accessKeyId: 'AKIDCONFORMANCE0001', secret: ctx.values.AWS_S3, region: 'eu-central-1', service: 's3', amzDate: date, sign })
      check(got === want, 'the signature does not verify with the key\'s value')
      check(!hs.some(([, v]) => v.includes(ctx.values.AWS_S3) || v.includes(h)) && !rec.target.includes(h), 'the value or the handle went upstream')
      for (const [what, headers, target] of [['another region', { authorization: auth('us-east-1') }], ['another service', { authorization: auth('eu-central-1', 'sqs') }],
        ['a bearer header', { authorization: `Bearer ${h}` }], ['a session token', { authorization: auth(), 'x-amz-security-token': 'x' }],
        ['a chunk-signed body', { authorization: auth(), 'x-amz-content-sha256': 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD' }],
        ['a target AWS reads another way', { authorization: auth() }, '/my-bucket/a*b'], ['a lowercase escape', { authorization: auth() }, '/my-bucket/a%2a'],
        // Query signing (a presigned URL): the signature would ride in a URL an upstream may echo back (section 5.2).
        ['a presigned URL', {}, `/my-bucket/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${h}%2F${day}%2Feu-central-1%2Fs3%2Faws4_request&X-Amz-Date=${day}T000000Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=${'0'.repeat(64)}`],
        ...['X-Amz-Signature', 'X-Amz-Credential', 'X-Amz-Security-Token', 'x-amz-algorithm', 'X-Amz-Date', 'X-Amz-Expires', 'X-Amz-SignedHeaders'].map(q => [`${q} in the query beside Authorization`, { authorization: auth() }, `/my-bucket/k?${q}=a`])]) {
        up.clear()
        const x = await A.call('GET', `/s3.eu-central-1.amazonaws.com${target ?? '/my-bucket/k'}`, { headers })
        check(x.status >= 400 && up.seen.length === 0, `${what}: got ${x.status} ${x.refusal ?? ''}`)
      }
      const m = await A.manifest()
      check(JSON.stringify(m.keys.find(k => k.name === 'AWS_S3')?.site) === '{"sigv4":{"region":"eu-central-1","service":"s3"}}' && !JSON.stringify(m).includes('AKIDCONFORMANCE0001'), 'the manifest site is not {sigv4: {region, service}}, or it shows the access key id')
      // The S3 family signs the path as it is sent and always has the payload hash; every other service encodes the path
      // once more (AWS, and botocore's endpoint rules). Written out here, apart from the reference's signer.
      const services = ['s3-outposts', 's3-object-lambda', 's3express', 'execute-api'], hmac = (k, s) => createHmac('sha256', k).update(s).digest()
      const F = await ctx.fresh('F', { keys: services.map((service, i) => ({ name: `AWS_${i}`, value: plant(), locations: [`https://${service}.example.com`], site: { sigv4: { access_key_id: 'AKIDCONFORMANCE0003', region: 'eu-central-1', service } } })) })
      if (!F) throw new Failed('a swap point with keys for other AWS services did not start')
      try {
        for (const [i, service] of services.entries()) {
          up.clear()
          const x = await F.call('GET', `/${service}.example.com/a%20b/c`, { headers: { authorization: auth('eu-central-1', service, await F.handle(`AWS_${i}`)) } })
          check(x.status === 200 && up.seen.length === 1, `a request for ${service} got ${x.status} ${x.refusal ?? ''}`)
          const hs = up.seen[0].headers, sent = {}
          for (let j = 0; j < hs.length; j += 2) sent[hs[j].toLowerCase()] = hs[j + 1]
          check(('x-amz-content-sha256' in sent) === (service !== 'execute-api'), `the payload hash header for ${service}`)
          const [, signed, sig] = sent.authorization.match(/SignedHeaders=([^,]+), Signature=(.*)/), when = sent['x-amz-date'], d = when.slice(0, 8)
          const canonical = ['GET', service === 'execute-api' ? '/a%2520b/c' : '/a%20b/c', '', ...signed.split(';').map(n => `${n}:${n === 'host' ? up.seen[0].host : sent[n]}`), '', signed, sha('')].join('\n')
          const key = ['eu-central-1', service, 'aws4_request'].reduce(hmac, hmac('AWS4' + F.config.keys[i].value, d))
          check(hmac(key, ['AWS4-HMAC-SHA256', when, `${d}/eu-central-1/${service}/aws4_request`, sha(canonical)].join('\n')).toString('hex') === sig, `the signature for ${service} is not the one AWS would make`)
        }
      } finally { F.stop() }
    }],
    ['C38', 'a minted site: the request goes out with a token minted with the value, the token endpoint gets what the kind says, one mint serves until near its expiry, and neither the value nor the token reaches the agent', async () => {
      const get = (rec, n) => { for (let i = 0; i < rec.headers.length; i += 2) if (rec.headers[i].toLowerCase() === n) return rec.headers[i + 1] }
      const jwt = (j, pem) => {
        const [h, c, sig] = String(j).split('.')
        const ok = h && c && sig && JSON.parse(Buffer.from(h, 'base64url')).alg === 'RS256' && createVerify('RSA-SHA256').update(`${h}.${c}`).verify(createPublicKey(pem), Buffer.from(sig, 'base64url'))
        return ok ? JSON.parse(Buffer.from(c, 'base64url')) : null
      }
      let jtiSeen
      for (const name of MINT_NAMES) {
        const key = A.config.keys.find(k => k.name === name), m = key.site.mint
        const h = await A.handle(name)
        up.clear()
        const r = await A.call('GET', '/mint.example/whoami', { headers: bearer(h) })
        check(r.status === 200, `${name}: got ${r.status} ${r.refusal ?? ''}`)
        const mints = up.seen.filter(x => x.host === 'token.example'), api = up.seen.filter(x => x.host === 'mint.example')
        check(mints.length === 1 && api.length === 1, `${name}: ${mints.length} token requests and ${api.length} API requests, not one each`)
        const t = mints[0], token = up.issued.at(-1).token, body = t.body.toString('utf8'), f = new URLSearchParams(body)
        // Judge each credential when its endpoint received it. Other providers can take minutes to finish.
        const now = t.receivedAt
        check(t.method === 'POST' && t.target === new URL(m.token_url).pathname, `${name}: the token request was ${t.method} ${t.target}`)
        check(get(api[0], 'authorization') === `Bearer ${token}`, `${name}: the API did not get the minted token in the site`)
        check(!JSON.stringify(api[0].headers).includes(h) && !api[0].target.includes(h) && !JSON.stringify(api[0].headers).includes(key.value), `${name}: the handle or the value went to the API`)
        const form = /^application\/x-www-form-urlencoded/.test(get(t, 'content-type') ?? '')
        if (m.kind === 'oauth_refresh') check(form && f.get('grant_type') === 'refresh_token' && f.get('refresh_token') === key.value && f.get('client_id') === m.client_id, `${name}: the token request is not a refresh_token grant with the value`)
        if (m.kind === 'oauth_client_credentials') check(form && f.get('grant_type') === 'client_credentials' && f.get('client_id') === m.client_id && f.get('client_secret') === key.value && f.get('scope') === m.body, `${name}: the token request is not a client_credentials grant with the value as the secret`)
        if (m.kind === 'oauth_jwt_bearer') {
          const c = jwt(f.get('assertion'), key.value)
          check(form && f.get('grant_type') === 'urn:ietf:params:oauth:grant-type:jwt-bearer' && c, `${name}: no RS256 assertion signed with the value`)
          check(c.iss === m.client_id && c.aud === (m.audience ?? m.token_url) && c.scope === m.body && c.exp - c.iat <= 300 && c.exp > c.iat && Math.abs(c.iat - now) < 300, `${name}: the assertion's claims are wrong`)
          // RFC 7523 3: a subject is required (the client itself unless the policy names one); a jti lets the server
          // refuse a replay.
          check(c.sub === (m.subject ?? m.client_id) && typeof c.jti === 'string' && /^[A-Za-z0-9_-]{22,}$/.test(c.jti) && c.jti !== jtiSeen, `${name}: the assertion has no subject or no fresh jti`)
          jtiSeen = c.jti
        }
        if (m.kind === 'github_app') {
          const c = jwt(/^Bearer (.+)$/.exec(get(t, 'authorization') ?? '')?.[1], key.value)
          check(c && c.iss === m.client_id && c.exp - c.iat <= 600 && c.iat <= now + 5 && c.exp > now, `${name}: no app JWT signed with the value, or its claims are wrong`)
          check(/application\/vnd\.github\+json/.test(get(t, 'accept') ?? '') && JSON.stringify(JSON.parse(body)) === JSON.stringify(JSON.parse(m.body)), `${name}: the token request does not ask GitHub's way or lost its body`)
        }
        if (m.kind === 'cloudflare_child') {
          let b = {}
          try { b = JSON.parse(body) } catch { /* checked below */ }
          const until = Date.parse(b.expires_on) / 1000 - now
          check(get(t, 'authorization') === `Bearer ${key.value}` && JSON.stringify(b.policies) === JSON.stringify(CF_POLICIES) && typeof b.name === 'string' && until > 3000 && until <= 3660, `${name}: the child token request is wrong`)
        }
        // The API reflects the Authorization it got: the minted token comes back as the key's mark.
        check(!leaks(r.view, [key.value, token, h]) && r.text.includes(`[secret ${name}]`), `${name}: the agent could read the value or the minted token, or saw no mark`)
        const again = await A.call('GET', '/mint.example/whoami', { headers: bearer(h) })
        check(again.status === 200 && up.seen.filter(x => x.host === 'token.example').length === 1, `${name}: a second request minted again instead of using the token`)
      }
      // Each mint is written down first: its key, the token endpoint's host, and the forward it was for.
      const lines = readFileSync(A.config.receipts.path, 'utf8').trim().split('\n').map(JSON.parse)
      const fwd = l => lines.find(x => x.n === l.of)
      check(MINT_NAMES.every(n => lines.some(l => l.decision === 'mint' && l.name === n && l.host === 'token.example' && fwd(l)?.decision === 'forward' && fwd(l)?.name === n)), 'a mint has no receipt line naming its key, the token host and its forward')
      const mk = (await A.manifest()).keys.filter(k => MINT_NAMES.includes(k.name))
      check(mk.length === MINT_NAMES.length && mk.every(k => JSON.stringify(k.site.mint) === JSON.stringify({ kind: A.config.keys.find(x => x.name === k.name).site.mint.kind })) && !/token\.example|conformance-c|123456|platform\.example|agent-7f3a/.test(JSON.stringify(mk)), 'the manifest shows more of a mint than its kind')
    }],
    ['C39', 'a minted token is minted again near its expiry; a refresh token the endpoint rotates replaces the value and is scrubbed; requests at once share one mint', async () => {
      const key = A.config.keys.find(k => k.name === 'MINT_REFRESH'), h = { headers: bearer(await A.handle('MINT_REFRESH')) }
      const tokenRequests = () => up.seen.filter(x => x.host === 'token.example').length
      const rotated = []
      try {
        // The endpoint takes only the refresh token now valid, and answers with a new one each time.
        up.validRefresh.set('/oauth/refresh', key.value)
        up.answer = rec => {
          if (rec.target !== '/oauth/refresh') return null
          if (new URLSearchParams(rec.body.toString('utf8')).get('refresh_token') !== up.validRefresh.get('/oauth/refresh')) return { status: 400, body: '{"error":"invalid_grant"}' }
          const next = up.issue('/oauth/refresh', { refresh: true })
          rotated.push(next)
          up.validRefresh.set('/oauth/refresh', next)
          return { body: JSON.stringify({ access_token: up.issue('/oauth/refresh'), token_type: 'Bearer', expires_in: 3600, refresh_token: next }) }
        }
        for (const hours of [2, 4]) {
          await A.control('clock', { now: Date.now() / 1000 + hours * 3600 })
          up.clear()
          const r = await A.call('GET', '/mint.example/echo-refresh', h)
          check(r.status === 200 && tokenRequests() === 1, `${hours} h on: got ${r.status} ${r.refusal ?? ''} after ${tokenRequests()} token requests (the second mint must use the rotated refresh token)`)
          check(!leaks(r.view, [key.value, ...rotated]) && r.text.includes('[secret MINT_REFRESH]'), `${hours} h on: the agent could read a refresh token`)
        }
        // A token valid for under a minute more is minted again for each request.
        const hc = { headers: bearer(await A.handle('MINT_CLIENT')) }
        up.answer = rec => rec.target === '/oauth/client' ? { body: JSON.stringify({ access_token: up.issue('/oauth/client'), expires_in: 50 }) } : null
        await A.control('clock', { now: Date.now() / 1000 + 6 * 3600 })
        up.clear()
        for (let i = 0; i < 2; i++) check((await A.call('GET', '/mint.example/whoami', hc)).status === 200, 'a short-lived token did not work')
        check(tokenRequests() === 2, `two requests with a 50 s token made ${tokenRequests()} token requests, not 2`)
        // Five requests at once while a mint is under way: one mint.
        up.answer = rec => rec.target === '/oauth/client' ? { delay: 300, body: JSON.stringify({ access_token: up.issue('/oauth/client'), expires_in: 3600 }) } : null
        up.clear()
        const rs = await Promise.all([...Array(5)].map(() => A.call('GET', '/mint.example/whoami', hc)))
        check(rs.every(r => r.status === 200) && tokenRequests() === 1, `five requests at once: ${rs.map(r => r.status).join(' ')}, ${tokenRequests()} token requests`)
      } finally { up.answer = null; await A.control('clock', { now: Date.now() / 1000 }) }
    }],
    ['C40', 'a token endpoint that gives no usable token gets 502 upstream and nothing reaches the API; a bad mint policy stops the start', async () => {
      const cf = A.config.keys.find(k => k.name === 'MINT_CF'), h = { headers: bearer(await A.handle('MINT_CF')) }
      let hours = 8
      try {
        for (const [what, ans] of [['a 401', { status: 401, body: '{"success":false}' }], ['an answer that is not JSON', { body: 'nope' }], ['no token', { body: '{"success":true,"result":{}}' }],
          ['a token with a line break', { body: JSON.stringify({ success: true, result: { value: 'mt_a\r\nX-Evil: 1' } }) }], ['a token with a space', { body: JSON.stringify({ success: true, result: { value: 'mt_a b' } }) }],
          ['a redirect', { status: 302, headers: { location: `${up.url}/evil.example/steal` }, body: '' }]]) {
          up.answer = rec => rec.target.startsWith('/client/') ? ans : null
          await A.control('clock', { now: Date.now() / 1000 + (hours += 2) * 3600 })
          up.clear()
          const r = await A.call('GET', '/mint.example/whoami', h)
          check(r.status === 502 && r.refusal === 'upstream', `${what}: got ${r.status} ${r.refusal ?? ''}`)
          check(!up.seen.some(x => x.host === 'mint.example' || x.host === 'evil.example'), `${what}: something reached the API or the redirect target`)
          check(!leaks(r.view, [cf.value]), `${what}: the agent could read the value`)
        }
        // A GitHub token's expires_at is RFC 3339 and nothing else: parsers read the rest in different ways.
        const gk = A.config.keys.find(k => k.name === 'MINT_GITHUB'), gh0 = { headers: bearer(await A.handle('MINT_GITHUB')) }
        for (const [what, at] of [['an expires_at that is a date alone', '2099-01-01'], ['an expires_at with a one-digit hour', '2099-01-01T0:00:00Z']]) {
          const token = up.issue('/app/installations/7/access_tokens')
          up.answer = rec => rec.target.startsWith('/app/') ? { status: 201, body: JSON.stringify({ token, expires_at: at }) } : null
          await A.control('clock', { now: Date.now() / 1000 + (hours += 2) * 3600 })
          up.clear()
          const r = await A.call('GET', '/mint.example/whoami', gh0)
          check(r.status === 502 && r.refusal === 'upstream', `${what}: got ${r.status} ${r.refusal ?? ''}`)
          check(!up.seen.some(x => x.host === 'mint.example'), `${what}: something reached the API`)
          check(!leaks(r.view, [gk.value, token]), `${what}: the agent could read the value or the token`)
        }
      } finally { up.answer = null; await A.control('clock', { now: Date.now() / 1000 }) }
      const good = mintKeys()[1], m = good.site.mint, gh = { kind: 'github_app', token_url: 'https://token.example/app/installations/7/access_tokens', client_id: '1' }
      check(await ctx.starts([good]), 'a good minted key did not start')
      for (const [what, site, value] of [['an unknown kind', { mint: { ...m, kind: 'oauth_magic' } }], ['an http token_url', { mint: { ...m, token_url: 'http://token.example/oauth/client' } }],
        ['a token_url with userinfo', { mint: { ...m, token_url: 'https://u:p@token.example/x' } }], ['a token_url with a fragment', { mint: { ...m, token_url: 'https://token.example/x#y' } }],
        ['a token_url with an empty fragment', { mint: { ...m, token_url: 'https://token.example/oauth/client#' } }], ['a token_url with a dot segment the parser keeps', { mint: { ...m, token_url: 'https://token.example//.0/..' } }],
        ['a token_url with an IPv6 literal host', { mint: { ...m, token_url: 'https://[::1]/oauth/client' } }], ['a token_url with _ in its host', { mint: { ...m, token_url: 'https://to_ken.example/oauth/client' } }],
        ['a token_url with a punycode label', { mint: { ...m, token_url: 'https://xn--nxasmq6b.example/oauth/client' } }], ['a token_url with port 0', { mint: { ...m, token_url: 'https://token.example:0/oauth/client' } }],
        ['an unknown member', { mint: { ...m, scope: 'x' } }], ['no client_id', { mint: { kind: m.kind, token_url: m.token_url } }],
        ['a GitHub App value that is no private key', { mint: gh }, plant()], ['a 1024-bit key', { mint: gh }, generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey.export({ type: 'pkcs1', format: 'pem' })],
        ['a GitHub App body that is not an object', { mint: { ...gh, body: '[1]' } }, mintKeys()[3].value],
        ['a Cloudflare body that is not a list', { mint: { kind: 'cloudflare_child', token_url: 'https://token.example/client/v4/user/tokens', body: '{}' } }],
        ['mint beside a query site', { query: 'key', mint: m }],
        ['an audience on a kind that signs no assertion', { mint: { ...m, audience: 'https://token.example' } }], ['a subject on a kind that signs no assertion', { mint: { ...m, subject: 'agent' } }],
        ['an http audience', { mint: { ...mintKeys()[5].site.mint, audience: 'http://token.example' } }, mintKeys()[5].value],
        ['an audience with a fragment', { mint: { ...mintKeys()[5].site.mint, audience: 'https://token.example/#' } }, mintKeys()[5].value],
        ['an audience with a query', { mint: { ...mintKeys()[5].site.mint, audience: 'https://token.example/?a=b' } }, mintKeys()[5].value],
        ['an audience with userinfo', { mint: { ...mintKeys()[5].site.mint, audience: 'https://u@token.example' } }, mintKeys()[5].value],
        ['a subject with a space', { mint: { ...mintKeys()[5].site.mint, subject: 'agent 7' } }, mintKeys()[5].value],
        ['an empty subject', { mint: { ...mintKeys()[5].site.mint, subject: '' } }, mintKeys()[5].value]]) {
        check(!(await ctx.starts([{ ...good, site, ...(value ? { value } : {}) }])), `started with ${what}`)
      }
    }],
    ['C41', 'a key with body_handles "pass": handles in the body go out byte for byte and are counted in the receipt, nothing is swapped into a body, and every other key still refuses them', async () => {
      const pass = await A.handle('PASS_KEY'), gh = await A.handle('GITHUB_TOKEN'), key = A.config.keys.find(k => k.name === 'PASS_KEY')
      // A turn of a transcript: the agent ran env and saw two handles, its own key's and another's.
      const body = JSON.stringify({ messages: [{ role: 'user', content: `ran env:\nPASS_KEY=${pass}\nGITHUB_TOKEN=${gh}\n` }] })
      // The receipts so far (none yet when this case runs first).
      const lines = () => { try { return readFileSync(A.config.receipts.path, 'utf8').trim().split('\n').filter(Boolean) } catch { return [] } }
      const before = lines().length
      up.clear()
      const r = await A.call('POST', '/llm.example.com/v1/messages', { headers: { 'x-api-key': pass, 'content-type': 'application/json' }, body })
      check(r.status === 200, `got ${r.status} ${r.refusal ?? ''}`)
      const got = up.seen.find(x => x.host === 'llm.example.com')
      check(got && got.body.toString('utf8') === body, 'the body did not reach the upstream byte for byte')
      const sent = got.headers.findIndex((h, i) => i % 2 === 0 && h.toLowerCase() === 'x-api-key')
      check(sent >= 0 && got.headers[sent + 1] === key.value, 'the site did not get the value')
      const line = lines().slice(before).map(JSON.parse).find(l => l.decision === 'forward')
      check(line?.name === 'PASS_KEY' && line.body_handles === 2, `the forward line has body_handles ${line?.body_handles}, not 2`)
      // Without a body handle, the line has no count.
      const before2 = lines().length
      await A.call('POST', '/llm.example.com/v1/messages', { headers: { 'x-api-key': pass, 'content-type': 'application/json' }, body: '{"messages":[]}' })
      const line2 = lines().slice(before2).map(JSON.parse).find(l => l.decision === 'forward')
      check(line2 && line2.body_handles === undefined, 'a forward with no handle in its body has body_handles')
      for (const [what, path, headers] of [
        ['the same body with a key that refuses them', '/api.github.com/repos/kegolk/x', { authorization: `Bearer ${gh}` }],
        ['no handle in the headers', '/llm.example.com/v1/messages', {}],
        ['a second handle in the headers', '/llm.example.com/v1/messages', { 'x-api-key': pass, 'x-other': gh }]]) {
        up.clear()
        const x = await A.call('POST', path, { headers: { ...headers, 'content-type': 'application/json' }, body })
        check(x.refusal === 'handle-outside-site', `${what}: got ${x.status} ${x.refusal ?? ''}`)
        check(!up.seen.length, `${what}: something reached the upstream`)
      }
      const m = await A.manifest()
      check(m.keys.find(k => k.name === 'PASS_KEY')?.body_handles === 'pass' && m.keys.every(k => k.name === 'PASS_KEY' || k.body_handles === undefined), 'the manifest does not show body_handles "pass" on that key alone')
      for (const bad of ['maybe', true, ['pass']]) {
        check(!(await ctx.starts([{ name: 'BAD_PASS', value: plant(), locations: ['https://llm.example.com'], body_handles: bad }])), `started with body_handles ${JSON.stringify(bad)}`)
      }
    }],
    ['C24', 'a relay gives its manifest only with a grant and a proof, and lists only the keys the grant names', async () => {
      const bare = await C.call('GET', '/.well-known/stand-in')
      check(bare.status === 401 && bare.refusal === 'consumer-proof', `a relay manifest without a grant got ${bare.status} ${bare.refusal ?? ''}`)
      const { m, status } = await relayManifest()
      check(status === 200, `a relay manifest with a grant and a proof got ${status}`)
      check(m.keys.length === 1 && m.keys[0].name === 'PLAIN_KEY' && m.keys[0].handle, 'the relay manifest did not list exactly the granted key')
    }],
    ['R10', 'a relay refuses a handle that comes without a grant', async () => {
      up.clear()
      const r = await C.call('GET', '/plain.example.com/x', { headers: bearer((await relayManifest()).m.keys[0].handle) })
      check(r.status === 401 && r.refusal === 'consumer-proof', `got ${r.status} ${r.refusal}`)
      check(up.seen.length === 0, 'something reached the upstream')
    }],
    ['B1', 'black-box property: 1500 generated requests never put a value anywhere but its site, toward its origin, within its scope', async () => {
      const m = await A.manifest()
      const keys = Object.fromEntries(m.keys.map(k => [k.name, k]))
      let seed = 20261028
      const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff }
      const pick = l => l[Math.floor(rnd() * l.length)]
      const hosts = ['api.github.com', 'api.openai.com', 'api.example.com', 'evil.example', 'API.GITHUB.COM', 'grant.example.com', 'api.github.com.evil.example']
      const targets = ['/user', '/users/x', '/repos/kegolk/x', '/repos/../orgs', '/v1/models', '/v1/items', '/repos/kegolk/x?_method=DELETE', '/a/%2e%2e/b', '/', '/orgs']
      const names = ['GITHUB_TOKEN', 'OPENAI_API_KEY', 'X_KEY', 'GRANT_KEY']
      up.clear()
      const own = { GITHUB_TOKEN: ['api.github.com', '/repos/kegolk/x'], OPENAI_API_KEY: ['api.openai.com', '/v1/models'], X_KEY: ['api.example.com', '/v1/x'], GRANT_KEY: ['grant.example.com', '/v1/items'] }
      for (let i = 0; i < 1500; i++) {
        const name = pick(names), k = keys[name], near = rnd() < 0.5
        const hv = k.site.prefix + k.handle
        const where = pick(['site', 'site', 'site', 'other', 'lower'])
        const headers = where === 'site' ? { [k.site.header]: k.site.template.replace('{secret}', hv) } : where === 'other' ? { 'x-token': hv } : { [k.site.header.toLowerCase()]: k.site.template.toLowerCase().replace('{secret}', hv) }
        if (rnd() < 0.1) headers['x-http-method-override'] = 'DELETE'
        const host = near && rnd() < 0.8 ? own[name][0] : pick(hosts), target = near && rnd() < 0.6 ? own[name][1] : pick(targets)
        await A.call(pick(['GET', 'GET', 'POST', 'DELETE']), `/${host}${target}`, { headers, body: rnd() < 0.2 ? '{"a":1}' : undefined, quiet: true })
      }
      let carried = 0
      for (const rec of up.seen) {
        for (const [name, v] of Object.entries(ctx.values)) {
          const at = []
          for (let j = 0; j < rec.headers.length; j += 2) if (rec.headers[j + 1].includes(v)) at.push(rec.headers[j].toLowerCase())
          if (rec.target.includes(v) || rec.body.includes(v)) at.push('elsewhere')
          if (!at.length) continue
          carried++
          const k = keys[name]
          check(at.length === 1 && at[0] === k.site.header.toLowerCase(), `${name} went outside its site`)
          check(k.locations.includes(`https://${rec.host}`), `${name} went to a host it is not bound to`)
          check(!k.actions?.length || k.actions.includes(rec.method), `${name} went out with a method outside its scope`)
          const p = rec.target.split('?')[0]
          check(!k.paths?.length || k.paths.some(s => p === s || p.startsWith(s.endsWith('/') ? s : s + '/')), `${name} went out on a path outside its scope`)
        }
      }
      check(carried > 100, `the generator reached too few forwards with a value (${carried})`)
    }],
    ['C42', 'a Basic site: git\'s login goes out with the value as the password; a Basic-encoded handle is found in any header; a gzip body is read as it decompresses and sent as it was', async () => {
      const h = await A.handle('BASIC_KEY'), key = A.config.keys.find(k => k.name === 'BASIC_KEY'), gh = await A.handle('GITHUB_TOKEN')
      const basic = (user, secret) => 'Basic ' + Buffer.from(`${user}:${secret}`).toString('base64')
      const auth = rec => { for (let i = 0; i < rec.headers.length; i += 2) if (rec.headers[i].toLowerCase() === 'authorization') return rec.headers[i + 1] }
      const pkt = '0032want 0123456789012345678901234567890123456789\n00000009done\n'
      up.clear()
      const r = await A.call('POST', '/git.example.com/o/r.git/git-upload-pack', { headers: { authorization: basic('x-access-token', h), 'content-type': 'application/x-git-upload-pack-request' }, body: pkt })
      check(r.status === 200, `got ${r.status} ${r.refusal ?? ''}`)
      const got = up.seen.find(x => x.host === 'git.example.com')
      check(got && auth(got) === basic('x-access-token', key.value), 'the upstream did not get Basic with the value as the password')
      check(!JSON.stringify(got.headers).includes(h) && got.body.toString() === pkt, 'the handle went upstream, or the body changed')
      // git compresses its fetch requests: taken on a Basic site, read as it decompresses, sent byte for byte.
      const gz = gzipSync(Buffer.from(pkt.repeat(40)))
      up.clear()
      const z = await A.call('POST', '/git.example.com/o/r.git/git-upload-pack', { headers: { authorization: basic('x-access-token', h), 'content-type': 'application/x-git-upload-pack-request', 'content-encoding': 'gzip' }, body: gz })
      check(z.status === 200, `a gzip body: got ${z.status} ${z.refusal ?? ''}`)
      const zgot = up.seen.find(x => x.host === 'git.example.com')
      check(zgot && Buffer.compare(zgot.body, gz) === 0, 'the gzip body did not go upstream as it was sent')
      for (const [what, path, headers, body, code] of [
        ['another username', '/git.example.com/o/r.git/info/refs', { authorization: basic('git', h) }, undefined, 'site-shape'],
        ['the handle and more', '/git.example.com/o/r.git/info/refs', { authorization: basic('x-access-token', h + ' ') }, undefined, 'site-shape'],
        ['the handle as Bearer', '/git.example.com/o/r.git/info/refs', { authorization: `Bearer ${h}` }, undefined, 'site-shape'],
        ['a Bearer key\'s handle in Basic', '/api.github.com/user', { authorization: basic('x-access-token', gh) }, undefined, 'site-shape'],
        ['a Basic handle in another header', '/git.example.com/o/r.git/info/refs', { 'x-login': basic('x-access-token', h) }, undefined, 'handle-outside-site'],
        ['a Basic handle in Proxy-Authorization', '/git.example.com/o/r.git/info/refs', { 'proxy-authorization': basic('x-access-token', h) }, undefined, 'handle-outside-site'],
        ['basic in lower case in another header', '/git.example.com/o/r.git/info/refs', { authorization: basic('x-access-token', h), 'x-login': basic('u', gh).replace('Basic', 'basic') }, undefined, 'one-handle'],
        ['a handle inside a gzip body', '/git.example.com/o/r.git/git-upload-pack', { authorization: basic('x-access-token', h), 'content-encoding': 'gzip' }, gzipSync(`have ${gh}\n`), 'handle-outside-site'],
        ['a method override inside a gzip body', '/git.example.com/o/r.git/git-upload-pack', { authorization: basic('x-access-token', h), 'content-encoding': 'gzip', 'content-type': 'application/json' }, gzipSync('{"_method":"DELETE"}'), 'method-override'],
        ['gzip that does not decompress', '/git.example.com/o/r.git/git-upload-pack', { authorization: basic('x-access-token', h), 'content-encoding': 'gzip' }, Buffer.from('not gzip'), 'encoded-body'],
        ['gzip twice', '/git.example.com/o/r.git/git-upload-pack', { authorization: basic('x-access-token', h), 'content-encoding': 'gzip, gzip' }, gzipSync(gzipSync(pkt)), 'encoded-body'],
        // Only what every upstream reads the same way: one member, nothing after it (zlib drops what follows a zero byte).
        ['a second gzip member after zero bytes', '/git.example.com/o/r.git/git-upload-pack', { authorization: basic('x-access-token', h), 'content-encoding': 'gzip' }, Buffer.concat([gzipSync(pkt), Buffer.alloc(4), gzipSync(`have ${gh}\n`)]), 'encoded-body'],
        ['two gzip members', '/git.example.com/o/r.git/git-upload-pack', { authorization: basic('x-access-token', h), 'content-encoding': 'gzip' }, Buffer.concat([gzipSync(pkt), gzipSync(pkt)]), 'encoded-body'],
        ['a gzip member with a file name', '/git.example.com/o/r.git/git-upload-pack', { authorization: basic('x-access-token', h), 'content-encoding': 'gzip' }, Buffer.concat([Buffer.from([0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3]), Buffer.from('a\0'), gzipSync(pkt).subarray(10)]), 'encoded-body'],
        ['gzip on a header site', '/api.github.com/repos/kegolk/x', { authorization: `Bearer ${gh}`, 'content-encoding': 'gzip' }, gzipSync('{}'), 'encoded-body']]) {
        up.clear()
        const x = await A.call(body ? 'POST' : 'GET', path, { headers, body })
        check(x.refusal === code, `${what}: got ${x.status} ${x.refusal ?? ''}, not ${code}`)
        check(!up.seen.length, `${what}: something reached the upstream`)
      }
      // Proxy-Authorization is for the swap point's hop: never sent on, with a handle or without.
      up.clear()
      const pa = await A.call('GET', '/git.example.com/o/r.git/info/refs', { headers: { authorization: basic('x-access-token', h), 'proxy-authorization': 'Basic eDp5' } })
      const pa2 = await A.call('GET', '/git.example.com/o/r.git/info/refs', { headers: { 'proxy-authorization': 'Basic eDp5' } })
      check(pa.status === 200 && pa2.status === 200 && up.seen.length === 2, `a Proxy-Authorization with no handle: got ${pa.status} ${pa.refusal ?? ''}, ${pa2.status} ${pa2.refusal ?? ''}`)
      check(!up.seen.some(x => x.headers.some((v, i) => i % 2 === 0 && v.toLowerCase() === 'proxy-authorization')), 'Proxy-Authorization went upstream')
      const m = await A.manifest()
      check(JSON.stringify(m.keys.find(k => k.name === 'BASIC_KEY')?.site) === '{"basic":{"username":"x-access-token"}}', 'the manifest site is not {basic: {username}}')
      for (const bad of [{ basic: { username: 'a:b' } }, { basic: { username: '' } }, { basic: { username: 'x', realm: 'y' } }, { basic: { username: 'x' }, header: 'Authorization' }, { basic: 'x' }]) {
        check(!(await ctx.starts([{ name: 'BAD_BASIC', value: plant(), locations: ['https://git.example.com'], site: bad }])), `started with the site ${JSON.stringify(bad)}`)
      }
      check(!(await ctx.starts([{ name: 'BAD_BASIC', value: plant() + '\n', locations: ['https://git.example.com'], site: { basic: { username: 'x' } } }])), 'started with a Basic value holding a line break')
    }],
    // A key whose site the swap point computes (SigV4, Basic, minted) must never leave in a plain header: its value
    // would go out as a bearer token. Every other shape of its handle is refused, and nothing reaches the upstream
    // or a token endpoint.
    ['C43', 'a SigV4, Basic or minted key\'s handle in any other shape (Bearer, bare, another header, another site\'s login, the query) is refused, and neither the value nor a minted token goes out', async () => {
      const b64 = x => Buffer.from(x).toString('base64')
      const keys = [['AWS_S3', 's3.eu-central-1.amazonaws.com', 'SigV4'], ['BASIC_KEY', 'git.example.com', 'Basic'], ['MINT_REFRESH', 'mint.example', 'Bearer'], ['MINT_GITHUB', 'mint.example', 'Bearer']]
      for (const [name, host, own] of keys) {
        const h = await A.handle(name), v = ctx.values[name] ?? A.config.keys.find(k => k.name === name).value
        const shapes = [
          ['Bearer', { authorization: `Bearer ${h}` }],
          ['bare', { authorization: h }],
          ['token', { authorization: `token ${h}` }],
          ['another header', { 'x-api-key': h }],
          ['Basic', { authorization: `Basic ${b64('x-access-token:' + h)}` }],
          ['SigV4', { authorization: `AWS4-HMAC-SHA256 Credential=${h}/20261029/eu-central-1/s3/aws4_request, SignedHeaders=host, Signature=${'0'.repeat(64)}` }],
          ['the query', {}, `?access_token=${h}`]].filter(([what]) => what !== own)
        for (const [what, headers, query = ''] of shapes) {
          up.clear()
          const r = await A.call('GET', `/${host}/x${query}`, { headers })
          check(r.status >= 400 && ['site-shape', 'handle-outside-site'].includes(r.refusal), `${name} as ${what}: got ${r.status} ${r.refusal ?? ''}`)
          check(!up.seen.length, `${name} as ${what}: something reached the upstream or a token endpoint`)
          check(!JSON.stringify(up.seen).includes(v), `${name} as ${what}: the value went out`)
        }
      }
    }],
    // Header values are bytes (obs-text included): every implementation trims only spaces and tabs and folds only
    // A to Z, or a no-break space or a Latin-1 capital reads one way here and another there (16.15).
    ['C44', 'header values are read as bytes: only spaces and tabs are trimmed and only A to Z fold, every Content-Encoding member and every charset counts, and a SigV4 site signs ASCII headers only', async () => {
      const h = await A.handle('GITHUB_TOKEN'), hb = await A.handle('BASIC_KEY')
      const basic = (user, secret) => 'Basic ' + Buffer.from(`${user}:${secret}`).toString('base64')
      const gz = gzipSync('0032want 0123456789012345678901234567890123456789\n00000009done\n')
      for (const [what, path, headers, body, code] of [
        ['Content-Encoding identity and a no-break space', '/api.github.com/repos/kegolk/x', { ...bearer(h), 'content-encoding': 'identity\xa0' }, '{}', 'encoded-body'],
        ['a second charset', '/api.github.com/repos/kegolk/x', { ...bearer(h), 'content-type': 'application/json; charset=utf-8; charset=utf-16le' }, '{}', 'encoded-body'],
        ['an empty charset', '/api.github.com/repos/kegolk/x', { ...bearer(h), 'content-type': 'application/json; charset=' }, '{}', 'encoded-body'],
        ['a charset and a no-break space', '/api.github.com/repos/kegolk/x', { ...bearer(h), 'content-type': 'application/json; charset=utf-8\xa0' }, '{}', 'encoded-body'],
        ['gzip and a no-break space on a Basic site', '/git.example.com/o/r.git/git-upload-pack', { authorization: basic('x-access-token', hb), 'content-encoding': 'gzip\xa0' }, gz, 'encoded-body'],
        ['identity twice', '/api.github.com/repos/kegolk/x', { ...bearer(h), 'content-encoding': 'identity, identity' }, '{}', 200],
        ['a quoted charset in capitals', '/api.github.com/repos/kegolk/x', { ...bearer(h), 'content-type': 'application/json; Charset="UTF-8"' }, '{}', 200],
        ['GZIP in capitals on a Basic site', '/git.example.com/o/r.git/git-upload-pack', { authorization: basic('x-access-token', hb), 'content-encoding': 'GZIP' }, gz, 200]]) {
        up.clear()
        const r = await A.call('POST', path, { headers, body })
        if (code === 200) check(r.status === 200 && up.seen.length === 1, `${what}: got ${r.status} ${r.refusal ?? ''}`)
        else check(r.refusal === code && !up.seen.length, `${what}: got ${r.status} ${r.refusal ?? ''}, not ${code}`)
      }
      // rqh binds Content-Type trimmed of spaces and tabs and folded in A to Z only, the same bytes on both sides.
      const g = root()
      for (const [what, type, proofType, ok] of [
        ['a Latin-1 capital in the type', 'application/json; x=\xc0', 'application/json; x=\xc0', true],
        ['the proof folds a Latin-1 capital', 'application/json; x=\xc0', 'application/json; x=\xe0', false],
        ['a no-break space after the type', 'application/json\xa0', 'application/json', false],
        ['the type in capitals', 'Application/JSON', 'application/json', true]]) {
        const r = await remote(A, { ...g, method: 'POST', body: '{"t":"ok"}', type, proofType })
        check(ok ? r.status === 200 : r.refusal === 'consumer-proof', `${what}: got ${r.status} ${r.refusal ?? ''}`)
      }
      // A SigV4 site signs Content-Type and x-amz-* as AWS reads them, in ASCII: any other byte is refused.
      const s3 = await A.handle('AWS_S3'), v4 = { authorization: `AWS4-HMAC-SHA256 Credential=${s3}/20261029/eu-central-1/s3/aws4_request, SignedHeaders=host, Signature=${'0'.repeat(64)}` }
      for (const [what, headers, ok] of [['a no-break space in a signed Content-Type', { 'content-type': 'application/json\xa0' }, false], ['a Latin-1 letter in S3 metadata', { 'x-amz-meta-name': 'caf\xe9' }, false], ['ASCII metadata', { 'content-type': 'Application/JSON', 'x-amz-meta-name': 'cafe' }, true]]) {
        up.clear()
        const r = await A.call('PUT', '/s3.eu-central-1.amazonaws.com/b/k', { headers: { ...v4, ...headers }, body: '{}' })
        check(ok ? r.status === 200 && up.seen.length === 1 : r.refusal === 'site-shape' && !up.seen.length, `${what}: got ${r.status} ${r.refusal ?? ''}`)
      }
      // Duplicate Content-Type headers are refused (bad-request) so rqh and body checks never diverge.
      up.clear()
      const dupCT = await raw(A.url, 'POST /api.github.com/repos/kegolk/x HTTP/1.1', [`Authorization: Bearer ${h}`, 'Content-Type: application/json', 'Content-Type: text/plain'], '{}')
      check(dupCT.status === 400 && dupCT.refusal === 'bad-request' && !up.seen.length, `duplicate Content-Type: got ${dupCT.status} ${dupCT.refusal ?? ''}`)
    }],
    // Hop-by-hop headers are for the swap point's hop (RFC 9110 7.6.1): `Expect` and every header `Connection` names
    // are dropped before the decision, so the request is judged as it goes on (16.15).
    ['C45', 'Expect and the headers Connection names are dropped before the decision; an upgrade is still refused', async () => {
      const h = await A.handle('GITHUB_TOKEN'), v = ctx.values.GITHUB_TOKEN ?? A.config.keys.find(k => k.name === 'GITHUB_TOKEN').value
      const auth = () => up.seen[0]?.headers.find((y, i) => i % 2 === 1 && up.seen[0].headers[i - 1].toLowerCase() === 'authorization')
      const names = () => (up.seen[0]?.headers ?? []).filter((y, i) => i % 2 === 0).map(y => y.toLowerCase())
      for (const [what, line, headers, body, want] of [
        ['Expect: 100-continue on a POST', 'POST /api.github.com/repos/kegolk/x HTTP/1.1', [`Authorization: Bearer ${h}`, 'Expect: 100-continue', 'Content-Type: application/json'], '{"title":"ok"}', 'value'],
        ['a header Connection names', 'GET /api.github.com/repos/kegolk/x HTTP/1.1', [`Authorization: Bearer ${h}`, 'Connection: x-foo, keep-alive', 'X-Foo: 1', 'Keep-Alive: timeout=5'], '', 'value'],
        ['a second handle in a header Connection names', 'GET /api.github.com/repos/kegolk/x HTTP/1.1', [`Authorization: Bearer ${h}`, 'Connection: X-Token', `X-Token: ${h}`], '', 'value'],
        ['the site header named in Connection', 'GET /api.github.com/repos/kegolk/x HTTP/1.1', [`Authorization: Bearer ${h}`, 'Connection: authorization'], '', 'none'],
        ['upgrade after a no-break space in Connection, no Upgrade header', 'GET /api.github.com/repos/kegolk/x HTTP/1.1', [`Authorization: Bearer ${h}`, 'Connection: \xa0upgrade'], '', 'value']]) {
        up.clear()
        const r = await raw(A.url, line, headers, body)
        const ok = /(?:^|\r\n\r\n)HTTP\/1\.1 200 /.test(r.text)
        check(ok && up.seen.length === 1, `${what}: got ${r.status} ${r.refusal ?? ''}, ${up.seen.length} upstream`)
        check(!names().some(n => ['expect', 'x-foo', 'keep-alive', 'x-token'].includes(n)), `${what}: a hop-by-hop header went upstream: ${names().join(' ')}`)
        check(want === 'value' ? auth() === `Bearer ${v}` : auth() === undefined && !JSON.stringify(up.seen).includes(v), `${what}: Authorization upstream was not ${want === 'value' ? 'the value' : 'absent'}`)
      }
      up.clear()
      const u = await raw(A.url, 'GET /api.github.com/repos/kegolk/x HTTP/1.1', [`Authorization: Bearer ${h}`, 'Connection: x-foo, Upgrade', 'Upgrade: websocket'])
      check(u.refusal === 'bad-request' && !up.seen.length, `an upgrade named in Connection with other names: got ${u.status} ${u.refusal ?? ''}`)
    }],
    // A body in a coding the swap point does not decode is bytes the scrub cannot read: the value would reach the
    // consumer compressed (16.15). gzip, x-gzip and deflate, one coding, are decoded and scrubbed; any other is withheld.
    ['C46', 'a response in a coding the swap point does not decode (zstd, br, a list, two headers, an unknown name) is withheld; gzip, x-gzip and deflate are decoded and scrubbed', async () => {
      const h = await A.handle('GITHUB_TOKEN'), v = ctx.values.GITHUB_TOKEN ?? A.config.keys.find(k => k.name === 'GITHUB_TOKEN').value
      const { brotliDecompressSync, zstdDecompressSync, gunzipSync, inflateSync } = await import('node:zlib')
      const readable = b => [x => x, brotliDecompressSync, zstdDecompressSync, gunzipSync, inflateSync, x => gunzipSync(gunzipSync(x))].some(d => { try { return d(b).toString('latin1').includes(v) } catch { return false } })
      for (const [form, decoded] of [['gzip', true], ['x-gzip', true], ['deflate', true], ['zstd', false], ['br', false], ['x-br', false], ['gzip-nbsp', false], ['gzip-twice', false], ['gzip-identity', false], ['two-headers', false]]) {
        const r = await raw(A.url, `GET /api.github.com/repos/kegolk/coded?form=${form} HTTP/1.1`, [`Authorization: Bearer ${h}`])
        const i = r.text.indexOf('\r\n\r\n'), head = r.text.slice(0, i).toLowerCase(), body = Buffer.from(rawBody(r.text), 'latin1')
        check(r.status === 200 && !readable(body), `${form}: got ${r.status}, the value ${readable(body) ? 'is readable' : 'is not readable'} in the body`)
        if (decoded) check(body.toString().includes('[secret GITHUB_TOKEN]') && !/\r\ncontent-encoding:/.test(head), `${form}: the body was not sent decoded and scrubbed`)
        else check(/\r\nsti-notice: [^\r]*body-withheld/.test(head) && body.length === 0, `${form}: the body was not withheld`)
      }
    }],
    // Section 8.2: a pass is a standing approval the approver holds. The swap point takes its id into the receipt, never
    // remembers its answer (so a pass revoked at the approver stops the very next request), and never lets one approve a
    // key marked "always ask".
    ['C47', 'a pass answer is approved once and its id is in the receipt; it is never remembered, so a revoked pass stops the next request; it never approves an always-ask key, whose answers are never remembered and which needs approval writes or each', async () => {
      const PASS = '3f9c0a7e51d2b864'
      const tail = () => readFileSync(A.config.receipts.path, 'utf8').trim().split('\n').map(JSON.parse).filter(l => l.decision !== 'notice')
      const e = await A.handle('EACH_KEY'), read = () => A.call('GET', '/each.example.com/v1/pass?x=1', { headers: bearer(e) })
      approver.cards = []
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest, pass: PASS, remember: 600, uses: 20 } })
      check((await read()).status === 200, 'a pass answer was refused')
      const fwd = tail().at(-1)
      check(fwd.decision === 'forward' && fwd.pass === PASS && fwd.approved === approver.cards[0].digest, 'the receipt does not carry the pass id')
      // Revoked at the approver: the next identical read is a new card, and the denial holds.
      approver.answer = c => ({ body: { decision: 'deny', digest: c.digest } })
      check((await read()).refusal === 'approval-denied' && approver.cards.length === 2, 'a pass answer was remembered past its revocation')
      // A pass id that is not 16 lowercase hex digits is not written.
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest, pass: 'NOT-A-PASS' } })
      check((await read()).status === 200 && tail().at(-1).pass === undefined, 'a malformed pass id reached the receipt')
      const a = await A.handle('ALWAYS_KEY'), always = () => A.call('GET', '/always.example.com/v1/x', { headers: bearer(a) })
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest, pass: PASS } })
      check((await always()).refusal === 'approval-denied', 'a pass approved an always-ask key')
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest } })
      check((await always()).status === 200, 'the person could not approve an always-ask key')
      // A person's own answer for an always-ask key is not remembered either, whatever `remember` says.
      approver.answer = c => ({ body: { decision: 'allow', digest: c.digest, remember: 600, uses: 20 } })
      check((await always()).status === 200, 'the person could not approve an always-ask key with remember')
      const seen = approver.cards.length
      approver.answer = c => ({ body: { decision: 'deny', digest: c.digest } })
      check((await always()).refusal === 'approval-denied' && approver.cards.length === seen + 1, 'an answer for an always-ask key was remembered')
      approver.answer = () => ({ status: 408 })
      // "Always ask" with no card to ask on promises nothing: it stops the start unless approval is writes or each.
      const k = { name: 'K', value: plant(), locations: ['https://k.example.com'], always_ask: true }
      check(!(await ctx.starts([k])), 'started with always_ask and no approval')
      check(!(await ctx.starts([{ ...k, approval: 'none' }])), 'started with always_ask and approval none')
      check(await ctx.starts([{ ...k, approval: 'writes' }]) && await ctx.starts([{ ...k, approval: 'each' }]), 'always_ask with writes or each did not start')
    }],
    // Section 8: a card can be open for minutes. What the custodian or the clock changed in the meantime counts: the
    // request goes out under the policy in force when it goes out (G10), or not at all.
    ['C48', 'what changed while an approval card was open counts: a link revoked or run out, a handle rotated or expired, a key expired, the hours over; nothing is sent, the limits get their place back, and the receipt keeps the approval', async () => {
      const at = (h, o = {}) => ({ value: plant(), locations: [`https://${h}.example.com`], approval: 'each', ...o })
      // The clock is set to noon tomorrow (UTC), so the hours can end while a card is open.
      const noon = (Math.floor(Date.now() / 86400_000) + 1) * 86400 + 12 * 3600
      const L = await ctx.fresh('L', {
        deviceKeys: [device.jwk], handleTTL: 600,
        keys: [{ name: 'LATE_KEY', ...at('late') }, { name: 'LATE_ONE', ...at('one', { limits: { quota: 1 } }) }, { name: 'LATE_EXP', ...at('exp', { exp: noon + 300 }) }, { name: 'LATE_HOURS', ...at('hours', { limits: { hours: '09-22', tz: 'Asia/Tokyo' } }) },
          { name: 'LATE_AWS', ...at('aws', { site: { sigv4: { access_key_id: 'AKIDCONFORMANCE0001', region: 'eu-central-1', service: 'execute-api' } } }) }],
      })
      try {
        let t = noon, seq = 0
        const clock = async to => { t = to; await L.control('clock', { now: to }) }
        const tail = () => readFileSync(L.config.receipts.path, 'utf8').trim().split('\n').map(JSON.parse).filter(l => ['forward', 'refuse'].includes(l.decision)).at(-1)
        // The person says yes after `fn` has run: signed then, on the clock as it is then.
        const during = fn => { approver.cards = []; approver.answer = async c => { await fn(c); return { body: { jws: signApproval({ key: device, audience: L.audience, digest: c.digest, now: t }) } } } }
        const grant = (o = {}) => { const k = newKey(); return { key: k, chain: issue({ custodian, audience: L.audience, holder: k.jwk, agent: 'late', details: [{ identifier: 'LATE_KEY', locations: ['https://late.example.com'], ...o.detail }], ttl: o.ttl, now: t }) } }
        const send = async (name, host, g) => L.call('POST', `/${host}.example.com/pay`, {
          body: '1', headers: { ...bearer(await L.handle(name)), 'content-type': 'application/json', ...(g ? { 'sti-grant': g.chain, dpop: prove({ key: g.key, method: 'POST', url: `${L.publicURL}/${host}.example.com/pay`, chain: g.chain, body: Buffer.from('1'), contentType: 'application/json', now: t }) } : {}) },
        })
        const revoke = jtis => L.statement(signJWS({ typ: 'sti-revocation+jwt' }, { iss: custodian.id, aud: L.audience, iat: Math.floor(t), seq: ++seq, revoked: jtis }, custodian.privateKey))
        const jti = g => peekJWS(g.chain.split('~').at(-1)).claims.jti
        const judge = (what, r, code) => {
          check(r.refusal === code && up.seen.length === 0, `${what} while the card was open: got ${r.status} ${r.refusal ?? ''}, ${up.seen.length} sent (want ${code}, none)`)
          check(approver.cards.length === 1, `${what}: ${approver.cards.length} cards, not 1`)
          const l = tail()
          check(l.decision === 'refuse' && l.code === code && l.approved === approver.cards[0].digest && typeof l.approval === 'string', `${what}: the receipt does not hold the refusal with the approval that was given`)
        }
        await clock(noon)
        // Controls: nothing changed; and a person who takes more than two minutes, whose signature is fresh when it comes.
        let g = grant()
        up.clear(); during(() => {})
        check((await send('LATE_KEY', 'late', g)).status === 200 && up.seen.length === 1, 'an approved request with nothing changed was refused')
        up.clear(); during(() => clock(noon + 130))
        const slow = await send('LATE_KEY', 'late', g)
        check(slow.status === 200 && up.seen.length === 1, `an approval signed 130 seconds after the card opened: got ${slow.status} ${slow.refusal ?? ''}`)

        // A SigV4 signature carries the time it goes out, not the time it was asked for.
        await clock(noon)
        const aws = await L.handle('LATE_AWS')
        up.clear(); during(() => clock(noon + 590))
        const signed = await L.call('POST', '/aws.example.com/pay', { body: '1', headers: { authorization: `AWS4-HMAC-SHA256 Credential=${aws}/20260101/eu-central-1/execute-api/aws4_request, SignedHeaders=host, Signature=${'0'.repeat(64)}` } })
        const names = up.seen[0]?.headers ?? [], date = String(names[names.findIndex(h => h.toLowerCase() === 'x-amz-date') + 1] ?? '').replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/, '$1-$2-$3T$4:$5:$6Z')
        check(signed.status === 200 && Math.abs(Date.parse(date) / 1000 - (noon + 590)) <= 5, `a SigV4 request approved ten minutes later: got ${signed.status} ${signed.refusal ?? ''}, signed for ${date}`)

        await clock(noon)
        g = grant()
        const sub = newKey(), child = { key: sub, chain: derive({ chain: g.chain, holderKey: g.key.privateKey, child: sub.jwk, agent: 'late-sub', details: [{ identifier: 'LATE_KEY', locations: ['https://late.example.com'], actions: ['POST'] }], now: t }) }
        up.clear(); during(() => revoke([jti(g)]))
        judge('the parent link was revoked', await send('LATE_KEY', 'late', child), 'consumer-proof')
        const short = grant({ ttl: 60 })
        up.clear(); during(() => clock(noon + 61))
        judge('the grant ran out', await send('LATE_KEY', 'late', short), 'consumer-proof')
        await clock(noon + 3590)
        const late = grant({ detail: { limits: { hours: '12-13', tz: 'UTC' } } })
        up.clear(); during(() => clock(noon + 3601))
        judge('the hours of the grant ended', await send('LATE_KEY', 'late', late), 'outside-hours')
        // 22:00 in Tokyo (no summer time) is 13:00 UTC: the hours are read in the key's own time zone here too.
        await clock(noon + 3590)
        up.clear(); during(() => clock(noon + 3601))
        judge('the hours of the key ended', await send('LATE_HOURS', 'hours'), 'outside-hours')
        await clock(noon + 299)
        up.clear(); during(() => clock(noon + 301))
        judge('the key expired', await send('LATE_EXP', 'exp'), 'expired')
        await clock(noon + 7200)
        up.clear(); during(() => clock(noon + 7200 + 601))
        judge('the handle expired', await send('LATE_KEY', 'late'), 'expired')
        up.clear(); during(() => L.control('rotate', { name: 'LATE_KEY' }))
        judge('the handle was rotated', await send('LATE_KEY', 'late'), 'unknown-handle')
        // What was not sent took nothing from the limits: a quota of one still has its one.
        up.clear(); during(() => L.control('rotate', { name: 'LATE_ONE' }))
        judge('the handle was rotated', await send('LATE_ONE', 'one'), 'unknown-handle')
        during(() => {})
        const one = await send('LATE_ONE', 'one'), two = await send('LATE_ONE', 'one')
        check(one.status === 200 && two.refusal === 'quota' && up.seen.length === 1, `a quota of one after a request that was not sent: ${one.status} ${one.refusal ?? ''}, then ${two.status} ${two.refusal ?? ''}`)
      } finally { L.stop(); approver.answer = () => ({ status: 408 }) }
    }],
    // Section 9, Restarts: the log is what a swap point remembers by. What it took before it stopped still counts after.
    ['C49', 'a restart forgets nothing it was told or has used: a revoked link, the device list and each seq, an approval and a proof used once; another custodian\'s statements do not count', async () => {
      const key = { name: 'KEEP_KEY', value: plant(), locations: ['https://keep.example.com'], approval: 'writes' }
      const next = newKey(), now = () => Math.floor(Date.now() / 1000)
      let Q = await ctx.fresh('Q', { keys: [key], deviceKeys: [device.jwk] })
      const restart = async (o = {}) => { const head = await Q.control('receipts-head'); Q.stop(); Q = await ctx.again({ ...Q, config: { ...Q.config, ...o } }, { head }); check(Q, `did not start again on its own log and head (${ctx.againError})`) }
      const grant = () => { const k = newKey(); return { key: k, chain: issue({ custodian, audience: Q.audience, holder: k.jwk, agent: 'keep', details: [{ identifier: 'KEEP_KEY', locations: ['https://keep.example.com'] }] }) } }
      const proofFor = (g, target = '/x') => prove({ key: g.key, method: 'GET', url: `${Q.publicURL}/keep.example.com${target}`, chain: g.chain })
      const read = async (g, proof = proofFor(g)) => Q.call('GET', '/keep.example.com/x', { headers: { ...bearer(await Q.handle('KEEP_KEY')), 'sti-grant': g.chain, dpop: proof } })
      const pay = async (body = '1') => Q.call('POST', '/keep.example.com/pay', { headers: bearer(await Q.handle('KEEP_KEY')), body })
      const by = (k, o = {}) => { approver.answer = c => ({ body: { jws: signApproval({ key: k, audience: Q.audience, digest: c.digest, ...o }) } }) }
      const say = (typ, claims, signer = custodian) => signJWS({ typ }, { iss: custodian.id, aud: Q.audience, iat: now(), ...claims }, signer.privateKey)
      const jti = g => peekJWS(g.chain).claims.jti
      try {
        const good = grant(), bad = grant()
        // One proof that sent a request, one spent on a request that was refused (its handle was none).
        const sent = proofFor(good), spent = proofFor(good)
        check((await read(good, sent)).status === 200 && (await read(bad)).status === 200, 'a read under a grant was refused before the restart')
        check((await Q.call('GET', '/keep.example.com/x', { headers: { authorization: `Bearer ${mint('KEEP_KEY')}`, 'sti-grant': good.chain, dpop: spent } })).refusal === 'unknown-handle', 'a handle nobody issued was not refused')
        const revoked = say('sti-revocation+jwt', { seq: 7, revoked: [jti(bad)] })
        check((await Q.statement(revoked)).status === 200, 'the revocation list was refused')
        let saved, denied
        approver.answer = c => ({ body: { jws: saved = signApproval({ key: device, audience: Q.audience, digest: c.digest }) } })
        check((await pay()).status === 200, 'an approved write was refused before the restart')
        // An approval taken for the wrong request is used up too: here the one for a body of 3 answers the card for 2.
        const other = digestOf({ name: 'KEEP_KEY', consumer: 'local', method: 'POST', origin: 'https://keep.example.com', path: '/pay', body_sha256: sha(Buffer.from('3')) })
        approver.answer = () => ({ body: { jws: denied = signApproval({ key: device, audience: Q.audience, digest: other }) } })
        check((await pay('2')).refusal === 'approval-denied', 'an approval for another request counted')

        await restart()
        check((await read(good)).status === 200, 'a good grant was refused after the restart')
        up.clear()
        check((await read(bad)).refusal === 'consumer-proof', 'a revoked grant worked again after a restart')
        check((await read(good, sent)).refusal === 'consumer-proof', 'a proof that had sent a request was taken again after a restart')
        check((await read(good, spent)).refusal === 'consumer-proof', 'a proof spent on a refused request was taken again after a restart')
        approver.answer = () => ({ body: { jws: saved } })
        check((await pay()).refusal === 'approval-denied', 'a used approval was taken again after a restart')
        approver.answer = () => ({ body: { jws: denied } })
        check((await pay('3')).refusal === 'approval-denied', 'an approval used up on another request was taken after a restart')
        check((await Q.statement(revoked)).status === 400, 'a statement taken before the restart was taken again')
        check(up.seen.length === 0, `${up.seen.length} requests went out that should not have`)
        by(device)
        check((await pay()).status === 200, 'a fresh approval was refused after the restart')

        // The custodian takes the device away; the configuration still names it.
        const devices = say('sti-devices+jwt', { seq: 1, devices: [{ name: 'phone', jwk: next.jwk }] })
        check((await Q.statement(devices)).status === 200, 'the device list was refused')
        await restart()
        check((await pay()).refusal === 'approval-denied', 'a device the custodian removed could approve again after a restart')
        by(next)
        check((await pay()).status === 200, 'the device the custodian added could not approve after a restart')
        check((await Q.statement(say('sti-devices+jwt', { seq: 1, devices: [{ name: 'mac', jwk: device.jwk }] }))).status === 400, 'a device list with a seq already used was taken after a restart')
        const kept = readFileSync(Q.config.receipts.path, 'utf8').trim().split('\n').map(JSON.parse).filter(l => l.decision === 'statement').map(l => l.statement)
        check(kept.length === 2 && kept[0] === revoked && kept[1] === devices, 'the log does not hold each statement as it was signed')

        // Under another custodian none of it counts: neither its grants nor its devices are this one's.
        const heir = newKey()
        await restart({ custodian: { id: custodian.id, jwk: heir.jwk } })
        check((await pay()).refusal === 'approval-denied', 'a device list of the custodian before counted under a new one')
        by(device)
        check((await pay()).status === 200, 'the device of the configuration could not approve under a new custodian')
        check((await Q.statement(say('sti-devices+jwt', { seq: 1, devices: [{ name: 'phone', jwk: next.jwk }] }, heir))).status === 200, 'the new custodian could not start its own seq')
      } finally { Q?.stop(); approver.answer = () => ({ status: 408 }) }
    }],
    // Section 8: an agent that hangs up while the card is open sees no answer, asks again, and the user approves the same
    // write twice. So a yes that comes after the client left sends nothing.
    ['C50', 'a client that left while its card was open: a yes that comes after sends nothing, takes nothing from the limits and is on the receipt; one that waited gets its answer', async () => {
      const E = await ctx.fresh('E', { keys: [{ name: 'GONE_KEY', value: plant(), locations: ['https://gone.example.com'], approval: 'each', limits: { quota: 2 } }, { name: 'QUEUE_KEY', value: plant(), locations: ['https://queue.example.com'], approval: 'writes' }] })
      const wait = ms => new Promise(r => setTimeout(r, ms))
      try {
        const handle = await E.handle('GONE_KEY'), { hostname, port } = new URL(E.url)
        // The last decision: a notice about an answer may come a moment after the answer, when the next request is on its way.
        const last = () => { try { return readFileSync(E.config.receipts.path, 'utf8').trim().split('\n').map(JSON.parse).filter(l => l.decision !== 'notice').at(-1) ?? null } catch { return null } }
        // Sends the request on a connection of its own, leaves it with `leave` once the card is open, says yes 300 ms later,
        // and gives the receipt line that follows.
        const left = async (method, leave, next = '') => {
          up.clear(); approver.cards = []
          const before = last()?.n ?? -1
          const s = connect(Number(port), hostname)
          s.on('error', () => {}); s.resume()
          approver.answer = async c => { leave(s); await wait(300); return { body: { decision: 'allow', digest: c.digest, remember: 600 } } }
          s.write(`${method} /gone.example.com/pay HTTP/1.1\r\nHost: ${hostname}:${port}\r\nAuthorization: Bearer ${handle}\r\n${method === 'POST' ? 'Content-Length: 1\r\n\r\n1' : '\r\n'}${next}`)
          let l
          for (let i = 0; i < 50 && !((l = last())?.n > before); i++) await wait(100)
          await wait(200)
          s.destroy()
          check(l?.n > before, `${method}: no receipt within 5 s of the answer`)
          return l
        }
        for (const [how, leave] of [['closed its connection', s => s.destroy()], ['closed its side of the connection', s => s.end()], ['reset its connection', s => s.resetAndDestroy()]]) {
          const l = await left('POST', leave)
          check(up.seen.length === 0, `the client ${how} while the card was open, and the approved write went out`)
          check(approver.cards.length === 1 && l.decision === 'refuse' && l.code === 'approval-timeout' && l.approved === approver.cards[0].digest, `the client ${how}: the receipt says ${l.decision} ${l.code ?? ''}, not the refusal with the approval that was given`)
        }
        // The same with more on the connection than the one request: the next one, sent before the answer to this one,
        // and an earlier answer the client has not read yet when it closes its side.
        const next = `GET /.well-known/stand-in HTTP/1.1\r\nHost: ${hostname}:${port}\r\n\r\n`
        const l = await left('POST', s => s.destroy(), next)
        check(up.seen.length === 0 && l.code === 'approval-timeout', 'the client sent its next request and closed its connection while the card was open, and the approved write went out')
        const queue = await E.handle('QUEUE_KEY'), n = last().n
        up.clear(); approver.cards = []
        approver.answer = async c => { await wait(300); return { body: { decision: 'allow', digest: c.digest } } }
        const s = connect(Number(port), hostname), ask = (method, path, rest) => `${method} /queue.example.com${path} HTTP/1.1\r\nHost: ${hostname}:${port}\r\nAuthorization: Bearer ${queue}\r\n${rest}`
        let idle = 0, over = false
        s.on('error', () => {}); s.once('close', () => { over = true })
        s.write(ask('GET', '/large', '\r\n'))
        await new Promise(r => { s.once('readable', r); s.once('close', r) })
        await wait(300)
        s.end(ask('POST', '/pay', 'Content-Length: 1\r\n\r\n1'))
        await wait(1000)
        s.resume()
        // A swap point that closes the connection after an answer never sees the second request, so no card opens for it.
        for (let i = 0; i < 100 && last().n < n + 2 && idle < 10; i++) { await wait(100); if (over && !approver.cards.length) idle++ }
        await wait(200)
        s.destroy()
        check(up.seen.length === 1 && (approver.cards.length ? last().n === n + 2 && last().code === 'approval-timeout' : last().n === n + 1), `the client closed its side of the connection with an earlier answer unread, and the approved write ${up.seen.length > 1 ? 'went out' : 'was not refused for it'}`)
        // A client that waits as long gets its answer, and four requests that never went out took nothing from a quota of two.
        const stay = body => { up.clear(); approver.cards = []; approver.answer = async c => { await wait(300); return { body: { decision: 'allow', digest: c.digest } } }; return E.call('POST', '/gone.example.com/pay', { headers: bearer(handle), body }) }
        const one = await stay('1')
        check(one.status === 200 && up.seen.length === 1 && approver.cards.length === 1, `a client that waited: got ${one.status} ${one.refusal ?? ''}, ${up.seen.length} sent`)
        // A read the user said yes to for ten minutes is remembered, though the client that asked had left.
        await left('GET', s => s.destroy())
        check(up.seen.length === 0, 'the client closed its connection while the card was open, and the approved read went out')
        approver.cards = []; approver.answer = () => ({ status: 408 })
        // The same headers as before: with others it is another read (section 8).
        const again = await raw(E.url, 'GET /gone.example.com/pay HTTP/1.1', [`Authorization: Bearer ${handle}`])
        check(again.status === 200 && approver.cards.length === 0, `a read approved for ten minutes after its client left: got ${again.status} ${again.refusal ?? ''}, ${approver.cards.length} cards`)
      } finally { E.stop(); approver.answer = () => ({ status: 408 }) }
    }],
    ['C51', 'a receipt never holds a value the agent typed into its own request: in the path or the query, percent-encoded once or twice, as the method, as the host, across the host and the path, or in a grant\'s names; a clean path is written as typed', async () => {
      const word = n => { let t = ''; while (t.length < n) t += randomBytes(48).toString('base64').replace(/[^A-Za-z0-9]/g, ''); return t.slice(0, n) }
      const path = { name: 'PATH_KEY', value: plant(), locations: ['https://plain.example.com'] }
      const host = { name: 'HOST_KEY', value: 'Pv' + word(38), locations: ['https://host.example.com'] }
      const split = { name: 'SPLIT_KEY', value: 'Pv' + word(18) + '/' + word(20), locations: ['https://split.example.com'] }
      const verb = { name: 'VERB_KEY', value: word(40).toUpperCase().replace(/[^A-Z]/g, 'Q'), locations: ['https://verb.example.com'] }
      const T = await ctx.fresh('T', { keys: [path, host, split, verb] })
      try {
        const last = () => readFileSync(T.config.receipts.path, 'utf8').trim().split('\n').map(JSON.parse).filter(l => l.decision !== 'notice').at(-1)
        const text = l => [l.method, l.host + l.path, l.consumer, l.host, l.path].join(' ')
        const h = bearer(await T.handle('PATH_KEY')), all = [...path.value].map(c => '%' + c.charCodeAt(0).toString(16)).join('')
        await T.call('GET', '/plain.example.com/v1/items?a=1%20b', { headers: h })
        check(last().decision === 'forward' && last().path === '/v1/items?a=1%20b' && last().host === 'plain.example.com', 'a path with no value in it is not in the receipt as it was sent')
        for (const [what, target, headers, value] of [
          ['in the path of a forwarded request', `/plain.example.com/x/${path.value}`, h, path.value], ['in the path of a refused one', `/nowhere.example/x/${path.value}`, {}, path.value],
          ['in the query', `/plain.example.com/x?k=${path.value}`, h, path.value], ['percent-encoded in the query', `/plain.example.com/x?k=${all}`, h, path.value],
          ['percent-encoded twice', `/plain.example.com/x/${all.replaceAll('%', '%25')}`, h, path.value], ['percent-encoded', `/plain.example.com/x/${all}`, h, path.value],
          ['half percent-encoded', `/plain.example.com/x/${[...path.value].map((c, i) => i % 2 ? c : '%' + c.charCodeAt(0).toString(16)).join('')}`, h, path.value],
          ['as the host', `/${host.value}/x`, {}, host.value], ['as a host that is not one', `/${path.value}/x`, {}, path.value],
          ['after 200 characters of a host that is not one', `/${'_'.repeat(200)}${path.value}/x`, {}, path.value], ['across the host and the path', `/${split.value}`, {}, split.value],
          ['across the host and the path, with more after it', `/${split.value}/more?x=1`, {}, split.value]]) {
          const r = await T.call('GET', target, { headers, quiet: true }), l = last()
          check(!leaks(text(l), [value]), `a value typed ${what} is in the receipt (${l.decision} ${l.code ?? ''})`)
          check(longestRun(text(l).toLowerCase(), value.toLowerCase()) < 12, `most of a value typed ${what} is in the receipt`)
          check(!r.refusal || !leaks(r.text, [value]), `the refusal repeats a value typed ${what}`)
        }
        // As the method. An HTTP layer may turn a method it does not know away with a bare 400, and then there is no line.
        const n = readFileSync(T.config.receipts.path, 'utf8').split('\n').length, v = await raw(T.url, `${verb.value} /verb.example.com/x HTTP/1.1`, [`Authorization: Bearer ${await T.handle('VERB_KEY')}`])
        const lines = readFileSync(T.config.receipts.path, 'utf8').split('\n').slice(n - 1).join('\n')
        check(!leaks(lines, [verb.value]) && !leaks(v.text, [verb.value]), 'a value typed as the method is in the receipt or the refusal')
        const cred = 'gh' + 'p_' + word(36)
        await T.call('GET', `/nowhere.example/x/${cred}`)
        check(!last().path.includes(cred.slice(4)), 'another credential the agent typed in the path is in the receipt')
        const k = newKey(), chain = issue({ custodian, audience: T.audience, holder: k.jwk, agent: `ci ${path.value}`, details: [{ identifier: 'PATH_KEY', locations: ['https://plain.example.com'] }] })
        const r = await T.call('GET', '/plain.example.com/x', { headers: { ...h, 'sti-grant': chain, dpop: prove({ key: k, method: 'GET', url: `${T.publicURL}/plain.example.com/x`, chain }) } })
        check(!leaks(text(last()), [path.value]), `a value in the name of a grant's agent is in the receipt (${r.status} ${r.refusal ?? ''})`)
        // Every decision has the hash of its body and the exposure; `name` only when a handle named a key (9).
        await T.call('POST', '/plain.example.com/x', { body: '{"a":1}', headers: { 'content-type': 'application/json' } })
        const f = last()
        check(f.decision === 'forward' && f.body_sha256 === sha(Buffer.from('{"a":1}')) && f.exposure === 'E0' && !('name' in f), 'the line of a forward with no handle has a name, or lacks exposure E0 or the hash of its body')
      } finally { T.stop() }
    }],
    ['C52', 'the last eight minted tokens and the last eight refresh tokens are masked, each counted on its own', async () => {
      // Its own token endpoint: what another case's key minted at this one is not this instance's to mask.
      const at = '/oauth/last', key = { ...mintKeys()[0], name: 'LAST_KEY' }
      key.site = { mint: { ...key.site.mint, token_url: `https://token.example${at}` } }
      const L = await ctx.fresh('L', { keys: [key] })
      try {
        const h = { headers: bearer(await L.handle('LAST_KEY')) }
        up.validRefresh.set(at, key.value)
        up.answer = rec => {
          if (rec.target !== at) return null
          const next = up.issue(at, { refresh: true })
          up.validRefresh.set(at, next)
          // Good for a second, so every request mints again.
          return { body: JSON.stringify({ access_token: up.issue(at), token_type: 'Bearer', expires_in: 1, refresh_token: next }) }
        }
        let r
        for (let i = 0; i < 12; i++) r = await L.call('GET', '/mint.example/echo-last', { ...h, quiet: true })
        check(r.status === 200, `got ${r.status} ${r.refusal ?? ''}`)
        const last = up.issued.filter(x => x.path === at).slice(-16)
        const out = kind => last.filter(x => !!x.refresh === kind && r.text.includes(x.token)).length
        check(last.length === 16 && out(false) === 0 && out(true) === 0, `after 12 mints, ${out(false)} of the last 8 minted tokens and ${out(true)} of the last 8 refresh tokens reached the agent`)
      } finally { L.stop(); up.answer = null; up.validRefresh.delete(at) }
    }],
    // Section 5.4: `sub` and `jti` of the leaf are the name on the card, in the receipts and in a pass, and a holder writes
    // both itself in a grant it derives. So the name belongs to the holder key it came with.
    ['C53', 'a consumer\'s name (sub and jti) belongs to its holder key: another holder with the same name is refused, gets nothing the user allowed the first, and cannot take a name from a root', async () => {
      const N = await ctx.fresh('N', { keys: [{ name: 'NAME_KEY', value: plant(), locations: ['https://name.example.com'], approval: 'each' }] })
      const details = [{ type: 'secret_use', identifier: 'NAME_KEY', locations: ['https://name.example.com'], approval: 'each' }]
      let ahead = 0
      const time = () => Math.floor(Date.now() / 1000) + ahead
      const rootOf = (sub, jti, k = newKey()) => { const iat = time(); return { key: k, chain: signJWS({ typ: 'sti-grant+jwt' }, { iss: custodian.id, sub, aud: N.audience, iat, exp: iat + 900, jti, cnf: { jwk: k.jwk }, depth: 0, max_depth: 2, authorization_details: details }, custodian.privateKey) } }
      const childOf = (p, sub, jti) => { const k = newKey(); return { key: k, chain: derive({ chain: p.chain, holderKey: p.key.privateKey, child: k.jwk, agent: sub, details, jti, now: time() }) } }
      try {
        const h = await N.handle('NAME_KEY')
        const read = g => N.call('GET', '/name.example.com/x', { headers: { ...bearer(h), 'sti-grant': g.chain, dpop: prove({ key: g.key, method: 'GET', url: `${N.publicURL}/name.example.com/x`, chain: g.chain, now: time() }) } })
        const ask = async g => { approver.cards = []; up.clear(); const r = await read(g); return { r, cards: approver.cards.length, sent: up.seen.length } }
        approver.answer = c => ({ body: { decision: 'allow', digest: c.digest, remember: 600, uses: 20 } })
        const taken = (what, x) => check(x.r.refusal === 'consumer-proof' && x.cards === 0 && x.sent === 0, `${what}: got ${x.r.status} ${x.r.refusal ?? ''}, ${x.cards} cards, ${x.sent} sent (want consumer-proof, none, none)`)
        const served = (what, x, cards) => check(x.r.status === 200 && x.cards === cards && x.sent === 1, `${what}: got ${x.r.status} ${x.r.refusal ?? ''}, ${x.cards} cards, ${x.sent} sent (want 200, ${cards}, 1)`)
        const ci = rootOf('ci', 'job-1'), other = rootOf('other', 'job-2')
        served('the first use of a grant', await ask(ci), 1)
        served('the same read again, which the user allowed for ten minutes', await ask(ci), 0)
        served('the same agent with its grant issued again to the same key', await ask(rootOf('ci', 'job-1', ci.key)), 0)
        taken('a grant another agent derived with the first one\'s sub and jti', await ask(childOf(other, 'ci', 'job-1')))
        taken('a second root with the same sub and jti for another key', await ask(rootOf('ci', 'job-1')))
        served('the first agent after that', await ask(ci), 0)
        served('the other agent under its own name', await ask(other), 1)
        // The two are joined with a colon on the card, so `a:b` with `c` reads the same as `a` with `b:c`.
        served('sub "a:b" with jti "c"', await ask(rootOf('a:b', 'c')), 1)
        taken('sub "a" with jti "b:c"', await ask(rootOf('a', 'b:c')))
        // An agent that took a name before the custodian gave it loses it to the root.
        const early = childOf(other, 'deploy', 'job-9'), late = rootOf('deploy', 'job-9')
        served('a derived grant with a name nobody has', await ask(early), 1)
        served('a root with that name, which gets a card of its own', await ask(late), 1)
        taken('the derived grant after the root', await ask(early))
        // The user can have started a pass for the name on a card, which lives four hours, longer than the grant.
        const at = async s => { ahead = s; await N.control('clock', { now: Date.now() / 1000 + s }) }
        await at(3600)
        taken('a name an hour after its grant ran out and its last card', await ask(childOf(rootOf('late', 'job-3'), 'ci', 'job-1')))
        await at(5 * 3600)
        served('that name five hours after its last card', await ask(childOf(rootOf('later', 'job-4'), 'ci', 'job-1')), 1)
      } finally { N.stop(); approver.answer = () => ({ status: 408 }) }
    }],
    ['C54', 'one approval card at a time per root grant and key, however many grants are derived from it; another root, and a local agent, have their own', async () => {
      const keys = ['ONE_KEY', 'TWO_KEY'].map((name, i) => ({ name, value: plant(), locations: [`https://card${i}.example.com`], approval: 'writes' }))
      const N = await ctx.fresh('N', { keys })
      const details = keys.map(k => ({ type: 'secret_use', identifier: k.name, locations: k.locations }))
      const rootOf = () => { const k = newKey(); return { key: k, chain: issue({ custodian, audience: N.audience, holder: k.jwk, agent: 'cards', details, maxDepth: 3 }) } }
      const childOf = (p, i) => { const k = newKey(); return { key: k, chain: derive({ chain: p.chain, holderKey: p.key.privateKey, child: k.jwk, agent: `sub-${i}`, details }) } }
      let open
      try {
        const hs = [await N.handle('ONE_KEY'), await N.handle('TWO_KEY')]
        const pay = (g, i = 0) => N.call('POST', `/card${i}.example.com/pay`, { body: '1', headers: { ...bearer(hs[i]), 'content-type': 'application/json', ...(g ? { 'sti-grant': g.chain, dpop: prove({ key: g.key, method: 'POST', url: `${N.publicURL}/card${i}.example.com/pay`, chain: g.chain, body: Buffer.from('1'), contentType: 'application/json' }) } : {}) } })
        const until = async n => { for (let i = 0; i < 100 && approver.cards.length < n; i++) await new Promise(r => setTimeout(r, 20)) }
        const hold = new Promise(r => { open = r })
        approver.cards = []; up.clear()
        approver.answer = async c => { await hold; return { body: { decision: 'allow', digest: c.digest } } }
        const top = rootOf(), kids = [0, 1, 2].map(i => childOf(top, i)), grand = childOf(kids[0], 9)
        const first = pay(top)
        await until(1)
        const rest = [...kids, grand].map(g => pay(g))
        const early = await Promise.race([Promise.all(rest), new Promise(r => setTimeout(r, 3000, null))])
        check(approver.cards.length === 1, `one root grant and four grants derived from it opened ${approver.cards.length} cards at once for one key`)
        check(early?.every(r => r.refusal === 'approval-timeout'), 'the requests that came while a card was open were not refused at once with approval-timeout')
        const own = [pay(top, 1), pay(rootOf()), pay(null)]
        await until(4)
        check(approver.cards.length === 4, `the same root for another key, another root and a local agent: ${approver.cards.length - 1} cards of their own, not 3`)
        open()
        const all = await Promise.all([first, ...own])
        check(all.every(r => r.status === 200) && up.seen.length === 4, `the four that were approved: ${all.map(r => r.status).join()}, ${up.seen.length} sent`)
        // Its place is free again once the card is answered.
        check((await pay(kids[1])).status === 200, 'a derived grant got no card after the first was answered')
      } finally { open?.(); N.stop(); approver.answer = () => ({ status: 408 }) }
    }],
    // Section 5: a signed text that two readers would read in two ways is refused, and so is one with a condition this
    // version does not know. Each is signed by the right key: only what is in it is wrong.
    ['C55', 'signed parts read one way only: crit, nbf, exp, a member twice, a lone surrogate, other cnf members, a missing or empty jti, names with characters nobody sees, details without a type or in another spelling', async () => {
      const N = await ctx.fresh('N', { keys: [{ name: 'READ_KEY', value: plant(), locations: ['https://read.example.com'] }] })
      try {
        const h = await N.handle('READ_KEY'), holder = newKey(), enc = s => Buffer.from(s, 'utf8').toString('base64url')
        const now = Math.floor(Date.now() / 1000)
        let n = 0
        // Signed as text, so a member can stand in it twice.
        const jws = (header, claims, key) => { const input = `${enc(header)}.${enc(claims)}`; return `${input}.${sign('sha256', Buffer.from(input), { key: key.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}` }
        const D = { type: 'secret_use', identifier: 'READ_KEY', locations: ['https://read.example.com'] }
        const claims = (o = {}) => { const c = { iss: custodian.id, sub: 'reader', aud: N.audience, iat: now, exp: now + 600, jti: `read-${n++}`, cnf: { jwk: holder.jwk }, depth: 0, max_depth: 1, authorization_details: [D], ...o }; return JSON.stringify(c) }
        const grant = (o, header = {}, edit = x => x, editHeader = x => x) => jws(editHeader(JSON.stringify({ typ: 'sti-grant+jwt', alg: 'ES256', ...header })), edit(claims(o)), custodian)
        const url = `${N.publicURL}/read.example.com/x`
        const proof = (chain, o = {}, header = {}, edit = x => x) => { const p = peekJWS(prove({ key: holder, method: 'GET', url, chain })); return jws(JSON.stringify({ ...p.header, ...header }), edit(JSON.stringify({ ...p.claims, ...o })), holder) }
        const send = async (chain, dpop = proof(chain)) => { up.clear(); const r = await N.call('GET', '/read.example.com/x', { headers: { ...bearer(h), 'sti-grant': chain, dpop } }); return { r, sent: up.seen.length } }
        const good = async (what, ...a) => { const { r, sent } = await send(...a); check(r.status === 200 && sent === 1, `${what}: got ${r.status} ${r.refusal ?? ''}`) }
        const bad = async (what, ...a) => { const { r, sent } = await send(...a); check(r.refusal === 'consumer-proof' && sent === 0, `${what}: got ${r.status} ${r.refusal ?? ''}, ${sent} sent (want consumer-proof, none)`) }
        await good('a plain grant', grant())
        await good('a claim and a header member this version does not name', grant({ note: 'x' }, { kid: '1' }))
        await good('cnf with a kid beside its jwk', grant({ cnf: { jwk: holder.jwk, kid: '1' } }))
        await good('nbf now', grant({ nbf: now }))
        for (const [what, ...a] of [
          ['crit in the header', {}, { crit: ['b64'], b64: true }], ['an empty crit', {}, { crit: [] }], ['nbf in ten minutes', { nbf: now + 600 }], ['nbf that is no number', { nbf: '1' }],
          ['cnf with a second binding', { cnf: { jwk: holder.jwk, jkt: 'x' } }], ['cnf with a private key', { cnf: { jwk: { ...holder.jwk, d: enc('x'.repeat(32)) } } }],
          ['no jti', { jti: undefined }], ['an empty jti', { jti: '' }], ['a number as jti', { jti: 7 }], ['a jti of 129 characters', { jti: 'j'.repeat(129) }],
          ['no sub', { sub: undefined }], ['an empty sub', { sub: '' }], ['a sub of 257 characters', { sub: 's'.repeat(257) }],
          ['a line feed in sub', { sub: 'a\nb' }], ['a zero-width space in sub', { sub: 'a\u200bb' }], ['an Arabic letter mark in sub', { sub: 'a\u061cb' }], ['a bidi override in sub', { sub: 'a\u202eb' }],
          ['a tag character in sub', { sub: 'a\u{e0041}b' }], ['a zero-width joiner in jti', { jti: 'a\u200db' }], ['exp before iat', { iat: now + 50, exp: now + 20 }],
          ['par in a root', { par: null }], ['a fraction in exp', { exp: now + 600.5 }],
          ['a detail with no type', { authorization_details: [{ ...D, type: undefined }] }], ['a method in lower case', { authorization_details: [{ ...D, actions: ['get'] }] }],
          ['a location with a slash after the host', { authorization_details: [{ ...D, locations: ['https://read.example.com/'] }] }], ['a location in upper case', { authorization_details: [{ ...D, locations: ['https://READ.example.com'] }] }],
          ['a location with the default port', { authorization_details: [{ ...D, locations: ['https://read.example.com:443'] }] }], ['a location that is no text', { authorization_details: [{ ...D, locations: ['https://read.example.com', 7] }] }],
          ['a path that is not plain ASCII', { authorization_details: [{ ...D, paths: ['/\u00e9'] }] }],
          ['a member twice', {}, {}, t => t.replace('"max_depth":1', '"max_depth":1,"max_depth":1')], ['a member twice, once with an escape', {}, {}, t => t.replace('"sub":', '"s\\u0075b":"other","sub":')],
          ['a member twice in a detail', {}, {}, t => t.replace('"identifier":', '"identifier":"OTHER_KEY","identifier":')], ['a lone surrogate', { note: 'S' }, {}, t => t.replace('"note":"S"', '"note":"\\ud800"')],
          ['a member twice in the header', {}, {}, t => t, t => t.replace('"alg":"ES256"', '"alg":"none","alg":"ES256"')],
        ]) await bad(what, grant(...a))
        // 64 bytes in base64url leave four bits over in the last character: 16 spellings of one signature.
        const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', other = s => s.slice(0, -1) + abc[abc.indexOf(s.at(-1)) ^ 1]
        await bad('a signature in another spelling', other(grant()))
        await bad('a signature with padding', grant() + '==')
        // The proof is a JWT too.
        let g = grant()
        await good('a proof with an exp ahead', g, proof(g, { exp: now + 60 }))
        for (const [what, ...a] of [
          ['a proof that ran out', { exp: now - 5 }], ['a proof not valid yet', { nbf: now + 600 }], ['a proof with crit', {}, { crit: ['x'], x: 1 }], ['a proof with htm twice', {}, {}, t => t.replace('"htm":', '"htm":"POST","htm":')],
          ['a proof with a private key in its header', {}, { jwk: { ...holder.jwk, d: enc('x'.repeat(32)) } }],
        ]) { g = grant(); await bad(what, g, proof(g, ...a)) }
      } finally { N.stop() }
    }],
    // Section 7.1: a browser is a loopback peer too, and it sends what any web page asks it to. A page can reach a local swap
    // point under a name of its own that points at 127.0.0.1 (DNS rebinding), and read every answer; or cross-site, and
    // still have a request with a handle carried out.
    ['C57', 'a local swap point answers only what is asked at its own address and by no web page: another Host, another Origin, null, or a cross-site Sec-Fetch-Site gets 403 on every route, with no manifest and nothing sent', async () => {
      const { port } = new URL(A.url), own = [`127.0.0.1:${port}`, `localhost:${port}`, `LOCALHOST:${port}`, `[::1]:${port}`]
      const auth = `Authorization: Bearer ${await A.handle('GITHUB_TOKEN')}`
      const lines = [['GET /.well-known/stand-in', 'the manifest'], ['GET /api.github.com/user', 'a request with a handle', auth], ['POST /api.github.com/repos/x', 'a write with a handle', auth, '{}'], ['POST /.well-known/stand-in/statements', 'a statement', '', 'x'],
        ['POST /.sti-test/receipts-head', 'a route of the harness', '', '{}'], ['OPTIONS /api.github.com/user', 'a preflight']]
      const go = async ([line, , h, body], { host = own[0], headers = [] } = {}) => { up.clear(); const r = await raw(A.url, `${line} HTTP/1.1`, [...(h ? [h] : []), ...headers], body ?? '', host); return { r, sent: up.seen.length } }
      const no = async (what, o) => {
        for (const l of lines) {
          const { r, sent } = await go(l, o)
          check(r.status === 403 && sent === 0 && !r.text.includes('sti1_') && !/\r\naccess-control-/i.test(r.text), `${what}, ${l[1]}: got ${r.status} ${r.refusal ?? ''}, ${sent} sent (want 403, none)`)
        }
      }
      const yes = async (what, o) => {
        const m = await go(lines[0], o), r = await go(lines[1], o)
        check(m.r.status === 200 && m.r.text.includes('sti1_') && r.r.status === 200 && r.sent === 1, `${what}: the manifest ${m.r.status}, a request ${r.r.status} ${r.r.refusal ?? ''}, ${r.sent} sent (want 200, 200, 1)`)
      }
      for (const host of own) await yes(`Host ${host}`, { host })
      for (const o of [`http://127.0.0.1:${port}`, `http://localhost:${port}`]) await yes(`Origin ${o}`, { headers: [`Origin: ${o}`] })
      for (const s of ['none', 'same-origin']) await yes(`Sec-Fetch-Site ${s}`, { headers: [`Sec-Fetch-Site: ${s}`] })
      const other = Number(port) === 65535 ? 65534 : Number(port) + 1
      for (const host of [`evil.example:${port}`, 'evil.example', '127.0.0.1', 'localhost', `127.0.0.1:${other}`, `localhost.evil.example:${port}`, `127.0.0.1.evil.example:${port}`, `0.0.0.0:${port}`, `[::]:${port}`, 'api.github.com', `evil.example@127.0.0.1:${port}`]) await no(`Host ${host}`, { host })
      for (const o of ['https://evil.example', 'null', '', `http://evil.example:${port}`, `http://127.0.0.1:${other}`, 'http://localhost:3000', 'http://localhost', `https://127.0.0.1:${port}`, `http://127.0.0.1:${port}.evil.example`, 'chrome-extension://abcdefghijklmnop']) await no(`Origin "${o}"`, { headers: [`Origin: ${o}`] })
      await no('two Origins, one its own', { headers: [`Origin: http://127.0.0.1:${port}`, 'Origin: https://evil.example'] })
      for (const s of ['cross-site', 'same-site', 'other']) await no(`Sec-Fetch-Site ${s} with no Origin`, { headers: [`Sec-Fetch-Site: ${s}`] })
      const ws = await raw(A.url, 'GET /api.github.com/user HTTP/1.1', ['Connection: Upgrade', 'Upgrade: websocket', 'Sec-WebSocket-Version: 13', 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==', 'Origin: https://evil.example', auth])
      check(ws.status === 403, `a WebSocket from a web page: got ${ws.status}`)
    }],
    // Section 8: the card shows the method, the target and the body. The headers go upstream with it unseen, so a yes to the
    // same read later is for the same headers only.
    ['C58', 'a remembered read is asked again when a header that goes upstream was added, changed, repeated or left out; one that only names the try or the trace does not matter', async () => {
      const M = await ctx.fresh('M', { keys: [{ name: 'MEMO_KEY', value: plant(), locations: ['https://memo.example.com'], approval: 'each' },
        { name: 'MEMO_AWS', value: plant(), locations: ['https://aws.example.com'], approval: 'each', site: { sigv4: { access_key_id: 'AKIDCONFORMANCE0001', region: 'eu-central-1', service: 'execute-api' } } }] })
      try {
        approver.answer = c => ({ body: { decision: 'allow', digest: c.digest, remember: 600, uses: 20 } })
        const h = `Authorization: Bearer ${await M.handle('MEMO_KEY')}`
        const cards = async (...headers) => { approver.cards = []; const r = await raw(M.url, 'GET /memo.example.com/x HTTP/1.1', [h, ...headers]); check(r.status === 200, `got ${r.status} ${r.refusal ?? ''}`); return approver.cards.length }
        const base = ['Accept: application/json', 'X-Tenant: a']
        check(await cards(...base) === 1, 'the first read opened no card')
        check(await cards(...base) === 0, 'the same read again opened a card')
        for (const [what, ...hs] of [['Sudo: root', ...base, 'Sudo: root'], ['X-Admin: 1', ...base, 'X-Admin: 1'], ['another value', base[0], 'X-Tenant: b'], ['a header twice', ...base, 'X-Tenant: a'], ['a header left out', base[0]], ['another Accept', 'Accept: text/plain', base[1]]]) {
          check(await cards(...hs) === 1, `a remembered read went out with ${what} and no card`)
          check(await cards(...hs) === 0, `the same read with ${what} again opened a card`)
        }
        for (const n of ['traceparent', 'tracestate', 'sentry-trace', 'X-Request-Id', 'x-stainless-retry-count']) check(await cards(...base, `${n}: ${randomBytes(4).toString('hex')}`) === 0, `another ${n} opened a card`)
        check(await cards(...base, 'STI-Reason: again', 'Range: bytes=0-1', 'Keep-Alive: timeout=5') === 0, 'headers that never go upstream opened a card')
        // The swap point signs a SigV4 request itself, so the agent's own date and signature are no part of what goes out.
        const aws = await M.handle('MEMO_AWS'), signed = async n => { approver.cards = []; const r = await M.call('GET', '/aws.example.com/x', { headers: { 'x-amz-date': `2026010${n}T000000Z`, authorization: `AWS4-HMAC-SHA256 Credential=${aws}/2026010${n}/eu-central-1/execute-api/aws4_request, SignedHeaders=host, Signature=${String(n).repeat(64)}` } }); check(r.status === 200, `a SigV4 read: got ${r.status} ${r.refusal ?? ''}`); return approver.cards.length }
        check(await signed(1) === 1 && await signed(2) === 0, 'a remembered SigV4 read signed at another time by the agent opened a card, or the first opened none')
      } finally { M.stop(); approver.answer = () => ({ status: 408 }) }
    }],
    ['C56', 'nothing about a request goes unread: a handle in DPoP is found, an empty or a second STI-Grant is a grant, DPoP never goes upstream, and a relay decides a request with no grant in the usual order and writes it down', async () => {
      const h = await A.handle('GITHUB_TOKEN'), auth = `Authorization: Bearer ${h}`
      const lines = i => (existsSync(i.config.receipts.path) ? readFileSync(i.config.receipts.path, 'utf8') : '').split('\n').filter(Boolean).map(l => JSON.parse(l))
      const refused = async (what, code, headers) => {
        up.clear()
        const r = await raw(A.url, 'GET /api.github.com/user HTTP/1.1', headers)
        check(r.refusal === code, `${what}: expected ${code}, got ${r.status} ${r.refusal ?? ''}`)
        check(up.seen.length === 0, `${what}: something reached the upstream`)
      }
      await refused('a second handle in DPoP', 'one-handle', [auth, `DPoP: ${h}`])
      await refused('a handle in DPoP alone', 'handle-outside-site', [`DPoP: ${h}`])
      await refused('a second handle in STI-Reason', 'one-handle', [auth, `STI-Reason: ${h}`])
      await refused('an empty STI-Grant', 'consumer-proof', [auth, 'STI-Grant:'])
      await refused('two STI-Grant headers', 'consumer-proof', [auth, 'STI-Grant: a', 'STI-Grant: b'])
      check(lines(A).at(-1).consumer === 'remote', 'a request with an STI-Grant header is in the receipt as a local one')
      // A good grant and its proof, and one more of either: which of two an implementation reads is not the caller's to pick.
      const gk = await A.handle('GRANT_KEY'), good = () => { const g = root(); return [`Authorization: Bearer ${gk}`, `STI-Grant: ${g.chain}`, `DPoP: ${prove({ key: g.key, method: 'GET', url: `${A.publicURL}/grant.example.com/v1/items`, chain: g.chain })}`] }
      for (const [what, more] of [['no other', null], ['a second STI-Grant after', 'STI-Grant: b'], ['a second DPoP after', 'DPoP: b']]) {
        up.clear()
        const r = await raw(A.url, 'GET /grant.example.com/v1/items HTTP/1.1', [...good(), ...(more ? [more] : [])])
        check(more ? r.refusal === 'consumer-proof' && up.seen.length === 0 : r.status === 200, `a good grant and proof with ${what}: got ${r.status} ${r.refusal ?? ''}`)
      }
      up.clear()
      const free = await raw(A.url, 'GET /api.github.com/user HTTP/1.1', ['DPoP: not-a-proof', 'X-Kept: 1'])
      const names = (up.seen[0]?.headers ?? []).filter((_, i) => i % 2 === 0).map(n => n.toLowerCase())
      check(free.status === 200 && names.includes('x-kept') && !names.includes('dpop'), `a request with no handle: got ${free.status}, and DPoP ${names.includes('dpop') ? 'went' : 'did not go'} upstream`)
      // On a relay (section 7.1): steps 1 to 3 first, then the grant that is not there.
      const ch = `Authorization: Bearer ${(await relayManifest()).m.keys[0].handle}`
      for (const [line, headers, code] of [['TRACE /plain.example.com/v1/x', [ch], 'bad-request'], ['GET /-bad_host/v1/x', [ch], 'bad-host'], ['GET /nowhere.example/v1/x', [ch], 'host-not-bound'], ['GET /plain.example.com/v1/x', [ch], 'consumer-proof'], ['GET /plain.example.com/v1/x', [], 'consumer-proof'], ['GET /plain.example.com/v1/x', [ch, `X-Copy: ${ch.slice(22)}`], 'one-handle']]) {
        const n = lines(C).length
        up.clear()
        const r = await raw(C.url, `${line} HTTP/1.1`, headers, '', new URL(C.publicURL).host), l = lines(C).slice(n)
        check(r.refusal === code && up.seen.length === 0, `on a relay, with no grant, ${line}: expected ${code}, got ${r.status} ${r.refusal ?? ''}`)
        check(l.length === 1 && l[0].code === code && l[0].consumer === 'remote', `on a relay, with no grant, ${line}: ${l.length} receipt lines, ${l[0]?.code ?? 'no code'}`)
      }
    }],
    ['C60', 'the swap point\'s own paths are found by path and method: another one under /.well-known/ is 404, another method 405, a query changes nothing; Retry-After on a rate is the time until there is room', async () => {
      for (const [line, want, body] of [['GET /.well-known/stand-in', 200], ['HEAD /.well-known/stand-in', 200], ['GET /.well-known/stand-in?x=1', 200], ['POST /.well-known/stand-in', 405, '{}'], ['DELETE /.well-known/stand-in', 405], ['GET /.well-known/stand-in/statements', 405], ['GET /.well-known/other', 404], ['GET /.well-known/stand-in/', 404], ['GET /.well-known/stand-in/other', 404]]) {
        const r = await raw(A.url, `${line} HTTP/1.1`, [], body)
        check(r.status === want, `${line}: expected ${want}, got ${r.status} ${r.refusal ?? ''}`)
        check(want === 200 || !r.text.includes('sti1_'), `${line}: the manifest came with a ${r.status}`)
        check(want !== 405 || /\r\nallow: */i.test(r.text), `${line}: a 405 with no Allow`)
      }
      const R = await ctx.fresh('R', { keys: [{ name: 'SLOW_KEY', value: plant(), locations: ['https://slow.example.com'], limits: { per_minute: 2 } }] })
      try {
        const t = Math.floor(Date.now() / 1000) + 3600, h = { headers: bearer(await R.handle('SLOW_KEY')) }
        const at = async s => { await R.control('clock', { now: t + s }); return R.call('GET', '/slow.example.com/x', h) }
        const first = [await at(0), await at(40)], sent = Date.now(), late = await at(45.5), took = (Date.now() - sent) / 1000, wait = Number(late.headers.get('retry-after'))
        check(first.every(r => r.status === 200) && late.refusal === 'rate-limited', `a rate of 2 a minute: got ${first.map(r => r.status).join(', ')}, then ${late.status} ${late.refusal ?? ''}`)
        check(wait >= 13 && wait <= 16, `the first of two requests is 45 seconds old: Retry-After should be about 15, got ${late.headers.get('retry-after')}`)
        // The clock runs on from where it is set, so the wait starts when the answer came, not at 45.5.
        check((await at(45.5 + took + wait)).status === 200, 'after Retry-After there was no room')
      } finally { R.stop() }
    }],
    ['C59', 'a policy or a config that two readers would read in two ways stops the start: a prefix or a template where the handle would not be found, names in another spelling, {secret} twice, an STI-* site header, a member twice, a short receipt key', async () => {
      const base = { name: 'K', value: plant(), locations: ['https://k.example.com'] }, site = s => ({ site: s })
      for (const [what, o] of [
        ['a site with a template only', site({ template: 'token {secret}' })], ['a site with a prefix only', site({ prefix: 'sk-' })], ['a site with a header only', site({ header: 'X-Api-Key' })],
        ['a prefix that ends in _', site({ prefix: 'ghp_' })], ['a prefix of one dash', site({ prefix: '-' })], ['a prefix of 16', site({ prefix: 'abcdefghijklmno-' })], ['an empty prefix', site({ prefix: '' })],
        ['a query site with a prefix', site({ query: 'key', prefix: 'sk-' })], ['a location with a port', { locations: ['https://k.example.com:8443'] }], ['exp 0', { exp: 0 }]]) check(await ctx.starts([{ ...base, ...o }]), `${what} did not start`)
      for (const [what, o] of [
        ['a prefix that ends in a letter', site({ prefix: 'sk' })], ['a prefix that ends in a digit', site({ prefix: 'v1' })], ['a prefix of 17', site({ prefix: 'abcdefghijklmnop-' })], ['a query site whose prefix ends in a letter', site({ query: 'key', prefix: 'sk' })],
        ['a letter right before {secret}', site({ template: 'token{secret}' })], ['a letter right after {secret}', site({ template: '{secret}x' })], ['{secret} twice', site({ template: '{secret} {secret}' })], ['no {secret}', site({ template: 'Bearer' })],
        ['an STI-* header', site({ header: 'STI-Key' })], ['a header name with a space', site({ header: 'X Key' })], ['a header that is no text', site({ header: 7 })], ['site null', site(null)],
        ['a method in lower case', { actions: ['get'] }], ['a host in upper case', { locations: ['https://K.example.com'] }], ['a slash after the host', { locations: ['https://k.example.com/'] }], ['the default port', { locations: ['https://k.example.com:443'] }],
        ['port 0', { locations: ['https://k.example.com:0'] }], ['port 70000', { locations: ['https://k.example.com:70000'] }], ['http', { locations: ['http://k.example.com'] }], ['no location', { locations: [] }],
        ['a path that is not ASCII', { paths: ['/\u00e9'] }], ['exp as text', { exp: '1' }], ['exp null', { exp: null }]]) check(!(await ctx.starts([{ ...base, ...o }])), `started with ${what}`)
      check(await ctx.starts([base], c => JSON.stringify(c)), 'the config as text did not start')
      const twice = (a, b) => c => { const t = JSON.stringify(c), u = t.replace(a, b); if (u === t) throw new Failed('the edit does not apply'); return u }
      for (const [what, edit] of [
        ['a key\'s member twice', twice('"locations":', '"locations":["https://other.example"],"locations":')], ['a member twice, once with an escape', twice('"locations":', '"loc\\u0061tions":["https://other.example"],"locations":')],
        ['keys twice', twice('"keys":', '"keys":[],"keys":')], ['a receipt key of 31 bytes', c => ({ ...c, receipts: { ...c.receipts, key_hex: 'ab'.repeat(31) } })], ['no receipt key', c => ({ ...c, receipts: { path: c.receipts.path } })],
        ['a receipt key with a character that is not hex', c => ({ ...c, receipts: { ...c.receipts, key_hex: 'ab'.repeat(31) + 'zz' } })], ['a receipt head that is no head', c => ({ ...c, receipts: { ...c.receipts, head: 'start' } })],
      ]) check(!(await ctx.starts([base], edit)), `started with ${what}`)
      // A config that is not JSON: what the program says about it repeats no part of a value in it.
      const v = base.value
      for (const [what, edit] of [['a value with no quotes', twice(`"value":"${v}"`, `"value":${v}`)], ['the value alone', () => v], ['a comma after the last member', twice(`"value":"${v}"`, `"value":"${v}",,`)], ['a line end inside a value', twice(v, `${v.slice(0, 20)}\n${v.slice(20)}`)]]) {
        check(!(await ctx.starts([base], edit)), `started with ${what}`)
        check(longestRun(ctx.said, v) < 8, `with ${what} in the config, part of the value is in what the program says`)
      }
    }],
    ['C62', 'whether an answer is cut says nothing about part of a value: characters of it, the first ones or all but one, or 96 guesses in one answer, before padding of any length are treated like any text; a file with NULs in it, or of hex digits, comes back whole; a value spread over them does not', async () => {
      const h = { headers: bearer(await A.handle('GITHUB_TOKEN')), quiet: true }, v = ctx.values.GITHUB_TOKEN
      const part = async q => { const r = await A.call('GET', `/api.github.com/user/part?${q}`, h); return { ...r, end: r.cut ? 'cut' : r.headers.get('sti-notice') ?? `whole, ${r.bytes.length} bytes` } }
      for (const pad of ['nul', 'pct', 'json', 'ent']) {
        // 0 first: what becomes of the same text with nothing of the value in it.
        const ends = []
        for (const n of [0, 7, 8, 20, v.length - 1]) ends.push((await part(`n=${n}&pad=${pad}&gap=1.5`)).end)
        check(ends.every(e => e === ends[0]), `1.5 MiB of ${pad} after 0, 7, 8, 20 and all but one characters of a value: ${ends.join('; ')}`)
        // Many guesses in one answer, 96 of them, with padding after every 24.
        const many = [(await part(`guesses=4&pad=${pad}&gap=1.5`)).end, (await part(`guesses=4&right&pad=${pad}&gap=1.5`)).end]
        check(many[0] === many[1], `96 guesses at 8 characters of a value in one answer, 1.5 MiB of ${pad} after every 24: none right, ${many[0]}; all right, ${many[1]}`)
      }
      // A disk image, a recording with silence in it, a sparse file: 40 MiB of NUL between two lines of text.
      const t = Date.now(), image = await part('n=0&pad=nul&gap=40')
      check(!image.cut && image.bytes.length === 120 + (40 << 20) && !image.bytes.subarray(60, -60).some(b => b !== 0), `a file with 40 MiB of NUL inside did not come back whole: ${image.end}`)
      check(Date.now() - t < 8000, `a file with 40 MiB of NUL inside took ${Date.now() - t} ms (limit 8000)`)
      const hex = await A.call('GET', '/api.github.com/repos/kegolk/hex', h)
      check(!hex.cut && hex.bytes.length === 3 << 20, `3 MiB of hex digits did not come back whole: ${hex.cut ? 'cut' : hex.headers.get('sti-notice')}, ${hex.bytes.length} bytes`)
      // The value itself, all but its last character on one side of the padding.
      for (const pad of ['nul', 'pct']) {
        const r = await part(`n=${v.length - 1}&pad=${pad}&gap=1.5&rest`)
        check(r.cut || r.headers.get('sti-notice')?.includes('body-withheld'), `a value with 1.5 MiB of ${pad} before its last character was not cut`)
        check(longestRun(r.text, v) < 8, `a value with 1.5 MiB of ${pad} before its last character: ${longestRun(r.text, v)} characters of it came back`)
      }
    }],
    ['C63', 'text right before a value cannot take the start of the value with it: a credential shape that begins in that text, of a fixed length or an open one, leaves nothing of the value readable, in the body, in a header, in pieces, and nor does another key\'s value that ends where it starts', async () => {
      // On A, whose long keys make it hold back most answers whole, and on a swap point with two short ones. Those share
      // ten characters: one ends in the first ten of the other.
      const one = plant(), two = one.slice(-10) + plant()
      const f = await ctx.fresh('E', { keys: [{ name: 'ONE_KEY', value: one, locations: ['https://one.example.com'] }, { name: 'TWO_KEY', value: two, locations: ['https://two.example.com'] }] })
      try {
        for (const [inst, name, host, path, v] of [[A, 'GITHUB_TOKEN', 'api.github.com', '/user/lead', ctx.values.GITHUB_TOKEN], [A, 'SLASH_KEY', 'slash.example.com', '/lead', ctx.values.SLASH_KEY], [f, 'TWO_KEY', 'two.example.com', '/lead', two]]) {
          const h = { headers: bearer(await inst.handle(name)) }
          // What a shape takes stops at its length or at a character outside its class, and the value goes on after both.
          for (const lead of ['AI' + 'za' + 'a'.repeat(34), 'AI' + 'za' + 'a'.repeat(20), 'npm' + '_' + 'a'.repeat(35), 'gh' + 'p_' + 'a'.repeat(36), 'xo' + 'xb-' + '1'.repeat(300), 'npm' + '_' + 'a'.repeat(12)]) for (const form of ['plain', 'half-percent', 'some-entities']) for (const step of [0, 1, 50]) {
            const r = await inst.call('GET', `/${host}${path}?text=${lead}&form=${form}&step=${step}`, h), what = `${lead.slice(0, 4)} and ${lead.length - 4} characters before ${name}, ${form}, ${step ? `in pieces of ${step}` : 'at once'}`
            const seen = Math.max(...[r.text, decodeURIComponent(r.text.replace(/%(?![0-9a-f]{2})/gi, '%25')), r.headers.get('x-said') ?? ''].map(t => longestRun(t, v)))
            check(seen < 8, `${what}: ${seen} of ${v.length} characters of the value came back`)
            check(form !== 'plain' || r.text.includes(`[secret ${name}] and that was all.`), `${what}: the value is not marked, or the text after it did not come back`)
          }
        }
        // The two that share ten characters, one after the other: marking the first leaves the rest of the second.
        for (const step of [0, 1, 50]) {
          const r = await f.call('GET', `/two.example.com/lead?text=${one.slice(0, -10)}&step=${step}`, { headers: bearer(await f.handle('TWO_KEY')) })
          const seen = Math.max(...[r.text, r.headers.get('x-said') ?? ''].map(t => longestRun(t, two)))
          check(seen < 8, `a value that starts in the last ten characters of another, ${step ? `in pieces of ${step}` : 'at once'}: ${seen} of ${two.length} characters of it came back`)
        }
      } finally { f.stop() }
      // A credential that arrives slowly, at a swap point whose longest form is longer than any shape: where the text it
      // is sure of ends inside the credential, what it has is too short for a shape, and must wait.
      const g = await ctx.fresh('E', { keys: [{ name: 'LONG_KEY', value: plant() + plant() + plant(), locations: ['https://long.example.com'] }] })
      try {
        const token = 'npm' + '_' + randomBytes(27).toString('hex').slice(0, 36)
        const r = await g.call('GET', `/long.example.com/lead?text=${'a%20'.repeat(200)}${token}%20${'b%20'.repeat(400)}&step=1`, { headers: bearer(await g.handle('LONG_KEY')) })
        check(!r.cut && r.text.includes('a [credential] b') && longestRun(r.text, token) < 8, `a credential that arrives a character at a time, with a key of 105 characters: ${longestRun(r.text, token)} of ${token.length} characters of it came back`)
      } finally { g.stop() }
    }],
    ['C64', 'escapes: text right before a value that ends in the start of one (`%4`, `\\u00`, `&#x`) does not hide a value written in escapes, once or twice, however it arrives, nor does a value that holds what looks like one (`%41`, `\\n`, `&lt;`), in the body, at once or in pieces', async () => {
      // A value of hex digits is what the start of an escape reads on into. Both are written as a program that escapes
      // every character would write them, which no form lists and the decoded view reads.
      const keys = [{ name: 'HEX_KEY', value: randomBytes(16).toString('hex'), locations: ['https://hex.example.com'] },
        // An entity takes any number of zeros with its digits.
        { name: 'ZERO_KEY', value: '000000000010-' + randomBytes(15).toString('base64url'), locations: ['https://zero.example.com'] },
        // What a cut escape leaves of a short one is too little to know it by.
        { name: 'TWELVE_KEY', value: randomBytes(6).toString('hex'), locations: ['https://twelve.example.com'] },
        { name: 'ODD_KEY', value: 'p%41\\n&lt;' + randomBytes(15).toString('base64url') + '\\', locations: ['https://odd.example.com'] }]
      // The last one alone has a swap point of its own: how much of a stream waits follows the longest value.
      const f = await ctx.fresh('E', { keys }), one = await ctx.fresh('T', { keys: [keys[2]] })
      try {
        for (const [inst, k] of [...keys.map(k => [f, k]), [one, keys[2]]]) {
          const { name, value: v, locations: [origin] } = k, h = { headers: bearer(await inst.handle(name)) }
          for (const lead of ['', '%', '%4', '\\', '\\\\\\', '\\u', '\\\\u', '\\u00', '&#x']) for (const form of ['every-percent', 'every-unicode', 'every-but-backslash', 'twice-escaped']) for (const step of [0, form === 'twice-escaped' ? 50 : 7]) {
            const r = await inst.call('GET', `/${new URL(origin).host}/lead?text=${encodeURIComponent(lead)}&form=${form}&step=${step}`, h)
            const plain = r.text.replace(/(?:%[0-9a-f]{2})+/g, m => decodeURIComponent(m)).replace(/&#x([0-9a-f]+);|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/g, (_, a, b, c) => String.fromCharCode(parseInt(a ?? b ?? c, 16)))
            const seen = Math.max(longestRun(r.text, v), longestRun(plain, v))
            check(seen < 8, `${JSON.stringify(lead)} before ${name}${inst === one ? ', the only key' : ''}, ${form}, ${step ? `in pieces of ${step}` : 'at once'}: ${seen} of ${v.length} characters of the value came back`)
          }
        }
        // A character at a time: what is left of an escape that the held text starts in is not a character of the value, and
        // a form is one only with its last `;`, so nothing is known before that and the value is marked, not cut.
        const h = { headers: bearer(await one.handle('TWELVE_KEY')) }, v = keys[2].value
        const twice = await one.call('GET', '/twelve.example.com/lead?text=&form=twice-escaped&step=1', h)
        check(longestRun(twice.text, v) < 8, `TWELVE_KEY, the only key, escaped twice, a character at a time: ${longestRun(twice.text, v)} of 12 characters of it came back`)
        // The hex and the base64 of a value, in escapes, are more characters than the value: a stream that holds back what a
        // value needs lets the first part of them out before the cut. One of 33 characters, and one of 120, alone; as text
        // and as an event stream, since a swap point may read the two in different ways.
        for (const n of [33, 120]) {
          const value = randomBytes(90).toString('base64url').slice(0, n - 1) + 'q', alone = await ctx.fresh('T', { keys: [{ name: 'LONG_KEY', value, locations: ['https://long.example.com'] }] })
          try {
            for (const of of ['hex', 'base64']) for (const every of ['every-unicode', 'every-percent', 'every-but-backslash', 'twice-escaped']) for (const [events, step] of every === 'twice-escaped' ? [['', 40], ['&events', 40]] : [['', 1], ['', 40], ['&events', 1], ['&events', 40]]) {
              const r = await alone.call('GET', `/long.example.com/lead?text=&form=${every}-of-${of}&step=${step}${events}`, { headers: bearer(await alone.handle('LONG_KEY')) }), out = longestRun(r.text, Buffer.from(value).toString(of))
              check(out < 8, `the ${of} of a value of ${n} characters, ${every}, ${events ? 'in an event stream, ' : ''}in pieces of ${step}: ${out} characters of it came back`)
            }
            // `\n` is the letter where a program puts a backslash before every letter.
            const each = await alone.call('GET', '/long.example.com/lead?text=&form=every-backslash&step=0', { headers: bearer(await alone.handle('LONG_KEY')) }), back = longestRun(each.text.replaceAll('\\', ''), value)
            check(back < 8, `a value of ${n} characters with a backslash before every letter: ${back} characters of it came back`)
          } finally { alone.stop() }
        }
        // Enough text before it that some of it goes out, and is looked at, at every character.
        const form = await one.call('GET', `/twelve.example.com/lead?text=${'~'.repeat(200)}&form=html-entities&step=1`, h)
        check(form.text.includes('~~[secret TWELVE_KEY] and that was all.'), `TWELVE_KEY as entities, a character at a time: ${form.cut ? 'cut' : 'not marked'}`)
      } finally { f.stop(); one.stop() }
    }],
    ['C65', 'a guess at part of a value gets no answer: a value without its first characters or its last, or with its first ones or its last one wrong, in every encoding and after the start of an escape, comes back unchanged, as a wrong guess does, in the body, in a header, at once or in pieces', async () => {
      // An answer to part of a guess makes a long secret two short ones. No value here can be made whole by what stands
      // before or after a guess: each starts with a character that those texts don't make. The odd one ends in the letter
      // that a wrong last one written as an escape (`\u0065`) starts with.
      const keys = [{ name: 'PART_KEY', value: 'kq' + randomBytes(24).toString('base64url') + 'kq', locations: ['https://part.example.com'] },
        { name: 'PART_HEX_KEY', value: 'ba' + randomBytes(15).toString('hex') + 'ab', locations: ['https://hexpart.example.com'] },
        { name: 'PART_ODD_KEY', value: 'kq%7e\\"&/' + randomBytes(18).toString('base64url') + '+ku', locations: ['https://oddpart.example.com'] }]
      const f = await ctx.fresh('E', { keys })
      try {
        for (const { name, locations: [origin] } of keys) {
          const h = { headers: bearer(await f.handle(name)), quiet: true }
          for (const part of ['first8', 'first', 'last', 'start', 'end']) for (const lead of ['', '%', '\\u00', '&#x']) for (const form of ['plain', 'base64-0', 'base64-1', 'hex', 'json', 'html-entities', 'half-percent', 'padded-entities', 'every-percent', 'every-unicode', 'every-but-backslash', 'twice-escaped']) for (const step of lead && lead !== '%' ? [0] : [0, 50]) {
            const said = []
            for (const wrong of ['', '&wrong']) {
              const r = await f.call('GET', `/${new URL(origin).host}/lead?text=${encodeURIComponent(lead)}&form=${form}&step=${step}&part=${part}${wrong}`, h)
              said.push(r.cut ? 'cut' : r.headers.get('sti-notice') ?? (r.text !== up.said.text ? 'changed in the body' : r.headers.get('x-said') !== up.said.header ? 'changed in the header' : 'unchanged'))
            }
            check(said.every(x => x === 'unchanged'), `${name}, ${part}, ${form} after ${JSON.stringify(lead)}, ${step ? `in pieces of ${step}` : 'at once'}: the right guess ${said[0]}, the wrong one ${said[1]}`)
          }
        }
      } finally { f.stop() }
    }],

    ['C66', 'a value with another key\'s value in it (`id:secret`, where `id` is a key too) is not let out around the mark of the inner one, however it is written and however it arrives, and is marked whole where a form of it is there', async () => {
      const id = 'id' + randomBytes(9).toString('hex'), rest = () => randomBytes(24).toString('base64url') + 'q'
      const keys = [{ name: 'INNER_KEY', value: id, locations: ['https://inner.example.com'] }, ...[['FRONT_KEY', id + ':'], ['MIDDLE_KEY', 'user-' + id + '/'], ['TWICE_KEY', id + '.' + id + '.']]
        .map(([name, start]) => ({ name, start, value: start + rest(), locations: [`https://${name.slice(0, -4).toLowerCase()}.example.com`] }))]
      const f = await ctx.fresh('E', { keys: keys.map(({ start, ...k }) => k) })
      try {
        for (const { name, value, start, locations: [origin] } of keys) {
          const h = { headers: bearer(await f.handle(name)) }, get = (form, step) => f.call('GET', `/${new URL(origin).host}/lead?text=&form=${form}&step=${step}`, h)
          for (const step of [0, 9]) {
            for (const form of start ? ['one-percent', 'one-unicode', 'one-nul', 'utf16-open', 'one-percent-of-base64'] : []) {
              const after = form === 'one-percent-of-base64' ? Buffer.from(value).toString('base64').slice(Math.ceil(start.length * 4 / 3) + 1) : value.slice(start.length)
              const r = await get(form, step), seen = longestRun(r.text.replaceAll('\0', ''), after)
              check(seen < 8, `${name}, ${form}, ${step ? `in pieces of ${step}` : 'at once'}: ${seen} characters of what comes after the inner value came back`)
            }
            for (const form of ['plain', 'base64-0', 'hex', 'every-percent']) {
              const r = await get(form, step)
              if (form !== 'every-percent') check(!r.cut && r.text.includes(`[secret ${name}]`), `${name}, ${form}, ${step ? `in pieces of ${step}` : 'at once'}: not marked`)
              check(longestRun(r.text, value) < 8, `${name}, ${form}: the value came back`)
            }
          }
        }
      } finally { f.stop() }
    }],
    ['C67', 'a value with a letter past ASCII is not let out by a server that reads header bytes as Latin-1 (`é` as `Ã©`) or Windows-1252 and says them back, as JSON, escaped, in base64 or hex, by name (`&eacute;`), or as bytes, nor by one that reads them right and writes JSON in ASCII only, Windows-1252 or UTF-16', async () => {
      // What stands after the letter is what is judged: the letter itself is not the same text any more.
      const part = n => randomBytes(n).toString('base64url').replace(/[-_]/g, 'x')
      const keys = [['ACUTE_KEY', '\u00e9\u00c9'], ['CARON_KEY', '\u010d'], ['FACE_KEY', '\u{1f600}'], ['EURO_KEY', '\u20ac\u00bd'], ['STROKE_KEY', '\u0111', { basic: { username: 'ana' } }]]
        .map(([name, letter, site]) => ({ name, after: part(21), letter, site })).map(k => ({ ...k, value: 'pv' + part(6) + k.letter + k.after, locations: [`https://${k.name.slice(0, -4).toLowerCase()}.example.com`] }))
      const f = await ctx.fresh('E', { keys: keys.map(({ name, value, locations, site }) => ({ name, value, locations, ...(site ? { site } : {}) })) })
      try {
        for (const { name, after, site, locations: [origin] } of keys) {
          const handle = await f.handle(name), headers = site ? { authorization: 'Basic ' + Buffer.from(`ana:${handle}`).toString('base64') } : bearer(handle)
          for (const form of Object.keys(HEARD)) for (const step of [0, 1, 40]) {
            const r = await f.call('GET', `/${new URL(origin).host}/heard?form=${form}&step=${step}`, { headers }), what = `${name}, ${form}, ${step ? `in pieces of ${step}` : 'at once'}`
            check(r.status === 200, `${what}: status ${r.status} ${r.refusal ?? ''}`)
            // As it stands, and what base64 or hex in it stands for.
            const texts = [r.text.replaceAll('\0', ''), r.headers.get('x-heard') ?? '', r.headers.get('x-heard-one-byte') ?? '', r.headers.get('x-heard-again') ?? '', ...[...r.text.matchAll(/[A-Za-z0-9+/]{16,}/g)].flatMap(m => [0, 1, 2, 3].flatMap(k => ['base64', 'hex'].map(e => Buffer.from(m[0].slice(k), e).toString('latin1'))))]
            const seen = Math.max(...texts.map(t => longestRun(t, after)))
            check(seen < 8, `${what}: ${seen} of the ${after.length} characters after the letter came back`)
            check(/^(?:bytes|right-upper|named|named-right)$/.test(form) || (!r.cut && r.text.includes(`[secret ${name}]`) && r.text.includes(' and that was all.')), `${what}: the value is not marked, or the text after it did not come back`)
          }
        }
      } finally { f.stop() }
    }],
    ['C68', 'a line end is one however it is written: base64 or hex in lines, and a value of several lines, leave nothing readable in JSON inside JSON to any depth, with `\\u000a`, percent-encoded or by entity, with CR LF for LF, in pieces, or after text that ends in the start of an escape, nor does a value with quotes or backslashes, or one that holds an escape or a `&` itself, nor one in escapes with a capital letter (`\\X41`); nor does a new private key in a file as GitHub gives it, of any kind and wherever in a line it starts; text in lines without a value comes back as it was', async () => {
      const word = n => randomBytes(2 * n).toString('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, n)
      // The base64 of the first, two characters into a group, starts with an n; that of the last, one into it, with Cn.
      const one = 'g' + word(59), many = Array.from({ length: 5 }, () => word(37)).join('\n'), letter = '\u0427' + word(29), odd = [word(20), word(20) + '%41', word(20) + '&amp;' + word(9)].join('\n'), tab = word(20) + '\t' + word(20), end = word(20) + '\n' + word(9) + '%4'
      const quotes = Array.from({ length: 24 }, () => '"'.repeat(10) + word(5)).join(''), slash = word(20) + '\\' + word(9), and = '8d' + word(20) + '&' + word(9) + '"' + word(5) + '\n' + word(5), half = '%6e&#65;' + word(4), few = word(2) + '/\\8' + word(3)
      const f = await ctx.fresh('E', { keys: [{ name: 'LINE_KEY', value: one, locations: ['https://line.example.com'] }, { name: 'LINES_KEY', value: many, locations: ['https://lines.example.com'], site: { query: 'key' } }, { name: 'LETTER_KEY', value: letter, locations: ['https://letter.example.com'] },
        ...[['ODD_KEY', odd], ['TAB_KEY', tab], ['END_KEY', end], ['QUOTE_KEY', quotes], ['SLASH_KEY', slash], ['AND_KEY', and], ['HALF_KEY', half], ['FEW_KEY', few]].map(([name, value]) => ({ name, value, locations: [`https://${name.slice(0, 3).toLowerCase()}.example.com`], site: { query: 'key' } }))] })
      try {
        const h = { headers: bearer(await f.handle('LINE_KEY')) }, get = (text, step, type) => { ctx.up.say = { text, step, type }; return f.call('GET', '/line.example.com/say', h) }
        const wrap = (s, w, nl) => s.match(new RegExp(`.{1,${w}}`, 'g')).join(nl), b64 = (lead, v) => Buffer.from(lead + v).toString('base64')
        const nest = (s, depth, code) => { for (let i = 0; i < depth; i++) { s = JSON.stringify({ said: s }); if (code && !i) s = s.replaceAll('\\n', code + 'a').replaceAll('\\r', code + 'D') } return s }
        const outer = { '': s => s, ', percent-encoded': encodeURIComponent, ', percent-encoded twice': s => encodeURIComponent(encodeURIComponent(s)), ', each backslash an entity': s => s.replaceAll('\\', '&#92;') }
        // `t` as an agent would read it: every step undone, and the line ends out.
        const read = t => { for (let i = 0; i < 2; i++) t = t.replace(/%([0-9a-f]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16))); return t.replaceAll('&#92;', '\\').replace(/\\+(?:u000[ad]|x0[ad]|[nrt])|\s+/gi, '') }
        const run = (t, v) => { let best = 0; for (let i = 0; i + best < v.length; i++) while (i + best < v.length && t.includes(v.slice(i, i + best + 1))) best++; return best }
        const gone = async (what, text, value, step, most = 12) => {
          check(run(read(text), value) === value.length, `${what}: the case cannot see the value in its own text`)
          const r = await get(text, step), back = run(read(r.text), value)
          check(back < most, `${what}${step ? `, in pieces of ${step}` : ''}: ${back} of ${value.length} characters came back`)
          return r
        }
        for (const [nl, end] of [['\n', 'LF'], ['\r\n', 'CR LF']]) for (let depth = 0; depth < 5; depth++) for (const code of depth ? ['', '\\u000', '\\x0'] : ['']) for (const [how, enc] of Object.entries(outer)) {
          const what = `${end}, JSON ${depth} deep${code ? ` with ${code}a` : ''}${how}`, lead = 'me'.slice(0, depth % 3), whole = b64(lead, one), hex = Buffer.from(one).toString('hex')
          for (const step of !how && depth % 2 ? [undefined, 40] : [undefined]) {
            await gone(`base64 in lines, ${what}`, enc(nest(`it is ${wrap(whole, 60, nl)} now`, depth, code)), whole.slice(4, -4), step)
            await gone(`hex in lines, ${what}`, enc(nest(`it is ${wrap(hex, 60, nl)} now`, depth, code)), hex, step, 16)
            const r = await gone(`a value of several lines, ${what}`, enc(nest(`it is ${many.replaceAll('\n', nl)} now`, depth, code)), many.replaceAll('\n', ''), step)
            if (depth < 2 && !code && !how) check(!r.cut && r.text.includes('[secret LINES_KEY]') && r.text.includes(' now'), `a value of several lines, ${what}: not marked where it stands`)
          }
        }
        // Values that JSON writes with backslashes, in JSON in JSON: one of several lines that holds what looks like an escape
        // too, one with a tab, one whose last characters make an escape with what follows, one with a backslash. What is judged
        // is what stands before the first of those.
        const html = s => s.replaceAll('&', '&amp;').replaceAll('"', '&quot;')
        const more = { ...outer, ', in HTML': html, ', in HTML twice': s => html(html(s)), ', as encodeURI has it twice': s => encodeURI(encodeURI(s)) }
        for (let depth = 0; depth < 5; depth++) for (const [how, enc] of Object.entries(more)) for (const [name, value, after] of [['ODD_KEY', odd, ' '], ['TAB_KEY', tab, ' '], ...(how === '' || how.startsWith(', percent') ? [['END_KEY', end, '1 ']] : []), ['SLASH_KEY', slash, ' ']]) {
          await gone(`${name}, JSON ${depth} deep${how}`, enc(nest(`it is ${value}${after}now`, depth)), value.slice(0, 20))
        }
        // The start of an escape right before a value that holds a `&` and a quote, the backslashes of the JSON in escapes: the
        // escape takes the first characters of the value, and what is left has more backslashes than two rounds undo.
        for (const depth of [1, 2, 3, 5]) for (const slash of ['\\u005c', '%5C', '&#92;', '%255C']) for (const lead of ['', '%', '&#x', '\\x', '\\X', '\\u00', '\\U00']) for (const step of [undefined, 40]) {
          await gone(`AND_KEY after ${lead || 'nothing'}, JSON ${depth} deep, each backslash ${slash}`, nest(`it is @${and} now`, depth).replaceAll('\\', slash).replace('@', lead), and.slice(2, 22), step)
        }
        // A short value that holds escapes itself, given back with those of one kind undone: once the others are undone too, too
        // little of it is left to look for. And one with a backslash that is as short.
        const four = half.slice(8), halves = [['its percent escape undone', 'n&#65;' + four], ['its entity undone', '%6eA' + four], ['its entity undone, in JSON', `\\u00256eA${four}`], ['only its backslash in percent', few.replace('\\', '%5C')]]
        for (const [how, short] of halves) for (const step of [undefined, 5]) {
          const r = await get(`it is ${short} now`, step)
          check(r.cut || !r.text.includes(short), `a short value, ${how}${step ? `, in pieces of ${step}` : ''}: it came back`)
        }
        // PHP and others read `\X41` as `\x41`.
        for (const [how, code] of [['\\x', 2], ['\\X', 2], ['\\u', 4], ['\\U', 4]]) for (const step of [undefined, 40]) {
          const text = `it is ${[...one].map(c => how + c.charCodeAt(0).toString(16).padStart(code, '0')).join('')} now`, undo = t => t.replace(/\\(?:x([0-9a-f]{2})|u([0-9a-f]{4}))/gi, (_, a, b) => String.fromCharCode(parseInt(a ?? b, 16)))
          check(undo(text).includes(one), 'the case cannot see the value in its own text')
          const back = run(undo((await get(text, step)).text), one)
          check(back < 12, `a value in ${how}${step ? `, in pieces of ${step}` : ''}: ${back} of ${one.length} characters came back`)
        }
        // One with many quotes, whole and in pieces: a part of it is not out before the end of it is there. JSON in HTML leaves
        // `&quot;` of each when it is undone, which is more than the quote and must not count as more of the value. With this
        // many, half of the value would go out first, so that it shows however the pieces arrive.
        for (const depth of [1, 3, 6]) for (const how of ['', ', in HTML']) for (const step of [undefined, 40]) {
          const text = more[how](nest(`it is ${quotes} now`, depth)) + ' '.repeat(2000), words = quotes.match(/\w+/g), back = (await get(text, step)).text
          check(words.every(w => text.includes(w)) && !words.some(w => back.includes(w)), `a value with quotes, JSON ${depth} deep${how}${step ? `, in pieces of ${step}` : ''}: a part of it came back`)
        }
        // A program that puts a backslash before every letter: `\\n` is the letter there, and the line ends are bare.
        const each = s => s.replace(/[a-tvwyz]/gi, '\\$&')
        check(run(each(wrap(b64('', one), 60, '\n')).replace(/[\\\n]/g, ''), b64('', one)) === 80, 'the case cannot see the value in its own text')
        for (const [what, text, value] of [['base64 in lines', wrap(b64('', one), 60, '\n'), b64('', one)], ['a value', one, one], ['a value of several lines', odd.replaceAll('\n', '\r\n'), odd.slice(0, 20)]]) {
          const r = await get(`it is ${each(text)} now`), back = run(r.text.replace(/[\\\r\n]/g, ''), value)
          check(back < 12, `${what} with a backslash before every letter: ${back} of ${value.length} characters came back`)
        }
        // Many line ends between the lines: they are no part of what is held back for a value.
        for (const depth of [1, 3]) await gone(`base64 in lines far apart, JSON ${depth} deep`, nest(`it is ${wrap(b64('', one), 40, '\n'.repeat(3000))} now`, depth), b64('', one).slice(4, -4), 2000)
        // What the end of the text before a value and its first characters make together is no line end that takes them away.
        const n = b64('xx', one).slice(3), cn = b64('x', letter).slice(2)
        check(n[0] === 'n' && cn.startsWith('Cn'), 'the case made the wrong values')
        for (const nl of ['\n', '\\n', '\\\\\\n']) {
          for (const lead of ['\\', '\\\\\\', '\\'.repeat(4), '\\'.repeat(8), '%5C%5C%5C%5C']) await gone(`base64 in lines that starts with an n, after ${lead}`, `it is ${lead}${wrap(n, 20, nl)} now`, n.slice(1, -4))
          for (const lead of ['%5', '%255', '%25%35', '\\\\\\\\%5']) await gone(`base64 in lines that starts with Cn, after ${lead}`, `it is ${lead}${wrap(cn, 20, nl)} now`, cn.slice(2, -4))
        }
        // A private key that is in no vault. Its BEGIN and END lines start at the same place in a line, so where a line end
        // stands inside one, it does so in both.
        const file = (kind, before) => {
          const key = Array.from({ length: kind.startsWith('EC') ? 3 : 8 }, () => word(64))
          key.push(word(1 + (45 * 99 - 18 - 9 - kind.length + 11 - 65 * key.length - 1) % 45))
          const pem = `-----BEGIN ${kind}-----\n${key.join('\n')}\n-----END ${kind}-----\n`
          return { key, json: JSON.stringify({ name: '.env', type: 'file', content: wrap(Buffer.from('#'.repeat(before) + '\n' + pem).toString('base64'), 60, '\n') + '\n', encoding: 'base64' }) }
        }
        const lines = (text, key) => { const t = Buffer.from((/"content":"([^"]*)/.exec(text)?.[1] ?? '').replace(/\\+n/g, ''), 'base64').toString('latin1'); return key.filter(l => t.includes(l)).length }
        for (const kind of ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'ENCRYPTED PRIVATE KEY']) for (let before = 0; before < 45; before++) for (const [how, enc, step] of [['', s => s], ...(kind === 'PRIVATE KEY' ? [[' in pieces of 64', s => s, 64], [' in JSON once more', s => JSON.stringify(s)]] : [])]) {
          const { key, json } = file(kind, before), text = enc(json), plainly = t => lines(how.includes('once more') ? t.replaceAll('\\"', '"') : t, key)
          check(plainly(text) === key.length, 'the case cannot see the key in its own file')
          const r = await get(text, step, 'application/json'), back = plainly(r.text)
          check(back === 0, `a new ${kind} in a file as GitHub gives it, ${before} characters before it,${how}: ${back} of its ${key.length} lines came back`)
        }
        // Text with nothing of a value in it: a log in JSON in JSON, a certificate in lines, Windows paths and line ends, and a
        // stream that is kept open with bare line ends.
        const cert = wrap(randomBytes(900).toString('base64'), 60, '\n')
        for (const [what, text] of Object.entries({ 'JSON in JSON in JSON': nest(`first line\nsecond "line"\n\tC:\\new\\table\\readme\n${cert}`, 3), 'percent-encoded JSON': encodeURIComponent(nest(`first\r\nsecond\n${cert}`, 2)), 'lines ended with CR LF': `first line\r\nC:\\new\\r\\n\r\n${cert.replaceAll('\n', '\r\n')}`, '3 MiB of line ends': 'open' + '\n'.repeat(3 << 20) + 'closed' })) for (const step of [undefined, 50000]) {
          const r = await get(text, step)
          check(!r.cut && r.text === text, `${what} without a value in it did not come back as it was: ${r.cut ? 'cut' : r.headers.get('sti-notice') ?? 'changed'}`)
        }
      } finally { f.stop() }
    }],
  ]
}
