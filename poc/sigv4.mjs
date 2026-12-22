// SigV4 sites (Stand-in section 5.2): an AWS secret access key never goes on the wire, so there is nothing to
// swap. The agent signs with its handle as the access key id and any secret; the swap point checks the shape, then
// signs the request itself with the key's real access key id and value (AWS Signature Version 4, HMAC-SHA256).
import { createHash, createHmac } from 'node:crypto'

const sha = b => createHash('sha256').update(b).digest('hex')
const hmac = (k, s) => createHmac('sha256', k).update(s).digest()

// RFC 3986 unreserved characters stay, everything else is %XX in upper case over its UTF-8 bytes.
export const uriEncode = (s, slash = true) => [...Buffer.from(s, 'utf8')].map(b => {
  const c = String.fromCharCode(b)
  return /[A-Za-z0-9\-._~]/.test(c) || (!slash && c === '/') ? c : '%' + b.toString(16).toUpperCase().padStart(2, '0')
}).join('')
const decode = s => { try { return decodeURIComponent(s) } catch { return null } }

// A target as AWS reads it: is every path segment and query name and value already encoded the canonical way
// (unreserved characters plain, every other byte %XX in upper case)? A swap point signs what it sends, so it sends
// only what AWS will canonicalise to the same bytes.
export function canonicalTarget(target) {
  const [path, query] = target.split(/\?(.*)/s)
  const seg = s => { const d = decode(s); return d !== null && uriEncode(d) === s }
  if (!path.split('/').every(seg)) return false
  return query === undefined || query === '' ? query === undefined : query.split('&').every(p => { const [k, v = ''] = p.split(/=(.*)/s); return k !== '' && seg(k) && seg(v) })
}

const trimAll = v => v.trim().replace(/\s+/g, ' ')

// The services of the S3 family sign the path as it is and always send the payload hash (botocore's endpoint rules say
// `disableDoubleEncoding` for exactly these); every other service encodes the path once more.
export const S3_FAMILY = new Set(['s3', 's3-outposts', 's3-object-lambda', 's3express'])
// The Authorization header for one request. `headers` is [[name, value]], lowercased or not; `sign` names the ones
// to sign (lowercase; `host` is always signed). The path is the canonical target's.
export function signV4({ method, host, target, headers, body, accessKeyId, secret, region, service, amzDate, sign }) {
  const [path, query = ''] = target.split(/\?(.*)/s)
  const uri = S3_FAMILY.has(service) ? path : uriEncode(path, false)
  const q = query === '' ? '' : query.split('&').map(p => { const [k, v = ''] = p.split(/=(.*)/s); return [k, v] }).sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0).map(([k, v]) => `${k}=${v}`).join('&')
  const all = new Map([['host', [host]]])
  for (const [h, v] of headers) { const l = h.toLowerCase(); if (l !== 'host' && sign.includes(l)) all.set(l, [...(all.get(l) ?? []), trimAll(v)]) }
  const names = [...all.keys()].sort()
  const canonical = [method, uri, q, names.map(n => `${n}:${all.get(n).join(',')}\n`).join(''), names.join(';'), sha(body)].join('\n')
  const date = amzDate.slice(0, 8), scope = `${date}/${region}/${service}/aws4_request`
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha(canonical)].join('\n')
  const key = hmac(hmac(hmac(hmac('AWS4' + secret, date), region), service), 'aws4_request')
  return `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${createHmac('sha256', key).update(toSign).digest('hex')}`
}

export const amzDate = d => d.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '')
// What the agent's Authorization must look like: its handle as the access key id, this key's region and service.
export const AGENT_AUTH = /^AWS4-HMAC-SHA256 Credential=([^/\s,]+)\/(\d{8})\/([a-z0-9-]+)\/([a-z0-9-]+)\/aws4_request, ?SignedHeaders=[a-z0-9;-]+, ?Signature=[0-9a-f]{64}$/
