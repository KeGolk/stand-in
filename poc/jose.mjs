// The few JOSE pieces Stand-in needs, on node:crypto only: ES256 compact JWS and RFC 7638 thumbprints.
import { createHash, createPublicKey, sign, verify, generateKeyPairSync } from 'node:crypto'

export const b64u = buf => Buffer.from(buf).toString('base64url')
export const unb64u = s => Buffer.from(s, 'base64url')
export const sha256u = s => b64u(createHash('sha256').update(s).digest())

export function newKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const { kty, crv, x, y } = publicKey.export({ format: 'jwk' })
  return { privateKey, jwk: { kty, crv, x, y } }
}

// RFC 7638: members in lexical order, no spaces.
export function thumbprint(jwk) {
  if (jwk?.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') throw new Error('not a P-256 jwk')
  return sha256u(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
}

// Importing a JWK costs more than the signature check it serves, and the same few keys (the custodian, each holder)
// sign everything, so imported keys are kept, by thumbprint, up to 1024 of them.
const KEYS = new Map()
// Also how a key is checked to be a point on P-256: one that is not does not import.
export function publicKey(jwk) {
  const id = thumbprint(jwk)
  let key = KEYS.get(id)
  if (!key) {
    key = createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, format: 'jwk' })
    if (KEYS.size >= 1024) KEYS.delete(KEYS.keys().next().value)
    KEYS.set(id, key)
  }
  return key
}

export function signJWS(header, claims, privateKey) {
  const input = `${b64u(JSON.stringify({ ...header, alg: 'ES256' }))}.${b64u(JSON.stringify(claims))}`
  return `${input}.${b64u(sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' }))}`
}

// Parses and checks the signature with `jwk`. Throws on anything else: no `none`, no algorithm but ES256.
export function verifyJWS(jws, jwk) {
  const parts = String(jws).split('.')
  if (parts.length !== 3) throw new Error('not a compact JWS')
  let header, claims
  try { header = JSON.parse(unb64u(parts[0])); claims = JSON.parse(unb64u(parts[1])) } catch { throw new Error('unreadable JWS') }
  if (header.alg !== 'ES256') throw new Error('only ES256 is accepted')
  const key = publicKey(jwk)
  if (!verify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`), { key, dsaEncoding: 'ieee-p1363' }, unb64u(parts[2]))) throw new Error('bad signature')
  return { header, claims, input: `${parts[0]}.${parts[1]}` }
}

export function peekJWS(jws) {
  const parts = String(jws).split('.')
  if (parts.length !== 3) throw new Error('not a compact JWS')
  try { return { header: JSON.parse(unb64u(parts[0])), claims: JSON.parse(unb64u(parts[1])) } } catch { throw new Error('unreadable JWS') }
}
