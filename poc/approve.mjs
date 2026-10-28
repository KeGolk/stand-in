// The approver's side of a signed approval (Stand-in section 8, 0.2). On a Mac the key lives in the Secure Enclave and
// signs only after Touch ID; this file stands in for that with an ordinary P-256 key.
import { randomUUID } from 'node:crypto'
import { signJWS } from './jose.mjs'

export function signApproval({ key, audience, digest, decision = 'allow', remember = 0, uses, ttl = 120, now = Date.now() / 1000 }) {
  const iat = Math.floor(now)
  return signJWS({ typ: 'sti-approval+jwt' }, { aud: audience, digest, decision, iat, exp: iat + ttl, jti: randomUUID(), ...(remember ? { remember, uses } : {}) }, key.privateKey)
}
