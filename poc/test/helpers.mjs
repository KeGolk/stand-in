import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Gate } from '../gate.mjs'
import { Receipts } from '../receipts.mjs'
import { newKey } from '../jose.mjs'

// Secret values never go into an assertion: a failing assert prints both sides, and that output reaches transcripts.
export const truthy = (cond, msg) => assert.ok(cond, msg)
export const plant = () => 'pv_' + randomBytes(24).toString('base64url')
export const dir = () => mkdtempSync(join(tmpdir(), 'sti-'))

export function refused(d, code) {
  assert.ok(d.refuse, `expected refusal ${code}, got a forward`)
  assert.equal(d.refuse.code, code)
}

export const header = (d, name) => d.forward.headers.find(([h]) => h.toLowerCase() === name.toLowerCase())?.[1]

export function setup({ keys, approver, clock } = {}) {
  const values = { GITHUB_TOKEN: plant(), OPENAI_API_KEY: plant() }
  const custodian = { id: 'https://custodian.example', ...newKey() }
  const gate = new Gate({
    audience: 'https://gate.example',
    anchor: { id: custodian.id, jwk: custodian.jwk },
    approver, clock,
    receipts: new Receipts(join(dir(), 'receipts.jsonl')),
    keys: keys ?? [
      { name: 'GITHUB_TOKEN', value: values.GITHUB_TOKEN, locations: ['https://api.github.com'], actions: ['GET', 'POST'], paths: ['/repos/', '/user'] },
      { name: 'OPENAI_API_KEY', value: values.OPENAI_API_KEY, locations: ['https://api.openai.com'] },
    ],
  })
  const handle = n => gate.manifest().keys.find(k => k.name === n).handle
  return { gate, values, custodian, handle }
}

export const req = (o) => ({ method: 'GET', host: 'api.github.com', path: '/user', headers: [], body: Buffer.alloc(0), ...o })
