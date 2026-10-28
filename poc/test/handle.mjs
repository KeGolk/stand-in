import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mint, find, HANDLE } from '../handle.mjs'
import { scrub, forms } from '../scrub.mjs'
import { plant, truthy } from './helpers.mjs'

test('C14 a minted handle is found, valid, and carries its name', () => {
  const h = mint('GITHUB_TOKEN')
  assert.match(h, /^sti1_GITHUB_TOKEN_[A-Za-z0-9]{30}$/)
  assert.deepEqual(find(`Authorization: Bearer ${h}`), [{ handle: h, name: 'GITHUB_TOKEN', valid: true }])
})

test('C14 a look-alike with a wrong checksum is found but not valid; a longer token is not a handle', () => {
  const h = mint('K1')
  const bad = h.slice(0, -1) + (h.at(-1) === 'A' ? 'B' : 'A')
  assert.equal(find(bad)[0].valid, false)
  assert.equal(find(h + 'x').length, 0)
  assert.equal(find('x' + h).length, 0)
})

test('C14 handles are unique and names are checked', () => {
  const set = new Set(Array.from({ length: 2000 }, () => mint('K')))
  assert.equal(set.size, 2000)
  assert.throws(() => mint('lower'))
  assert.throws(() => mint('1STARTS_WITH_DIGIT'))
})

test('C14 the scanner pattern is one regex anyone can copy', () => {
  assert.ok(HANDLE.source.includes('sti1_'))
})

test('C9 scrub removes plain, JSON, percent, hex and every base64 alignment', () => {
  const v = plant() + '/+=é"'
  const b = Buffer.from(v)
  const samples = [
    v, JSON.stringify({ v }), encodeURIComponent(v), b.toString('hex'), b.toString('hex').toUpperCase(),
    ...[0, 1, 2].flatMap(k => { const s = Buffer.concat([Buffer.from('xyz'.slice(0, k)), b, Buffer.from('tail')]).toString('base64'); return [s, s.replaceAll('+', '-').replaceAll('/', '_')] }),
  ]
  for (const s of samples) {
    const out = scrub(`before ${s} after`, [{ name: 'K', value: v }])
    truthy(!forms(v).some(f => out.includes(f)), 'a form of the value survived the scrub')
    truthy(out.includes('[secret K]'), 'scrubbed text names the key')
  }
})

test('C14 a vendor prefix may stand before a handle so SDK shape checks pass', () => {
  const h = mint('OPENAI_API_KEY')
  assert.equal(find(`sk-proj-${h}`)[0]?.handle, h)
  assert.equal(find(`ghp_${h}`)[0]?.handle, h)
})
