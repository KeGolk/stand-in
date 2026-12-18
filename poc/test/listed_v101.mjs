import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { listedRefusal, psqlPin } from '../runner.mjs'

// RT-11, what 1.0.1's first hardening left open for psql and mysql (the same cases as Go's listed_v101_test.go).
test('v1.0.1: psql and mysql keep one host, local connection strings, no output files, and TLS on', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sti-listed-'))
  const refused = [
    ['psql', '-c', 'select 1', '-h', 'db.example.com', '-h', 'evil.example'],
    ['psql', '-c', 'select 1', '-hdb.example.com', '--host=evil.example'],
    ['psql', '-c', 'select 1', '-p', '5432', '--port', '6432'],
    ['psql', '-c', 'select 1', 'host=evil.example dbname=app'],
    ['psql', '-c', 'select 1', 'postgresql://evil.example/app'],
    ['psql', '-c', 'select 1', '-d', "host = 'evil.example' dbname=app"],
    ['psql', '-c', 'select 1', '-d', 'host=/tmp,evil.example'],
    ['psql', '-c', 'select 1', '--dbname=hostaddr=10.0.0.5'],
    ['psql', '-c', 'select 1', '-d', 'service=prod'],
    ['psql', '-c', 'select 1', '-o', 'out.txt'],
    ['psql', '-c', 'select 1', '--log-file', 'log.txt'],
    ['mysql', '-e', 'select 1', '-h', 'db.example.com', '--host=evil.example'],
    ['mysql', '-e', 'select 1', '-hdb.example.com', '-hevil.example'],
    ['mysql', '-e', 'select 1', '-P', '3306', '--port=3307'],
    ['mysql', '-e', 'select 1', '--loose-ssl-mode=DISABLED'],
    ['mysql', '-e', 'select 1', '--ssl-mo=disabled'],
    ['mysql', '-e', 'select 1', '--ssl_mode=PREFERRED'],
    ['mysql', '-e', 'select 1', '--ssl-mode', 'preferred'],
    ['mysql', '-e', 'select 1', '--loose-skip-ssl'],
    ['mysql', '-e', 'select 1', '--ssl=0'],
    ['mysql', '-e', 'select 1', '--disable-ssl-verify-server-cert'],
    ['mysql', '-e', 'select 1', '--loose-ssl-verify-server-cert=0'],
  ]
  for (const [name, ...args] of refused) assert.ok(listedRefusal(name, args, dir), `${name} ${args.join(' ')} ran`)
  const allowed = [
    ['psql', '-c', 'select 1', '-h', 'db.example.com', '-p', '5432', 'app'],
    ['psql', '-c', 'select 1', '-d', 'host=/tmp dbname=app'],
    ['psql', '--command', "select 'postgres://x'"],
    ['mysql', '-e', 'select 1', '-h', 'db.example.com', '-P', '3306'],
    ['mysql', '-e', 'select 1', '--ssl-mode=REQUIRED'],
    ['mysql', '-e', 'select 1', '--ssl-mode', 'verify_identity'],
  ]
  for (const [name, ...args] of allowed) assert.equal(listedRefusal(name, args, dir), null, `${name} ${args.join(' ')} refused`)
})

test('v1.0.1: a psql -f file is pinned to the checked bytes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sti-pin-'))
  const f = join(dir, 'q.sql')
  writeFileSync(f, 'select 1;\n')
  for (const form of [['-f', f], [`-f${f}`], ['--file', f], [`--fil=${f}`], ['-f', 'q.sql']]) {
    const p = psqlPin(['-X', ...form, '-v', 'ON_ERROR_STOP=1'], dir)
    assert.deepEqual(p.args, ['-X', '-f', '-', '-v', 'ON_ERROR_STOP=1'], form.join(' '))
    assert.equal(p.stdin.toString('utf8'), 'select 1;\n')
  }
  writeFileSync(f, '\\! id\n')
  assert.ok(psqlPin(['-f', f], dir).why, 'a meta-command in the pinned bytes ran')
  assert.deepEqual(psqlPin(['-c', 'select 1'], dir), { args: ['-c', 'select 1'], stdin: null })
})
