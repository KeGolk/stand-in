#!/usr/bin/env node
// The reference run binding as a program (Stand-in section 7.8), for the conformance suite (conformance/cli.mjs):
//   node standin-run.mjs --config FILE run NAME... -- PROGRAM [ARGS...]
// FILE is the suite's config. The exit status is the program's; 77 when the run is refused, 78 when the config is.
import { readFileSync } from 'node:fs'
import { run } from './runner.mjs'
import { strictJSON } from './jose.mjs'

const a = process.argv.slice(2)
const at = a.indexOf('--config'), r = a.indexOf('run', at + 2), dash = a.indexOf('--', r + 1)
if (at < 0 || r < 0 || dash < 0) { console.error('usage: standin-run.mjs --config FILE run NAME... -- PROGRAM [ARGS...]'); process.exit(64) }
let cfg
try { cfg = strictJSON(readFileSync(a[at + 1])) } catch { console.error('stand-in: refusing to start: the config cannot be read'); process.exit(78) }
process.exitCode = await run(cfg, { names: a.slice(r + 1, dash), argv: a.slice(dash + 1) })
