// node --test conformance/test/windows-stop.mjs
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createInterface } from 'node:readline'
import { setTimeout as delay } from 'node:timers/promises'
import { scratch, track } from '../harness.mjs'

test('Windows stop releases a tracked wrapper and its child before removing fixtures',
  { skip: process.platform !== 'win32' }, async () => {
    const work = scratch()
    const program = `
      const { spawn } = require('node:child_process')
      const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 8000)'], { stdio: 'ignore', windowsHide: true })
      child.once('spawn', () => console.log(child.pid))
      setTimeout(() => {}, 8000)
    `
    const wrapper = spawn(process.execPath, ['-e', program], { cwd: work.dir, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true })
    const stop = track(wrapper)
    try {
      const lines = createInterface({ input: wrapper.stdout })
      const [line] = await once(lines, 'line', { signal: AbortSignal.timeout(5000) })
      const pid = Number(line)
      assert.ok(Number.isInteger(pid) && pid > 0)
      stop()
      await work.remove()
      for (const owned of [wrapper.pid, pid]) {
        let alive = true
        for (let attempt = 0; attempt < 10 && alive; attempt++) {
          try { process.kill(owned, 0) } catch (err) { if (err.code !== 'ESRCH') throw err; alive = false }
          if (alive) await delay(50)
        }
        assert.equal(alive, false, 'tracked test process should have stopped')
      }
    } finally {
      stop()
      await work.remove()
    }
  })

test('Windows reports a missing tree terminator instead of reporting clean shutdown',
  { skip: process.platform !== 'win32' }, async () => {
    const work = scratch()
    const child = spawn(process.execPath, ['-e', 'console.log("ready"); setTimeout(() => {}, 8000)'],
      { cwd: work.dir, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true })
    const stop = track(child)
    const systemRoot = process.env.SystemRoot
    try {
      await once(child.stdout, 'data', { signal: AbortSignal.timeout(5000) })
      process.env.SystemRoot = work.dir
      assert.throws(stop, /could not stop the tracked Windows process tree/)
    } finally {
      process.env.SystemRoot = systemRoot
      child.kill()
      await work.remove()
    }
  })
