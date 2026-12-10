import { afterEach, beforeEach, expect, it, spyOn } from 'bun:test'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, parse } from 'node:path'

import type { Subprocess } from 'bun'

import { globalLayout, type Layout } from '../core/layout'
import { isLockHeld } from '../core/lock'
import { startBackground, stopDaemon } from './spawn'

const LOCK_MODULE = join(import.meta.dir, '..', 'core', 'lock.ts')
// Unix socket paths are limited to ~104 bytes (108 on Windows), too short under the default temp dir on macOS and
// Windows CI runners.
const SHORT_TMP = process.platform === 'win32' ? join(parse(tmpdir()).root, 'tmp') : '/tmp'
mkdirSync(SHORT_TMP, { recursive: true })

// Stands in for a daemon whose cleanup is slow. Like a real one it holds run/daemon.lock for its whole life and
// answers pings with its PID; told to stop (SIGTERM, or over its control socket on Windows) it stops answering at
// once, cleans up for a second, marks that it finished, and exits.
const SLOW_DAEMON = `
import { join } from 'node:path'
import { holdLock } from ${JSON.stringify(LOCK_MODULE)}
const run = process.argv[2]
if (holdLock(join(run, 'daemon.lock')) === undefined) process.exit(2)
const stop = async () => {
  server.stop(true)
  control.stop(true)
  console.log('closed')
  await Bun.sleep(1000)
  await Bun.write(join(run, 'cleaned'), '')
  process.exit(0)
}
const server = Bun.serve({ unix: join(run, 'agent.sock'), fetch: () => Response.json({ ok: true, pid: process.pid }) })
const control = Bun.serve({
  unix: join(run, 'control.sock'),
  fetch: () => {
    setTimeout(stop, 0)
    return Response.json({ ok: true })
  },
})
await Bun.write(join(run, 'daemon.pid'), String(process.pid))
process.once('SIGTERM', stop)
console.log('ready')
`

// Stands in for a daemon from an older release: it answers pings, but holds no lock and reports no PID. Told to stop it
// closes its socket at once and keeps cleaning up, PID file still in place, for a second.
const OLDER_DAEMON = `
import { join } from 'node:path'
const run = process.argv[2]
const stop = async () => {
  server.stop(true)
  control.stop(true)
  console.log('closed')
  await Bun.sleep(1000)
  process.exit(0)
}
const server = Bun.serve({ unix: join(run, 'agent.sock'), fetch: () => Response.json({ ok: true }) })
const control = Bun.serve({
  unix: join(run, 'control.sock'),
  fetch: () => {
    setTimeout(stop, 0)
    return Response.json({ ok: true })
  },
})
await Bun.write(join(run, 'daemon.pid'), String(process.pid))
process.once('SIGTERM', stop)
console.log('ready')
setInterval(() => {}, 1 << 30)
`

// Stands in for the daemon that won a race to start: it takes the daemon lock at once, but opens its socket only
// half a second later, as a real one does after opening its vault. It serves until killed.
const WINNING_DAEMON = `
import { join } from 'node:path'
import { holdLock } from ${JSON.stringify(LOCK_MODULE)}
const run = process.argv[2]
if (holdLock(join(run, 'daemon.lock')) === undefined) process.exit(2)
await Bun.write(join(run, 'winner.pid'), String(process.pid))
console.log('locked')
await Bun.sleep(500)
Bun.serve({ unix: join(run, 'agent.sock'), fetch: () => Response.json({ ok: true, pid: process.pid }) })
setInterval(() => {}, 1 << 30)
`

// Stands in for the start that lost the race: it exits with a lock conflict as soon as the winner holds the lock,
// before the winner serves.
// The winner is started detached, as startBackground starts a daemon: on Windows a child that isn't dies with this
// process.
const LOSING_START = `
import { spawn } from 'node:child_process'
const [run, winner] = process.argv.slice(2)
const other = spawn(process.execPath, [winner, run], { detached: true, stdio: ['ignore', 'pipe', 'ignore'] })
await new Promise((resolve) => other.stdout.once('data', resolve))
other.unref()
console.error('a typevault daemon is still shutting down here')
process.exit(1)
`

// Stands in for a daemon being started: like a real one it refuses to start while another holds the daemon lock, and
// otherwise takes it and serves until killed.
const STARTING_DAEMON = `
import { join } from 'node:path'
import { holdLock } from ${JSON.stringify(LOCK_MODULE)}
const run = process.argv[2]
if (holdLock(join(run, 'daemon.lock')) === undefined) {
  console.error('typevault: a typevault daemon is still shutting down here')
  process.exit(1)
}
await Bun.write(join(run, 'started.pid'), String(process.pid))
Bun.serve({ unix: join(run, 'agent.sock'), fetch: () => Response.json({ ok: true, pid: process.pid }) })
setInterval(() => {}, 1 << 30)
`

let root: string
let layout: Layout
let standIns: Subprocess[] = []

beforeEach(() => {
  root = mkdtempSync(join(SHORT_TMP, 'tvp-'))
  layout = globalLayout({ TYPEVAULT_DIR: join(root, 'vault'), XDG_CONFIG_HOME: root })
  mkdirSync(layout.run, { recursive: true })
})

afterEach(() => {
  // A failing assertion must not leave a stand-in running past its test.
  for (const standIn of standIns) standIn.kill('SIGKILL')
  standIns = []
  rmSync(root, { recursive: true, force: true })
})

async function standIn(
  source: string,
): Promise<{ readonly process: Subprocess; readonly next: () => Promise<string> }> {
  const script = join(root, `stand-in-${standIns.length}.ts`)
  writeFileSync(script, source)
  const spawned = Bun.spawn([process.execPath, script, layout.run], { stdout: 'pipe' })
  standIns.push(spawned)
  const reader = spawned.stdout.getReader()
  const next = async (): Promise<string> => new TextDecoder().decode((await reader.read()).value)
  expect(await next()).toContain('ready')
  return { process: spawned, next }
}

// Windows has no SIGTERM to catch, so there a daemon is told to stop over its control socket, as stopDaemon does.
async function tellToStop(daemon: Subprocess): Promise<void> {
  if (process.platform === 'win32')
    await fetch('http://typevault/v1/shutdown', { unix: layout.controlSocket, method: 'POST' })
  else daemon.kill('SIGTERM')
}

const cleaned = (): boolean => existsSync(join(layout.run, 'cleaned'))

it.each(['Error', 'RangeError'])('quotes %s rather than the source excerpt before it', async (kind) => {
  const script = join(root, 'failed.ts')
  writeFileSync(script, `throw new ${kind}('STARTUP_CAUSE')`)

  await expect(startBackground(layout, {}, [process.execPath, script])).rejects.toMatchObject({
    code: 'unavailable',
    message: expect.stringMatching(/: (?:error|RangeError): STARTUP_CAUSE/),
  })
})

it('returns only once the daemon has finished cleaning up, not when its socket goes quiet', async () => {
  await standIn(SLOW_DAEMON)

  await stopDaemon(layout)

  expect(cleaned()).toBe(true)
})

it.skipIf(process.platform !== 'win32')('waits for Windows daemon exit after it releases the daemon lock', async () => {
  const source = `
import { join } from 'node:path'
import { holdLock } from ${JSON.stringify(LOCK_MODULE)}
const release = holdLock(join(process.cwd(), 'daemon.lock'))
if (release === undefined) process.exit(2)
const agent = Bun.serve({
  unix: join(process.cwd(), 'agent.sock'),
  fetch: () => Response.json({ ok: true, pid: process.pid }),
})
const control = Bun.serve({
  unix: join(process.cwd(), 'control.sock'),
  fetch: () => {
    setTimeout(async () => {
      await agent.stop(true)
      await control.stop(true)
      release()
      await Bun.stdin.text()
      process.exit(0)
    }, 0)
    return Response.json({ ok: true })
  },
})
console.log('ready')
`
  const script = join(root, 'exit.ts')
  writeFileSync(script, source)
  const child = Bun.spawn([process.execPath, script], { cwd: layout.run, stdin: 'pipe', stdout: 'pipe' })
  const kill = process.kill.bind(process)
  let letExit = false
  const probe = spyOn(process, 'kill').mockImplementation((pid, signal) => {
    const alive = kill(pid, signal)
    if (pid === child.pid && signal === 0 && !letExit) {
      letExit = true
      child.stdin.end()
    }
    return alive
  })
  try {
    const reader = child.stdout.getReader()
    try {
      expect(new TextDecoder().decode((await reader.read()).value)).toContain('ready')
    } finally {
      reader.releaseLock()
    }

    await stopDaemon(layout)

    expect(() => kill(child.pid, 0)).toThrow(expect.objectContaining({ code: 'ESRCH' }))
    expect(await child.exited).toBe(0)
  } finally {
    probe.mockRestore()
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    await child.exited
  }
})

it('waits, without signaling again, for a daemon that already closed its socket and is still cleaning up', async () => {
  // given a daemon told to stop elsewhere: its socket is closed, its cleanup still running
  const daemon = await standIn(SLOW_DAEMON)
  await tellToStop(daemon.process)
  expect(await daemon.next()).toContain('closed')

  // when it is stopped again
  await stopDaemon(layout)

  // then this returns only after its cleanup finished, which a second signal would have cut short
  expect(cleaned()).toBe(true)
})

it('signals the daemon that answers, never a different process its PID file names', async () => {
  // given a serving daemon whose PID file now names an unrelated process
  await standIn(SLOW_DAEMON)
  const unrelated = Bun.spawn([process.execPath, '-e', 'setTimeout(() => {}, 30_000)'])
  standIns.push(unrelated)
  writeFileSync(join(layout.run, 'daemon.pid'), String(unrelated.pid))

  // when it is stopped
  await stopDaemon(layout)

  // then the daemon finished and the unrelated process was left alone
  expect(cleaned()).toBe(true)
  expect(unrelated.exitCode).toBeNull()
})

it('refuses, rather than signals, a live process named by a PID file that holds no daemon lock', async () => {
  // given a PID file naming a running process that isn't a daemon holding the lock, and no socket
  const unrelated = Bun.spawn([process.execPath, '-e', 'setTimeout(() => {}, 30_000)'])
  standIns.push(unrelated)
  writeFileSync(join(layout.run, 'daemon.pid'), String(unrelated.pid))

  // then stopping fails closed and leaves that process alone
  await expect(stopDaemon(layout)).rejects.toMatchObject({ code: 'conflict' })
  expect(unrelated.exitCode).toBeNull()
})

it('reports nothing running when the PID file names a process that is gone', async () => {
  const gone = Bun.spawn([process.execPath, '-e', ''])
  await gone.exited
  writeFileSync(join(layout.run, 'daemon.pid'), String(gone.pid))

  await expect(stopDaemon(layout)).rejects.toMatchObject({ code: 'not_found' })
})

it('refuses to guess at a daemon from an older release, and leaves it running', async () => {
  const older = await standIn(OLDER_DAEMON)

  await expect(stopDaemon(layout)).rejects.toMatchObject({
    code: 'conflict',
    message: expect.stringContaining('Recover from a legacy daemon'),
  })

  expect(older.process.exitCode).toBeNull()
})

it('refuses to treat an older daemon that closed its socket but is still cleaning up as gone', async () => {
  // given an older daemon told to stop: socket closed, cleanup still running, no lock held
  const older = await standIn(OLDER_DAEMON)
  await tellToStop(older.process)
  expect(await older.next()).toContain('closed')

  // then stopping fails closed instead of reporting that nothing runs, so init can't clear its state under it
  await expect(stopDaemon(layout)).rejects.toMatchObject({ code: 'conflict' })
})

it('keeps waiting for the daemon that won a race to start, even before it opens its socket', async () => {
  // given a start that exits with a lock conflict while the winning daemon holds the lock but doesn't serve yet
  writeFileSync(join(root, 'winner.ts'), WINNING_DAEMON)
  writeFileSync(join(root, 'losing.ts'), LOSING_START)

  try {
    // then the start waits for the winner and succeeds instead of reporting that the daemon did not start
    await startBackground(layout, {}, [process.execPath, join(root, 'losing.ts'), layout.run, join(root, 'winner.ts')])
  } finally {
    process.kill(Number(readFileSync(join(layout.run, 'winner.pid'), 'utf8')), 'SIGKILL')
    // Windows closes a killed process's handles after it returns; removing its files before then fails with EBUSY.
    while (isLockHeld(join(layout.run, 'daemon.lock'))) await Bun.sleep(10)
  }
})

it('starts once a daemon that closed its socket but is still cleaning up has finished', async () => {
  // given a daemon told to stop: its socket is closed, its cleanup still running with the daemon lock held
  const old = await standIn(SLOW_DAEMON)
  await tellToStop(old.process)
  expect(await old.next()).toContain('closed')
  writeFileSync(join(root, 'starting.ts'), STARTING_DAEMON)

  try {
    // when a new daemon is started
    await startBackground(layout, {}, [process.execPath, join(root, 'starting.ts'), layout.run])

    // then it started after the old one's cleanup instead of losing the daemon lock to it
    expect(cleaned()).toBe(true)
    expect(existsSync(join(layout.run, 'started.pid'))).toBe(true)
  } finally {
    const started = join(layout.run, 'started.pid')
    if (existsSync(started)) process.kill(Number(readFileSync(started, 'utf8')), 'SIGKILL')
    // Windows closes a killed process's handles after it returns; removing its files before then fails with EBUSY.
    while (isLockHeld(join(layout.run, 'daemon.lock'))) await Bun.sleep(10)
  }
})

it('appends failed starts and removes the child CLI prefix from the reported reason', async () => {
  const log = join(layout.run, 'daemon.log')
  writeFileSync(log, 'earlier start\n')
  const script = join(root, 'fails.ts')
  writeFileSync(script, "console.error('typevault: no ceilings configured'); process.exit(1)\n")

  await expect(startBackground(layout, {}, [process.execPath, script])).rejects.toMatchObject({
    message: expect.stringContaining('did not start: no ceilings configured'),
  })
  expect(readFileSync(log, 'utf8')).toStartWith('earlier start\n')
})

it('finds the current failure after an earlier log with multibyte text', async () => {
  // Three bytes per character: a byte offset applied to the decoded text would land past the new output.
  writeFileSync(join(layout.run, 'daemon.log'), `${'시작'.repeat(100)}\n`)
  const script = join(root, 'fails.ts')
  writeFileSync(script, "console.error('typevault: no ceilings configured'); process.exit(1)\n")

  await expect(startBackground(layout, {}, [process.execPath, script])).rejects.toMatchObject({
    message: expect.stringContaining('did not start: no ceilings configured'),
  })
})
