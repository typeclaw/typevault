import { afterEach, beforeEach, expect, setDefaultTimeout } from 'bun:test'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, parse } from 'node:path'

import type { Subprocess } from 'bun'

import { type Layout } from '../../core/layout'
import { BUN_WITHOUT_KEY_STORE } from '../no-key-store.harness'

export const envIn = (dir: string) => ({ TYPEVAULT_DIR: join(dir, 'vault'), XDG_CONFIG_HOME: dir })

// Unix socket paths are limited to ~104 bytes (108 on Windows), too short under the default temp dir on macOS and
// Windows CI runners.
export const SHORT_TMP = process.platform === 'win32' ? join(parse(tmpdir()).root, 'tmp') : '/tmp'
mkdirSync(SHORT_TMP, { recursive: true })

export const CLI = join(import.meta.dir, '..', 'index.ts')
// Tests here start real CLI processes, which a parallel run on a busy machine can stretch past the 5s default: the same
// bound the CLI scenario tests use.
setDefaultTimeout(30_000)
export const PASSWORD = 'correct horse battery staple'

export type Run = { readonly code: number; readonly stdout: string; readonly stderr: string }

export let base: string
export let project: string
export let owner: Record<string, string>
export let standIn: Subprocess | undefined

export async function cli(
  args: readonly string[],
  env: Record<string, string>,
  stdin = '',
  entry = CLI,
  cwd = project,
): Promise<Run> {
  const proc = Bun.spawn([...BUN_WITHOUT_KEY_STORE, entry, ...args], {
    cwd,
    env,
    stdin: new TextEncoder().encode(stdin),
    stdout: 'pipe',
    stderr: 'pipe',
  })
  const [code, stdout, stderr] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ])
  return { code, stdout, stderr }
}

export const succeeds = (run: Run): Run => {
  expect({ code: run.code, stderr: run.code === 0 ? '' : run.stderr }).toEqual({ code: 0, stderr: '' })
  return run
}

beforeEach(async () => {
  base = realpathSync(mkdtempSync(join(SHORT_TMP, 'tvc-')))
  project = join(base, 'p')
  mkdirSync(project)
  owner = { PATH: process.env['PATH'] ?? '', XDG_CONFIG_HOME: join(base, 'alice') }
  const init = succeeds(await cli(['init', '--name', 'alice', '--vault-password-stdin'], owner, `${PASSWORD}\n`))
  expect(init.stderr).toContain('TVSK-')
})

afterEach(async () => {
  try {
    await cli(['lock'], owner)
  } finally {
    if (standIn !== undefined) {
      if (standIn.exitCode === null && standIn.signalCode === null) standIn.kill('SIGKILL')
      await standIn.exited
      standIn = undefined
    }
  }
  rmSync(base, { recursive: true, force: true })
})

// Stands in for a daemon from another release: like a real one it holds the daemon lock and answers pings with its
// PID, but with another version. Told to stop (SIGTERM, or over its control socket on Windows), it exits.
export const OTHER_RELEASE_DAEMON = `
import { appendFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { holdLock } from ${JSON.stringify(join(import.meta.dir, '..', '..', 'core', 'lock.ts'))}
const [lock, agent, control, version] = process.argv.slice(2)
if (holdLock(lock) === undefined) process.exit(2)
export const stop = () => {
  server.stop(true)
  shutdown.stop(true)
  process.exit(0)
}
export const server = Bun.serve({
  unix: agent,
  fetch: (request) => {
    const path = new URL(request.url).pathname
    if (path === '/v1/ping') return Response.json({ ok: true, pid: process.pid, version })
    appendFileSync(join(dirname(agent), 'requests'), path + '\\n')
    return new Response(null, { status: 404 })
  },
})
export const shutdown = Bun.serve({
  unix: control,
  fetch: () => {
    setTimeout(stop, 0)
    return Response.json({ ok: true })
  },
})
process.once('SIGTERM', stop)
console.log('ready')
`

export async function otherReleaseDaemon(layout: Layout, version: string | null = '0.0.0-other'): Promise<Subprocess> {
  const script = join(base, 'other-release.ts')
  writeFileSync(script, OTHER_RELEASE_DAEMON)
  mkdirSync(layout.run, { recursive: true, mode: 0o700 })
  mkdirSync(layout.sockets, { recursive: true, mode: 0o700 })
  const args = [process.execPath, script, layout.daemonLock, layout.agentSocket, layout.controlSocket]
  if (version !== null) args.push(version)
  const daemon = Bun.spawn(args, { stdout: 'pipe' })
  standIn = daemon
  const reader = daemon.stdout.getReader()
  try {
    const { value } = await reader.read()
    expect(new TextDecoder().decode(value)).toContain('ready')
  } finally {
    reader.releaseLock()
  }
  return daemon
}
