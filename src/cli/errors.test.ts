import { afterEach, beforeEach, expect, it, setDefaultTimeout } from 'bun:test'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, parse } from 'node:path'

import { localLayout } from '../core/layout'
import { BUN_WITHOUT_KEY_STORE } from './no-key-store.harness'

const SHORT_TMP = process.platform === 'win32' ? join(parse(tmpdir()).root, 'tmp') : '/tmp'
const CLI = join(import.meta.dir, 'index.ts')
// Tests here start real CLI processes, which a parallel run on a busy machine can stretch past the 5s default: the same
// bound the CLI scenario tests use.
setDefaultTimeout(30_000)
let root: string
let project: string
let env: Record<string, string>

async function cli(args: readonly string[]) {
  const proc = Bun.spawn([...BUN_WITHOUT_KEY_STORE, CLI, ...args], {
    cwd: project,
    env,
    stdin: 'ignore',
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

beforeEach(() => {
  mkdirSync(SHORT_TMP, { recursive: true })
  root = realpathSync(mkdtempSync(join(SHORT_TMP, 'tv-errors-')))
  project = join(root, 'project')
  mkdirSync(project)
  env = { PATH: process.env['PATH'] ?? '', HOME: join(root, 'home'), XDG_CONFIG_HOME: join(root, 'config') }
})
afterEach(async () => {
  await cli(['lock'])
  rmSync(root, { recursive: true, force: true })
})

it('reports an absent audit log in one line when following a fresh vault', async () => {
  expect((await cli(['init', '--machine'])).code).toBe(0)
  const result = await cli(['audit', '--follow'])

  expect(result.code).toBe(1)
  expect(result.stderr.trim().split('\n')).toHaveLength(1)
  expect(result.stderr).toStartWith('typevault: ')
  expect(result.stderr).toContain(localLayout(join(project, '.typevault'), env).auditLog)
})

it('reports corrupt runtime grants to doctor', async () => {
  expect((await cli(['init', '--machine'])).code).toBe(0)
  const layout = localLayout(join(project, '.typevault'), env)
  writeFileSync(layout.grantsFile, '')

  const result = await cli(['doctor'])

  expect(result.code).toBe(1)
  expect(result.stderr).toContain(layout.grantsFile)
})

it('says when a machine key is kept unprotected, at init and in doctor', async () => {
  // given a device with no OS key store (a test run never uses one)
  const init = await cli(['init', '--machine'])

  // when doctor runs
  const result = await cli(['doctor'])

  // then both say the key sits unprotected in identity.json
  expect(init.stderr).toContain('kept unprotected in identity.json')
  expect(result.code).toBe(0)
  expect(result.stdout).toContain('machine key: unprotected file\n')
})

it('reports filesystem initialization failure in one line', async () => {
  expect((await cli(['init', '--machine'])).code).toBe(0)
  rmSync(join(project, '.typevault'), { recursive: true })
  writeFileSync(join(project, '.typevault'), '')

  const result = await cli(['init', '--machine'])

  expect(result.code).toBe(1)
  expect(result.stderr.trim().split('\n')).toHaveLength(1)
  expect(result.stderr).toStartWith('typevault: ')
  expect(result.stderr).toContain('.typevault')
})
