import { afterEach, beforeEach, expect, it } from 'bun:test'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { encodeSecretKey, generateSecretKey } from '../core/crypto'
import { createIdentity } from '../core/identity'
import { founderOf, initGlobalVault, initLocalVault } from '../core/init'
import { PACKAGE_VERSION } from '../core/version'
import { BUN_WITHOUT_KEY_STORE } from './no-key-store.harness'
import { requireProjectVersion } from './project-version'

const CLI = join(import.meta.dir, 'index.ts')
const OTHER_VERSION = '0.0.0-test'
let base: string
let project: string
let nested: string
let state: string
let run: string

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'tv-version-'))
  project = join(base, 'project')
  nested = join(project, 'src')
  state = join(base, 'state')
  run = join(base, 'run')
  mkdirSync(nested, { recursive: true })
  mkdirSync(join(project, '.typevault'))
  // Layout discovery only needs the marker. The invalid owner also keeps a regressed daemon start from serving.
  writeFileSync(join(project, '.typevault', 'owner.json'), '{}')
})

afterEach(() => rmSync(base, { recursive: true, force: true }))

function installVersion(root: string, version: string): void {
  const dir = join(root, 'node_modules', 'typevault')
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ version, main: './index.js' }))
  writeFileSync(join(dir, 'index.js'), "throw new Error('do not execute project code')")
}

async function cli(args: readonly string[], cwd = nested) {
  const proc = Bun.spawn([...BUN_WITHOUT_KEY_STORE, CLI, ...args], {
    cwd,
    env: {
      HOME: base,
      PATH: process.env['PATH'],
      XDG_CONFIG_HOME: join(base, 'config'),
      TYPEVAULT_STATE_DIR: state,
      TYPEVAULT_RUN_DIR: run,
      TYPEVAULT_KEY: encodeSecretKey(await generateSecretKey({ kind: 'owner' })),
    },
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

it('reports a hoisted version mismatch as a conflict', () => {
  // given a project with a different version installed in its workspace
  installVersion(base, OTHER_VERSION)

  // when the project version is checked, then it reports a conflict
  expect(() => requireProjectVersion(project, ['ls'])).toThrow(expect.objectContaining({ code: 'conflict' }))
})

it.each([
  ['a bun.lock', { 'bun.lock': '' }, 'bunx typevault'],
  ['a bun.lockb', { 'bun.lockb': '' }, 'bunx typevault'],
  ['a pnpm lockfile', { 'pnpm-lock.yaml': '' }, 'pnpm exec typevault'],
  ['a yarn lockfile', { 'yarn.lock': '' }, 'yarn exec typevault'],
  ['an npm lockfile', { 'package-lock.json': '{}' }, 'npx typevault'],
  [
    'packageManager over a lockfile',
    { 'package.json': '{"packageManager":"pnpm@9.0.0"}', 'yarn.lock': '' },
    'pnpm exec typevault',
  ],
  [
    'an unknown packageManager',
    { 'package.json': '{"packageManager":"deno@2"}', 'yarn.lock': '' },
    'yarn exec typevault',
  ],
  ['a malformed package.json', { 'package.json': '{', 'package-lock.json': '{}' }, 'npx typevault'],
  ['an unreadable package.json', { 'package.json/': '', 'package-lock.json': '{}' }, 'npx typevault'],
  [
    'a project lockfile over a workspace packageManager',
    { 'project/pnpm-lock.yaml': '', 'package.json': '{"packageManager":"yarn@4.0.0"}' },
    'pnpm exec typevault',
  ],
  ['nothing', {}, 'bunx typevault'],
] as const)('suggests the project runner for %s', (_, files, runner) => {
  // given a hoisted mismatch and the package manager files of the workspace (a trailing / makes a directory)
  installVersion(base, OTHER_VERSION)
  for (const [file, text] of Object.entries(files)) {
    if (file.endsWith('/')) mkdirSync(join(base, file))
    else writeFileSync(join(base, file), text)
  }

  // when the project version is checked, then the refusal names the runner and the command, never its arguments
  expect(() => requireProjectVersion(project, ['grant', 'add'])).toThrow(
    `this project uses typevault ${OTHER_VERSION}, not ${PACKAGE_VERSION}. did you mean \`${runner} grant add\`?`,
  )
})

it('refuses a project daemon start before creating state or run files', async () => {
  // given a hoisted mismatch and a matching copy below the vault root that must not be used
  installVersion(base, OTHER_VERSION)
  installVersion(nested, PACKAGE_VERSION)

  // when the CLI is asked to start a daemon from inside the project
  const result = await cli(['daemon', 'start'])

  // then it reports the hoisted mismatch without creating state or daemon files
  expect(result.code).toBe(1)
  expect(result.stderr).toContain(`this project uses typevault ${OTHER_VERSION}, not ${PACKAGE_VERSION}`)
  expect(result.stderr).toContain('did you mean `bunx typevault daemon start`?')
  expect(existsSync(run)).toBe(false)
  expect(existsSync(state)).toBe(false)
  expect(existsSync(join(project, '.typevault', 'owner.json'))).toBe(true)
})

it('refuses init before creating a vault or a device identity', async () => {
  // given a new project in a workspace with a different installed version
  installVersion(base, OTHER_VERSION)

  // when init would create a vault in the working directory
  const result = await cli(['init', '--machine', '--name', 'owner'])

  // then it refuses before writing the vault or the identity
  expect(result.code).toBe(1)
  expect(result.stderr).toContain(`this project uses typevault ${OTHER_VERSION}, not ${PACKAGE_VERSION}`)
  expect(existsSync(join(nested, '.typevault'))).toBe(false)
  expect(existsSync(join(base, 'config'))).toBe(false)
})

it.each(['directory', 'nested path'] as const)('guards daemon run against the explicit vault %s', async (kind) => {
  // given a mismatched vault in a different project than the daemon's working directory
  installVersion(project, OTHER_VERSION)
  const worker = join(base, 'worker')
  mkdirSync(worker)
  installVersion(worker, PACKAGE_VERSION)
  const vault = join(project, '.typevault')
  const target = kind === 'directory' ? vault : join('..', 'project', '.typevault', 'vaults', 'default')
  if (kind === 'nested path') mkdirSync(join(worker, target), { recursive: true })

  // when the daemon is pointed at the vault instead of using its cwd
  const result = await cli(['daemon', 'run', '--project-dir', target], worker)

  // then it checks the selected vault's project before creating state, and the hint keeps the explicit target
  expect(result.code).toBe(1)
  expect(result.stderr).toContain(`this project uses typevault ${OTHER_VERSION}, not ${PACKAGE_VERSION}`)
  expect(result.stderr).toContain('did you mean `bunx typevault daemon run ...` (same arguments)?')
  expect(result.stderr).not.toContain(target)
  expect(existsSync(state)).toBe(false)
  expect(existsSync(run)).toBe(false)
})

it.each(['matching', 'absent', 'global'] as const)(
  'proceeds silently with a %s project version check',
  async (mode) => {
    // given a matching nearest package, no package, or a mismatch ignored with -g
    if (mode === 'matching') {
      installVersion(base, OTHER_VERSION)
      installVersion(project, PACKAGE_VERSION)
    }
    const founder = founderOf((await createIdentity('owner', 'machine')).identity)
    const env = { HOME: base, TYPEVAULT_STATE_DIR: state }
    if (mode === 'global') {
      installVersion(project, OTHER_VERSION)
      await initGlobalVault(founder, env)
    } else {
      const vault = join(project, '.typevault')
      rmSync(join(vault, 'owner.json'))
      await initLocalVault(vault, founder, env)
    }

    // when the CLI lists the chosen vault's tiers
    const result = await cli(mode === 'global' ? ['-g', 'tier', 'ls'] : ['tier', 'ls'])

    // then the command runs normally without executing the installed package or emitting a warning
    expect(result).toMatchObject({ code: 0, stderr: '' })
    expect(result.stdout).toContain('TIER')
  },
)

it('checks the project containing a named vault, never a package inside the container', async () => {
  const container = join(project, '.typevault')
  rmSync(join(container, 'owner.json'))
  const founder = founderOf((await createIdentity('owner', 'machine')).identity)
  await initLocalVault(container, founder, { HOME: base, TYPEVAULT_VAULT: 'ops', TYPEVAULT_STATE_DIR: state })
  installVersion(container, PACKAGE_VERSION)
  installVersion(project, OTHER_VERSION)
  const args = ['--vault', 'ops', 'tier', 'ls']
  const refused = await cli(args)
  expect(refused.code).toBe(1)
  expect(refused.stderr).toContain('this project uses typevault ' + OTHER_VERSION)
  expect(refused.stderr).toContain('did you mean `bunx typevault tier ls ...` (same arguments)?')
  expect(refused.stderr).not.toContain('ops')
  installVersion(container, OTHER_VERSION)
  installVersion(project, PACKAGE_VERSION)
  const matching = await cli(args)
  expect(matching).toMatchObject({ code: 0, stderr: '' })
  expect(matching.stdout).toContain('TIER')
})

it('rejects a foreground daemon version mismatch before migrating its root-layout vault', async () => {
  installVersion(project, OTHER_VERSION)
  const result = await cli(['daemon', 'run'])
  expect(result.code).toBe(1)
  expect(result.stderr).toContain('this project uses typevault ' + OTHER_VERSION)
  expect(result.stderr).toContain('did you mean `bunx typevault daemon run`?')
  const selected = await cli(['--vault', 'default', 'daemon', 'run'])
  expect(selected.stderr).toContain('did you mean `bunx typevault daemon run ...` (same arguments)?')
  expect(existsSync(join(project, '.typevault', 'owner.json'))).toBe(true)
  expect(existsSync(state)).toBe(false)
  expect(existsSync(run)).toBe(false)
})
