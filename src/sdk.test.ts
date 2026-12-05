import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import { chmodSync, cpSync, existsSync, mkdtempSync, realpathSync, rmSync, mkdirSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, parse } from 'node:path'

import { createClient, parseEntryName } from 'typevault'
import { createAdmin } from 'typevault/admin'
import { createRedactor } from 'typevault/redact'

import { BUN_WITHOUT_KEY_STORE } from './cli/no-key-store.harness'
import { Admin } from './core/admin'
import { encodeSecretKey, type SecretKey } from './core/crypto'
import { signerOf } from './core/entries'
import { createIdentity, writeIdentity } from './core/identity'
import { founderOf, initGlobalVault } from './core/init'
import { globalLayout } from './core/layout'
import { Vault } from './core/vault'
import { type RunningDaemon, startDaemon } from './daemon/daemon'
import { stopDaemon } from './daemon/spawn'

// Unix socket paths are limited to ~104 bytes (108 on Windows), too short under the default temp dir on macOS and
// Windows CI runners.
const SHORT_TMP = process.platform === 'win32' ? join(parse(tmpdir()).root, 'tmp') : '/tmp'
mkdirSync(SHORT_TMP, { recursive: true })

let root: string
let owner: SecretKey
let daemon: RunningDaemon | undefined
const n = parseEntryName

type Env = Record<string, string>

/** A global vault owned by a machine identity, the way a CI host or agent box holds its key. */
async function machineVault(env: Env): Promise<SecretKey> {
  const { identity } = await createIdentity('owner', 'machine')
  writeIdentity(env, identity)
  return (await initGlobalVault(founderOf(identity), env)).owner
}

const envIn = (root: string): Env => ({ TYPEVAULT_DIR: join(root, 'vault'), XDG_CONFIG_HOME: root })
const at = (root: string) => ({ dir: join(root, 'vault'), env: { XDG_CONFIG_HOME: root } })

beforeEach(async () => {
  root = mkdtempSync(join(SHORT_TMP, 'tvs-'))
  owner = await machineVault(envIn(root))
  const vault = await Vault.open(globalLayout(envIn(root)), [owner], {})
  const admin = new Admin(vault)
  await admin.addTier('member')
  await admin.addTier('trusted')
  await admin.include('trusted', 'member')
  await vault.put(
    { name: n('openai'), fields: { key: { type: 'secret' as const, value: 'sk-test-openai' } }, tier: 'member' },
    signerOf(owner),
  )
  await vault.put(
    { name: n('stripe'), fields: { key: { type: 'secret' as const, value: 'sk_live_x' } }, tier: 'trusted' },
    signerOf(owner),
  )
  daemon = await startDaemon({ layout: globalLayout(envIn(root)), env: envIn(root), keys: [owner] })
})

afterEach(async () => {
  await daemon?.stop()
  rmSync(root, { recursive: true, force: true })
})

describe('sdk', () => {
  it('issues a live grant and reads through it', async () => {
    const admin = createAdmin(at(root))
    const grant = await admin.grant({ tiers: ['member'], label: 'sdk:test' })
    const client = await createClient({ grant, ...at(root) })
    expect((await client.list()).map((entry): string => entry.name)).toEqual(['openai'])
    expect((await client.get(n('openai'))).fields).toEqual({
      key: { type: 'secret' as const, value: 'sk-test-openai' },
    })
    const redactor = createRedactor(await client.readValues())
    expect(redactor.redact('key=sk-test-openai')).toBe('key=[redacted]')
  })

  it('reads a sealed grant without the daemon round trip', async () => {
    const grant = await createAdmin(at(root)).grant({ tiers: ['member'], sealed: true })
    expect(grant.startsWith('tvg1:')).toBe(true)
    // An empty container in CI has no vault files, but the bundle supplies its own values.
    const dir = join(root, 'empty')
    mkdirSync(dir)
    const env = { ...envIn(root), TYPEVAULT_DIR: dir, TYPEVAULT_GRANT: grant }
    const offline = await createClient({ env })
    expect((await offline.get(n('openai'))).fields).toMatchObject({ key: { value: 'sk-test-openai' } })
    await expect(offline.remove(n('openai'))).rejects.toMatchObject({ code: 'unavailable' })
    const cli = await Bun.$`${BUN_WITHOUT_KEY_STORE} ${join(import.meta.dir, 'cli', 'index.ts')} ls --json`
      .cwd(root)
      .env(env)
      .quiet()
      .json()
    expect(cli).toMatchObject([{ name: 'openai' }])
    // The original two-part sealed format (no vault suffix) still selects default.
    expect(grant.split('.')).toHaveLength(2)
    const client = await createClient({ grant, ...at(root) })
    expect((await client.get(n('openai'))).fields).toEqual({
      key: { type: 'secret' as const, value: 'sk-test-openai' },
    })
  })

  it('reads an unsuffixed sealed grant from a read-only legacy checkout without migrating it', async () => {
    const grant = await createAdmin(at(root)).grant({ tiers: ['member'], sealed: true })
    expect(grant.split('.')).toHaveLength(2)
    const project = join(root, 'ci')
    const container = join(project, '.typevault')
    cpSync(globalLayout(envIn(root)).vault, container, { recursive: true })
    const env = { HOME: root, XDG_CONFIG_HOME: join(root, 'ci-config'), TYPEVAULT_GRANT: grant }
    chmodSync(container, 0o555)
    try {
      const access = await createClient({ dir: container, env })
      expect((await access.get(n('openai'))).fields).toMatchObject({ key: { value: 'sk-test-openai' } })
      const got = await Bun.$`${BUN_WITHOUT_KEY_STORE} ${join(import.meta.dir, 'cli', 'index.ts')} get openai --reveal`
        .cwd(project)
        .env(env)
        .quiet()
        .text()
      expect(got.trim()).toBe('sk-test-openai')
      if (process.platform !== 'win32') expect(statSync(container).mode & 0o777).toBe(0o555)
      expect(existsSync(join(container, 'owner.json'))).toBe(true)
      expect(existsSync(env.XDG_CONFIG_HOME)).toBe(false)
    } finally {
      chmodSync(container, 0o755)
    }
  })

  it('uses only the derived socket beneath an empty mount-point container', async () => {
    const container = join(realpathSync(root), 'project', '.typevault')
    mkdirSync(container, { recursive: true })
    const env = { ...envIn(root), TYPEVAULT_DIR: container, HOME: root }
    const mounted = globalLayout(env)
    const serverEnv = { ...envIn(root), TYPEVAULT_RUN_DIR: mounted.sockets }
    // Serve the real checkout at exactly the path an empty checkout derives, without any client override.
    await daemon?.stop()
    daemon = await startDaemon({ layout: globalLayout(serverEnv), env: serverEnv, keys: [owner] })
    const { TYPEVAULT_DIR: _, ...projectEnv } = env
    const statusCommand = (clientEnv: Env = env) =>
      Bun.$`${BUN_WITHOUT_KEY_STORE} ${join(import.meta.dir, 'cli', 'index.ts')} daemon status`
        .cwd(join(root, 'project'))
        .env(clientEnv)
        .quiet()
    const status = await statusCommand().json()
    expect(status.tiers).toContain('member')
    const token = await createAdmin({ env }).grant({ tiers: ['member'] })
    expect((await (await createClient({ env, grant: token })).list()).map((e): string => e.name)).toEqual(['openai'])
    const localMount = { ...projectEnv, TYPEVAULT_RUN_DIR: mounted.sockets }
    expect((await statusCommand(localMount).json()).tiers).toContain('member')
    const got = await Bun.$`${BUN_WITHOUT_KEY_STORE} ${join(import.meta.dir, 'cli', 'index.ts')} ls --json`
      .cwd(join(root, 'project'))
      .env({ ...projectEnv, TYPEVAULT_GRANT: token })
      .quiet()
      .json()
    expect(got).toMatchObject([{ name: 'openai' }])
    const mismatch = await statusCommand({ ...localMount, TYPEVAULT_VAULT: 'ops' }).nothrow()
    expect(mismatch.exitCode).toBe(1)
    expect(mismatch.stderr.toString()).toContain('socket serves a different vault')
    await daemon.stop()
    daemon = undefined
    expect(await statusCommand({ ...env, TYPEVAULT_RUN_DIR: mounted.sockets }).text()).toBe('not running\n')
    expect(await statusCommand(localMount).text()).toBe('not running\n')
  })

  it.each([{}, { TYPEVAULT_RUN_DIR: 'run' }, { TYPEVAULT_STATE_DIR: 'state' }])(
    'rejects an unknown status vault in an initialized container (%j)',
    async (overrides) => {
      const result =
        await Bun.$`${BUN_WITHOUT_KEY_STORE} ${join(import.meta.dir, 'cli', 'index.ts')} --vault typo daemon status`
          .cwd(root)
          .env({
            ...envIn(root),
            ...Object.fromEntries(Object.entries(overrides).map(([key, dir]) => [key, join(root, dir)])),
          })
          .quiet()
          .nothrow()
      expect(result.exitCode).toBe(1)
      expect(result.stderr.toString()).toContain('unknown vault "typo"')
    },
  )

  it('lists and revokes grants by label', async () => {
    const admin = createAdmin(at(root))
    const grant = await admin.grant({ tiers: ['member'], label: 'sdk:revoke' })
    expect((await admin.list()).map((info) => info.label)).toContain('sdk:revoke')
    expect(await admin.revoke({ label: 'sdk:revoke' })).toHaveLength(1)
    const client = await createClient({ grant, ...at(root) })
    await expect(client.list()).rejects.toMatchObject({ code: 'denied' })
  })

  it('reaches the global vault only when global is asked for', async () => {
    // given a global vault in the home directory and no project vault around
    const home = mkdtempSync(join(SHORT_TMP, 'tvx-'))
    const env = { HOME: home, XDG_CONFIG_HOME: join(home, '.config') }
    const key = await machineVault(env)
    const vault = await Vault.open(globalLayout(env), [key], {})
    await new Admin(vault).addTier('member')
    await vault.put(
      { name: n('openai'), fields: { key: { type: 'secret' as const, value: 'sk-global' } }, tier: 'member' },
      signerOf(key),
    )
    // This repo dogfoods its own .typevault/, so leave it for a directory with none.
    const cwd = process.cwd()
    process.chdir(home)

    // then only global: true reads it
    try {
      await expect(createClient({ direct: true, env })).rejects.toMatchObject({ code: 'not_found' })
      const client = await createClient({ direct: true, global: true, env })
      expect((await client.get(n('openai'))).fields).toEqual({ key: { type: 'secret' as const, value: 'sk-global' } })
    } finally {
      process.chdir(cwd)
      rmSync(home, { recursive: true, force: true })
    }
  })

  it('starts the global daemon where its caller looks for it, from an SDK env without HOME', async () => {
    // given a global vault whose private state lives under a HOME that is not the account's
    const home = mkdtempSync(join(SHORT_TMP, 'tvh-'))
    const env = { HOME: home }
    const { identity, key: member } = await createIdentity('owner', 'machine')
    if (identity.kind !== 'machine') throw new Error('not a machine identity')
    const { owner: key } = await initGlobalVault(founderOf(identity), env)
    await new Admin(await Vault.open(globalLayout(env), [key], {})).addTier('member')
    const script = join(home, 'list.ts')
    await Bun.write(
      script,
      `import { createAdmin } from ${JSON.stringify(join(import.meta.dir, 'admin.ts'))}
const admin = createAdmin({ dir: ${JSON.stringify(join(home, '.typevault'))}, env: { TYPEVAULT_KEY: ${JSON.stringify(encodeSecretKey(member))} } })
console.log(JSON.stringify(await admin.list()))`,
    )

    try {
      // when a process started with that HOME lists grants with only the machine key, starting the daemon
      const run = Bun.spawn([process.execPath, script], {
        env: { HOME: home, PATH: process.env['PATH'] ?? '' },
        stdout: 'pipe',
        stderr: 'pipe',
      })
      const [code, out, err] = await Promise.all([
        run.exited,
        new Response(run.stdout).text(),
        new Response(run.stderr).text(),
      ])

      // then the daemon it started serves where it looks
      expect({ code, out: out.trim(), err }).toEqual({ code: 0, out: '[]', err: '' })
    } finally {
      await stopDaemon(globalLayout(env)).catch(() => undefined)
      rmSync(home, { recursive: true, force: true })
    }
  }, 20_000)

  it('refuses local keys unless direct mode is asked for', async () => {
    await expect(createClient(at(root))).rejects.toMatchObject({ code: 'denied' })
    const client = await createClient({ ...at(root), direct: true })
    expect((await client.get(n('stripe'))).fields).toEqual({ key: { type: 'secret' as const, value: 'sk_live_x' } })
  })
})

it.each([false, true])('routes a named grant without a vault option (sealed=%s)', async (sealed) => {
  // given ops beside default, served by its own daemon
  const env = { ...envIn(root), TYPEVAULT_VAULT: 'ops' }
  const key = await machineVault(env)
  const vault = await Vault.open(globalLayout(env), [key], env)
  await new Admin(vault).addTier('ops')
  const running = await startDaemon({ layout: vault.layout, keys: [key], env })
  try {
    const grant = await createAdmin({ ...at(root), vault: 'ops' }).grant({ tiers: ['ops'], sealed })
    // then only ops is selected, and an explicit conflicting vault is refused
    expect(await (await createClient({ ...at(root), grant })).list()).toEqual([])
    await expect(createClient({ ...at(root), grant, vault: 'default' })).rejects.toMatchObject({ code: 'denied' })
  } finally {
    await running.stop()
  }
})
