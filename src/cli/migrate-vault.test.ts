import { afterEach, beforeEach, expect, it, mock } from 'bun:test'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { anchorAudit, appendAudit, readAudit, verifyAudit } from '../audit/log'
import { Admin } from '../core/admin'
import { signerOf } from '../core/entries'
import { createIdentity } from '../core/identity'
import { founderOf, initLayout } from '../core/init'
import { type Layout, localLayout, vaultLayout } from '../core/layout'
import { parseEntryName } from '../core/naming'
import { Vault } from '../core/vault'
import { GrantStore } from '../daemon/grants'
import { migrateVault } from './migrate-vault'

mock.module('../core/secure-enclave', () => ({ hasTouchId: () => false }))
let base: string
beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'tv-upgrade-'))
})
afterEach(() => rmSync(base, { recursive: true, force: true }))
async function legacy(shared = false) {
  const container = join(base, '.typevault')
  const env = {
    HOME: base,
    XDG_CONFIG_HOME: join(base, 'config'),
    ...(shared ? { TYPEVAULT_STATE_DIR: join(base, 'state') } : {}),
  }
  const old = vaultLayout('local', container, env, 'default', container)
  const { owner } = await initLayout(old, founderOf((await createIdentity('machine', 'machine')).identity))
  const vault = await Vault.open(old, [owner], env)
  await new Admin(vault).addTier('team')
  const input = {
    name: parseEntryName('test'),
    tier: 'team',
    fields: { text: { type: 'secret' as const, value: 'one' } },
  }
  const first = await vault.put(input, signerOf(owner))
  await vault.scan()
  return { old, next: localLayout(container, env), owner, env, first, input, vault }
}

it.each([false, true])(
  'resumes after each durable move without losing the pin, marks or audit chain (explicit state: %s)',
  async (shared) => {
    const { old, next, owner, env, first, input, vault } = await legacy(shared)
    await vault.put({ ...input, fields: { text: { type: 'secret', value: 'two' } } }, signerOf(owner))
    await vault.scan()
    await appendAudit(old, { action: 'read', mode: 'direct' })
    await anchorAudit(old, old.anchorsFile)
    const audit = verifyAudit(old),
      pin = readFileSync(old.trustFile),
      anchor = readFileSync(old.anchorsFile)
    // Every durable step interrupts once. A restarted migration must make progress without replaying it.
    const steps = new Set<string>()
    for (;;) {
      const crash = new Error('interrupted')
      try {
        await migrateVault(next, env, (step) => {
          expect(steps.has(step)).toBe(false)
          steps.add(step)
          throw crash
        })
        break
      } catch (error) {
        if (error !== crash) throw error
      }
    }
    expect(steps.has(next.ownerFile)).toBe(true)
    expect(existsSync(old.ownerFile)).toBe(false)
    expect(readFileSync(next.trustFile)).toEqual(pin)
    expect(readFileSync(next.anchorsFile)).toEqual(anchor)
    expect(verifyAudit(next)).toEqual(audit)
    expect(existsSync(old.root)).toBe(shared)
    const reopened = await Vault.open(next, [owner], env)
    expect((await reopened.find(input.name))?.payload.fields['text']?.value).toBe('two')
    writeFileSync(join(next.entries, first.envelope.id + '.json'), JSON.stringify(first.envelope))
    expect((await reopened.scan()).problems[0]?.reason).toContain('replaced or deleted')
  },
)

it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
  'refuses a read-only upgrade and never opens the old layout',
  async () => {
    const { old, next, env } = await legacy()
    chmodSync(old.vault, 0o555)
    try {
      await expect(migrateVault(next, env)).rejects.toThrow(
        'run typevault unlock from a writable checkout to upgrade this vault',
      )
    } finally {
      chmodSync(old.vault, 0o755)
    }
    await migrateVault(next, env)
    expect(existsSync(next.ownerFile)).toBe(true)
  },
)

it('merges an old branch editing an entry through the committed rename', async () => {
  const { next, vault, owner, input, env } = await legacy()
  const git = async (...args: string[]) => {
    await Bun.$`git -c user.name=Test -c user.email=test@example.invalid -c commit.gpgsign=false ${args}`
      .cwd(base)
      .env({ PATH: process.env['PATH'], HOME: base, GIT_CONFIG_NOSYSTEM: '1', GIT_MASTER: '1' })
      .quiet()
  }
  await git('init', '-b', 'main')
  await git('add', '.typevault')
  await git('commit', '-m', 'root layout')
  await git('switch', '-c', 'old')
  const updated = await vault.put({ ...input, fields: { text: { type: 'secret', value: 'changed' } } }, signerOf(owner))
  await git('commit', '-am', 'edit entry')
  await git('switch', 'main')
  await migrateVault(next, env)
  await git('diff', '--cached', '--exit-code')
  await git('add', '.typevault')
  await git('commit', '-m', 'move vault')
  await git('merge', '--no-edit', 'old')
  expect(JSON.parse(readFileSync(join(next.entries, updated.envelope.id + '.json'), 'utf8'))).toEqual(updated.envelope)
})

function pullLayout(old: Layout, next: Layout): void {
  const pulled = join(base, 'pulled')
  renameSync(old.vault, pulled)
  mkdirSync(join(next.container, 'vaults'), { recursive: true })
  renameSync(pulled, next.vault)
}

it('carries the revocation checkpoint from the old root after pulling a migrated vault', async () => {
  const { old, next, env } = await legacy()
  await appendAudit(old, { action: 'read', mode: 'direct' })
  await anchorAudit(old)
  const before = readFileSync(old.anchorsFile, 'utf8')
  for (let seq = readAudit(old).length; seq < 99; seq++) await appendAudit(old, { action: 'read', mode: 'direct' })
  new GrantStore(old.grantsFile).issue({ tiers: ['team'], only: [], ttlMs: 60000, label: 'agent', ceiling: 'default' })
  pullLayout(old, next)
  // Resume after the append is durable but before the old-root checkpoint is removed.
  await expect(
    migrateVault(next, env, (step) => {
      if (step === 'merged audit anchors') throw new Error('interrupted append')
    }),
  ).rejects.toThrow('interrupted append')
  await migrateVault(next, env)
  const last = readAudit(next).at(-1)
  expect(last).toMatchObject({ seq: 100, action: 'grant.revoke' })
  const anchors = readFileSync(next.anchorsFile, 'utf8')
  expect(anchors.startsWith(before)).toBe(true)
  expect(JSON.parse(anchors.slice(before.length))).toMatchObject({ seq: 100, hash: last?.hash })
  expect(existsSync(join(old.vault, 'audit-anchors'))).toBe(false)
  expect(verifyAudit(next)).toEqual({ ok: true, records: 100 })
})

it.each([false, true])(
  'keeps a stopped daemon’s grant after pulling the move only with fixed state (fixed: %s)',
  async (fixed) => {
    const { old, next, env } = await legacy(fixed)
    const { token, record } = new GrantStore(old.grantsFile).issue({
      tiers: ['team'],
      only: [],
      ttlMs: 60000,
      label: 'agent',
      ceiling: 'default',
    })
    // A pull changes the committed files, not this checkout's private state.
    pullLayout(old, next)
    await migrateVault(next, env)
    const resolve = () => new GrantStore(next.grantsFile).resolve(token).record.id
    if (fixed) expect(resolve()).toBe(record.id)
    else expect(resolve).toThrow('unknown grant')
  },
)
