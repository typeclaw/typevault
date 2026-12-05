import { existsSync } from 'node:fs'
import { join } from 'node:path'

import { defineCommand } from 'citty'

import { verifyAudit } from '../../audit/log'
import { Admin } from '../../core/admin'
import { adoptCertWrites, type ExpiredPin } from '../../core/adopt'
import { doctor as runDoctor } from '../../core/doctor'
import { TypeVaultError } from '../../core/errors'
import { readIdentity } from '../../core/identity'
import { founderOf, initLayout, requireUnusedState } from '../../core/init'
import { globalLayout, type Layout, LOCAL_VAULT_DIR, localLayout } from '../../core/layout'
import { parseEntryName } from '../../core/naming'
import { Vault } from '../../core/vault'
import { verifyMount } from '../../daemon/client'
import { GrantStore } from '../../daemon/grants'
import { stopDaemon } from '../../daemon/spawn'
import { type Env, layoutFrom, openDirect, openPublic, runAdmin, wantsGlobal } from '../context'
import { csv, note, print, table } from '../output'
import { ensureIdentity, identityArgs } from './members'

export const init = defineCommand({
  meta: { name: 'init', description: 'Create a vault you own (and your identity, the first time)' },
  args: identityArgs,
  async run({ args }) {
    const env = process.env
    if ((env['TYPEVAULT_VAULT'] ?? 'default') !== 'default')
      throw new TypeVaultError('invalid', 'init creates default; use typevault vault add <name>')
    const layout = wantsGlobal(env) ? globalLayout(env) : localLayout(join(process.cwd(), LOCAL_VAULT_DIR), env)
    await initialize(layout, env, args)
  },
})

export async function initialize(layout: Layout, env: Env, args: Parameters<typeof ensureIdentity>[1]): Promise<void> {
  requireUnusedState(layout, env)
  if (existsSync(join(layout.vault, 'remote.json')))
    throw new TypeVaultError('conflict', 'a remote vault already exists here')
  await verifyMount(layout, env)
  const founder = founderOf(await ensureIdentity(env, args))
  await stopStaleDaemon(layout)
  const { owner } = await initLayout(layout, founder)
  await new Admin(await Vault.open(layout, [owner], env)).addTier(STARTER_TIER)
  print(`vault created at ${layout.vault} with tier "${STARTER_TIER}", owned by ${founder.name}`)
  note(
    layout.scope === 'global'
      ? 'It holds no key in the clear: safe to sync with git.'
      : 'Commit .typevault/: it holds no key in the clear.',
  )
  note('next: typevault set <name> --stdin (more tiers: typevault tier add <name>)')
}

/** A daemon still running here served a vault that no longer exists; a new vault can't start beside it. */
async function stopStaleDaemon(layout: Layout): Promise<void> {
  if (existsSync(layout.ownerFile)) return
  await stopDaemon(layout).catch((error: unknown) => {
    if (!(error instanceof TypeVaultError && error.code === 'not_found')) throw error
  })
}

/** Created by `init` so `set` and `grant` work before any tier design; as the only tier, `set` picks it. */
const STARTER_TIER = 'default'

const named = { name: { type: 'positional', required: true } } as const
const pair = {
  tier: { type: 'positional', required: true },
  included: { type: 'positional', required: true },
} as const

export const tier = defineCommand({
  meta: { name: 'tier', description: 'Manage tiers (owner)' },
  subCommands: {
    ls: defineCommand({
      meta: { name: 'ls' },
      async run() {
        const tiers = Object.entries((await openPublic(process.env)).state.tiers)
        print(
          table([
            ['TIER', 'GEN', 'INCLUDES'],
            ...tiers.map(([name, g]) => [name, String(g.gen), g.includes.join(', ')]),
          ]),
        )
      },
    }),
    add: defineCommand({
      meta: { name: 'add' },
      args: named,
      run: async ({ args }) => void (await runAdmin(process.env, { op: 'tier.add', name: args.name })),
    }),
    rm: defineCommand({
      meta: { name: 'rm' },
      args: named,
      run: async ({ args }) => void (await runAdmin(process.env, { op: 'tier.rm', name: args.name })),
    }),
    include: defineCommand({
      meta: { name: 'include', description: '<tier> reaches everything <included> reaches' },
      args: pair,
      run: async ({ args }) =>
        void (await runAdmin(process.env, { op: 'tier.include', tier: args.tier, included: args.included })),
    }),
    exclude: defineCommand({
      meta: { name: 'exclude', description: 'Drop an include and rotate the included tier' },
      args: pair,
      async run({ args }) {
        const { affected } = await runAdmin(process.env, {
          op: 'tier.exclude',
          tier: args.tier,
          included: args.included,
        })
        printRotation(args.included, affected)
      },
    }),
  },
})

function parseExpiredPin(input: string): ExpiredPin {
  const at = input.lastIndexOf('@')
  const digest = at === -1 ? '' : input.slice(at + 1)
  if (!/^[0-9a-f]{16}$/.test(digest))
    throw new TypeVaultError('invalid', `--adopt-expired expects <name>@<digest> as doctor lists it, got "${input}"`)
  return { name: parseEntryName(input.slice(0, at)), digest }
}

function printRotation(tierName: string, affected: readonly string[]): void {
  print(`rotated ${tierName}`)
  if (affected.length === 0) return
  note('Git history keeps the old ciphertext. Rotate these secrets at their source, then re-set them:')
  for (const name of affected) note(`  ${name}`)
}

export const key = defineCommand({
  meta: { name: 'key', description: 'Rotate tier keys (owner)' },
  subCommands: {
    rotate: defineCommand({
      meta: {
        name: 'rotate',
        description: 'Rotate every reachable tier key; flag their secrets for rotation at source',
      },
      args: named,
      async run({ args }) {
        printRotation(args.name, (await runAdmin(process.env, { op: 'key.rotate', name: args.name })).affected)
      },
    }),
  },
})

export const ceiling = defineCommand({
  meta: { name: 'ceiling', description: 'The most an admin socket may grant (owner)' },
  subCommands: {
    ls: defineCommand({
      meta: { name: 'ls' },
      async run() {
        const ceilings = Object.entries((await openPublic(process.env)).state.ceilings)
        print(table([['SOCKET', 'TIER'], ...ceilings]))
      },
    }),
    set: defineCommand({
      meta: { name: 'set' },
      args: { name: { type: 'positional', required: true }, tier: { type: 'positional', required: true } },
      run: async ({ args }) =>
        void (await runAdmin(process.env, { op: 'ceiling.set', name: args.name, tier: args.tier })),
    }),
    rm: defineCommand({
      meta: { name: 'rm' },
      args: named,
      run: async ({ args }) => void (await runAdmin(process.env, { op: 'ceiling.rm', name: args.name })),
    }),
  },
})

export const signer = defineCommand({
  meta: { name: 'signer', description: 'Extra keys allowed to sign entries (owner)' },
  subCommands: {
    ls: defineCommand({
      meta: { name: 'ls' },
      async run() {
        const signers = Object.entries((await openPublic(process.env)).state.signers)
        print(
          table([['ID', 'TIERS', 'PUBLIC KEY'], ...signers.map(([id, s]) => [id, s.tiers.join(','), s.signPublic])]),
        )
      },
    }),
    add: defineCommand({
      meta: { name: 'add' },
      args: {
        id: { type: 'positional', required: true },
        publicKey: { type: 'positional', required: true, description: 'Base64 Ed25519 public key' },
        tiers: { type: 'string', required: true, description: 'Comma-separated tiers, or *' },
      },
      run: async ({ args }) =>
        void (await runAdmin(process.env, {
          op: 'signer.add',
          id: args.id,
          publicKey: args.publicKey,
          tiers: csv(args.tiers),
        })),
    }),
    rm: defineCommand({
      meta: { name: 'rm' },
      args: named,
      run: async ({ args }) => void (await runAdmin(process.env, { op: 'signer.rm', name: args.name })),
    }),
  },
})

export const doctor = defineCommand({
  meta: { name: 'doctor', description: 'Verify entries and the audit trail; --fix resolves merges and duplicates' },
  args: {
    fix: { type: 'boolean' },
    'adopt-expired': {
      type: 'string',
      description:
        'Comma-separated <name>@<digest> of sealed-grant writes to keep although their certificate expired before adoption, as `doctor --fix` lists them (nothing proves when they were written)',
    },
  },
  async run({ args }) {
    new GrantStore(layoutFrom(process.env).grantsFile)
    const vault = await openDirect(process.env)
    if (args.fix === true) {
      if (vault.layout.remote)
        throw new TypeVaultError(
          'unavailable',
          'repair the source vault before publishing it; doctor --fix cannot edit a managed mirror',
        )
      const adoption = await adoptCertWrites(vault, { expired: csv(args['adopt-expired'] ?? '').map(parseExpiredPin) })
      for (const name of adoption.adopted) print(`adopted sealed write: ${name}`)
      for (const write of adoption.expired)
        print(
          `expired sealed write: ${write.name} rev ${write.rev} at ${write.at} (its certificate expired before adoption; keep this exact write with \`--adopt-expired ${write.name}@${write.digest}\` only if you know it was written in time)`,
        )
    }
    const report = await runDoctor(vault, args.fix === true)
    for (const problem of report.problems) print(`problem: ${problem.file}: ${problem.reason}`)
    for (const file of report.mergesResolved) print(`merged: ${file}`)
    for (const dup of report.duplicatesRemoved) print(`${args.fix === true ? 'removed' : 'duplicate'}: ${dup}`)
    for (const dup of report.duplicatesKept)
      print(
        `same name in several tiers: ${dup} (if the tiers are unrelated, reads of it fail: keep one with \`typevault rm <name> --tier <g>\`)`,
      )
    for (const name of report.needsRotation) print(`needs rotation: ${name}`)
    const identity = readIdentity(process.env)
    if (identity?.kind === 'machine' && 'key' in identity) print('machine key: unprotected file')
    // Anchors from the owner chain this vault was opened against, not from rereading owner.json.
    const audit = verifyAudit(vault.layout, vault.layout.anchorsFileFor(vault.state.origin))
    print(audit.ok ? `audit: ok (${audit.records} records)` : `audit: BROKEN: ${audit.reason}`)
    if (report.problems.length > 0 || !audit.ok) process.exitCode = 1
  },
})
