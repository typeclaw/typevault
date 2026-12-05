import { existsSync, mkdirSync, rmSync, rmdirSync } from 'node:fs'
import { dirname, join } from 'node:path'

import { defineCommand } from 'citty'

import { TypeVaultError } from '../../core/errors'
import { atomicWrite, ensureDir } from '../../core/fsx'
import { claimDaemon } from '../../core/holder'
import { requireUnusedState } from '../../core/init'
import {
  localLayout,
  mirrorLayout,
  requireLocal,
  resolveRemote,
  validateVaultName,
  vaultNames,
  type Layout,
} from '../../core/layout'
import { holdLock, withLock } from '../../core/lock'
import { readOwner, trustOwner } from '../../core/owner-trust'
import { fetchMirror, lastSync } from '../../core/remote'
import { servingVault } from '../../daemon/client'
import { hasSession, lockVault } from '../../daemon/spawn'
import { findLayout, type Env } from '../context'
import { migrateVault } from '../migrate-vault'
import { print, table } from '../output'
import { initialize } from './admin'

function target(env: Env, name?: string): Layout {
  if (env['TYPEVAULT_GRANT']) throw new TypeVaultError('denied', 'a grant cannot manage vaults')
  if (name !== undefined && env['TYPEVAULT_VAULT'] !== undefined && name !== env['TYPEVAULT_VAULT'])
    throw new TypeVaultError('invalid', 'vault name conflicts with --vault or TYPEVAULT_VAULT')
  const selected = { ...env, TYPEVAULT_VAULT: validateVaultName(name ?? env['TYPEVAULT_VAULT'] ?? 'default') }
  return findLayout(selected) ?? localLayout(join(process.cwd(), '.typevault'), selected)
}
const named = { name: { type: 'positional', required: true } } as const
export const vault = defineCommand({
  meta: { name: 'vault', description: 'Manage the named vaults in this container' },
  subCommands: {
    add: defineCommand({
      meta: { name: 'add', description: 'Create a local vault or attach a remote vault' },
      args: {
        ...named,
        url: { type: 'positional', required: false },
        machine: { type: 'boolean', description: 'Create a machine identity on first use' },
      },
      async run({ args }) {
        if (args._.length > 2) throw new TypeVaultError('invalid', 'usage: typevault vault add <name> [url]')
        const layout = target(process.env, args.name)
        await migrateVault(layout, process.env)
        if (existsSync(layout.vault)) throw new TypeVaultError('conflict', 'vault already exists: ' + args.name)
        requireUnusedState(layout, process.env)
        if (layout.scope === 'global') ensureDir(layout.container, 0o700)
        mkdirSync(dirname(layout.vault), { recursive: true })
        mkdirSync(layout.vault)
        try {
          if (args.url !== undefined) {
            const mirror = mirrorLayout(layout, args.url, process.env)
            const vault = await fetchMirror(mirror, args.url, process.env)
            atomicWrite(join(layout.vault, 'remote.json'), JSON.stringify({ url: args.url, vault }, null, 2) + '\n')
          } else await initialize(layout, process.env, { machine: args.machine })
        } catch (error) {
          try {
            rmdirSync(layout.vault)
          } catch (cleanup) {
            if (
              !(cleanup instanceof Error && 'code' in cleanup && ['ENOTEMPTY', 'EEXIST'].includes(String(cleanup.code)))
            )
              throw cleanup
          }
          throw error
        }
      },
    }),
    ls: defineCommand({
      meta: { name: 'ls', description: 'List local and remote vaults' },
      async run() {
        const selected = target(process.env)
        const rows = [['NAME', 'KIND', 'STATE', 'URL', 'LAST SYNC']]
        for (const name of vaultNames(selected.container)) {
          const env =
            name === selected.name
              ? process.env
              : {
                  ...process.env,
                  TYPEVAULT_STATE_DIR: undefined,
                  TYPEVAULT_RUN_DIR: undefined,
                }
          const layout = resolveRemote(localLayout(selected.container, { ...env, TYPEVAULT_VAULT: name }), env)
          const remote = layout.remote
          if (!remote && !existsSync(layout.ownerFile)) continue
          // Unmounted aliases share the URL's socket. An explicit endpoint must still match by vault name.
          const unlocked =
            remote && !env['TYPEVAULT_STATE_DIR'] && !env['TYPEVAULT_RUN_DIR']
              ? await hasSession(layout)
              : await hasSession(layout, async (socket) => (await servingVault(socket))?.vault === name)
          rows.push([
            name,
            remote ? 'remote' : 'local',
            unlocked ? 'unlocked' : 'locked',
            remote?.url ?? '-',
            remote ? lastSync(layout) : '-',
          ])
        }
        print(table(rows))
      },
    }),
    rm: defineCommand({
      meta: { name: 'rm', description: 'Remove a named local vault' },
      args: { ...named, yes: { type: 'boolean', description: 'Confirm removal' } },
      async run({ args }) {
        const selected = target(process.env, args.name)
        await migrateVault(selected, process.env)
        if (args.yes !== true)
          throw new TypeVaultError('invalid', 'removing the vault deletes its committed files; pass --yes to confirm')
        if (resolveRemote(selected, process.env).remote) {
          rmSync(join(selected.vault, 'remote.json'))
          rmdirSync(selected.vault)
          return print('removed vault ' + args.name + '; retained the shared mirror')
        }
        const layout = requireLocal(selected)
        if (existsSync(layout.trustFile)) trustOwner(layout, readOwner(layout), process.env['TYPEVAULT_OWNER'])
        await lockVault(layout, process.env)
        const release = holdLock(layout.daemonLock)
        if (!release) throw new TypeVaultError('locked', 'a daemon started while removing the vault; retry')
        try {
          const claim = claimDaemon(layout, process.env)
          try {
            await withLock(layout.lockFile, 'exclusive', async () => rmSync(layout.vault, { recursive: true }))
          } finally {
            claim.release()
          }
        } finally {
          release()
        }
        print('removed vault ' + args.name)
      },
    }),
  },
})
