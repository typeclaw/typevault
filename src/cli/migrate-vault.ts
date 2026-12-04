import { existsSync, lstatSync, readdirSync, readFileSync, renameSync, rmSync, rmdirSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'

import { TypeVaultError } from '../core/errors'
import { assertNoSymlinks, atomicWrite, ensureDir, fsyncDir } from '../core/fsx'
import { claimDaemon, type DaemonClaim, refuseForeignDaemon } from '../core/holder'
import { type Layout, vaultLayout } from '../core/layout'
import { holdLock, withLock } from '../core/lock'
import { recoverTxns } from '../core/txn'
import { checkDaemonUpgrade, lockVault } from '../daemon/spawn'
import type { Env } from './context'

// Fixed paths only: no instruction read from the repository may steer a private-state move.
const content = [
  'tiers.json',
  'members.json',
  'signers.json',
  'ceilings.json',
  'entries',
  'tiers',
  'members',
  'owner',
  'audit-anchors',
  'audit-anchors.jsonl',
]
const writable = 'run typevault unlock from a writable checkout to upgrade this vault'

/** Each rename is its own checkpoint. The private journal remains until the new owner, state and anchors are durable. */
export async function migrateVault(
  selected: Layout,
  selectedEnv: Env,
  checkpoint?: (step: string) => void,
): Promise<string | undefined> {
  const { container, scope } = selected
  const env =
    selected.name === 'default'
      ? selectedEnv
      : { ...selectedEnv, TYPEVAULT_STATE_DIR: undefined, TYPEVAULT_RUN_DIR: undefined }
  const old = vaultLayout(scope, container, env, 'default', container)
  const next = vaultLayout(scope, join(container, 'vaults', 'default'), env, 'default', container)
  const journal = join(next.root, 'upgrade.pending')
  const rekey = old.root !== next.root
  // A checkout may already have pulled the committed move, but still have the old private state.
  const needed = () =>
    existsSync(old.ownerFile) || existsSync(journal) || (rekey && existsSync(next.ownerFile) && existsSync(old.root))
  if (!needed()) {
    // A pull moves the files but not a daemon serving an explicitly mounted state directory.
    if (!rekey && selected.name === 'default' && existsSync(next.ownerFile)) {
      const release = await checkDaemonUpgrade(next, env)
      if (release.kind === 'upgraded') return release.reason
    }
    return undefined
  }
  try {
    return await withLock(join(next.root, 'upgrade.lock'), 'exclusive', async () => {
      if (!needed()) return undefined
      assertNoSymlinks(dirname(container), join(basename(container), 'vaults', 'default'))
      const rootVault = existsSync(old.ownerFile)
      if (rootVault && existsSync(next.vault) && !existsSync(journal))
        throw new TypeVaultError('conflict', 'default vault already exists; cannot upgrade the root vault')
      if (existsSync(join(next.vault, 'remote.json')))
        throw new TypeVaultError('conflict', 'cannot upgrade into a remote vault')
      const move = (from: string, to: string) => {
        if (!lstatSync(from, { throwIfNoEntry: false })) return
        if (lstatSync(to, { throwIfNoEntry: false }))
          throw new TypeVaultError('conflict', 'upgrade destination already exists: ' + to)
        renameSync(from, to)
        fsyncDir(dirname(to))
        if (dirname(from) !== dirname(to)) fsyncDir(dirname(from))
        checkpoint?.(to)
      }
      refuseForeignDaemon(old, env)
      const stopped = await lockVault(old, env)
      const release = holdLock(old.daemonLock)
      if (!release) throw new TypeVaultError('locked', 'a daemon started while upgrading; retry')
      let claim: DaemonClaim | undefined
      try {
        claim = claimDaemon(old, env)
        await withLock(old.lockFile, 'exclusive', async () =>
          withLock(next.lockFile, 'exclusive', async () => {
            if (!existsSync(journal)) {
              if (rootVault) recoverTxns(old)
              atomicWrite(journal, 'upgrade to vaults/default', 0o600)
              checkpoint?.('journal')
            }
            ensureDir(next.vault)
            fsyncDir(dirname(next.vault))
            fsyncDir(container)
            if (rootVault)
              for (const name of content) {
                assertNoSymlinks(container, name)
                move(join(container, name), join(next.vault, name))
              }
            if (rekey) {
              // Leave open lock handles in place (not renameable on Windows). Everything else, including
              // transaction journals and revision marks, follows the checkout. Never overwrite newer state.
              for (const name of readdirSync(old.run)) {
                if (
                  name !== basename(old.lockFile) &&
                  name !== basename(old.daemonLock) &&
                  name !== basename(old.daemonHolder)
                )
                  move(join(old.run, name), join(next.run, name))
              }
              for (const name of readdirSync(old.root))
                if (name !== basename(old.run)) move(join(old.root, name), join(next.root, name))
              if (old.fixedAnchorsFile && next.fixedAnchorsFile) {
                const anchor = join('audit-anchors', basename(old.fixedAnchorsFile))
                assertNoSymlinks(next.vault, anchor)
                assertNoSymlinks(next.vault, join('audit-anchors', basename(next.fixedAnchorsFile)))
                assertNoSymlinks(container, anchor)
                // A pull brings earlier anchors into the vault, but locking can still checkpoint at the old root.
                for (const source of [join(next.vault, anchor), old.fixedAnchorsFile]) {
                  if (!existsSync(source)) continue
                  ensureDir(dirname(next.fixedAnchorsFile))
                  if (!existsSync(next.fixedAnchorsFile)) {
                    move(source, next.fixedAnchorsFile)
                    continue
                  }
                  const existing = readFileSync(next.fixedAnchorsFile, 'utf8'),
                    added = readFileSync(source, 'utf8')
                  // A crash after publishing the combined file leaves the source to retire on replay.
                  if (!existing.endsWith(added)) {
                    atomicWrite(
                      next.fixedAnchorsFile,
                      existing + (existing && !existing.endsWith('\n') ? '\n' : '') + added,
                      0o600,
                    )
                    checkpoint?.('merged audit anchors')
                  }
                  rmSync(source)
                  fsyncDir(dirname(source))
                }
                const stray = dirname(old.fixedAnchorsFile)
                if (existsSync(stray) && readdirSync(stray).length === 0) {
                  rmdirSync(stray)
                  fsyncDir(container)
                }
              }
            }
            // Publish the new vault last. No opener can see it with a fresh pin or empty revision marks.
            move(old.ownerFile, next.ownerFile)
          }),
        )
      } finally {
        claim?.release()
        release()
      }
      if (rekey) {
        rmSync(old.lockFile, { force: true })
        rmSync(old.daemonLock, { force: true })
        rmdirSync(old.run)
        rmdirSync(old.root)
        fsyncDir(dirname(old.root))
      }
      rmSync(journal)
      fsyncDir(next.root)
      return stopped ? 'the root-layout vault was locked for migration' : undefined
    })
  } catch (error) {
    if (error instanceof Error && 'code' in error && ['EROFS', 'EACCES', 'EPERM', 'EXDEV'].includes(String(error.code)))
      throw new TypeVaultError('unavailable', writable, { cause: error })
    throw error
  }
}
