import { existsSync, readFileSync } from 'node:fs'

import { z } from 'zod'

import { grantText, grantVault } from '../access/grant-vault'
import { machineKeys } from '../access/keys'
import { ScopedVault } from '../access/scoped'
import { readSealedGrant } from '../access/sealed'
import { SealedAccess } from '../access/sealed-access'
import type { Access } from '../access/types'
import { type AdminOp, type AdminResult, runAdminOp } from '../core/admin'
import { randomToken, type SecretKey, sign } from '../core/crypto'
import { TypeVaultError } from '../core/errors'
import { atomicWrite } from '../core/fsx'
import {
  type Identity,
  readIdentity,
  sealedCopyPath,
  unlockIdentity,
  unlockIdentityWithTouchId,
} from '../core/identity'
import {
  findLocalVault,
  globalLayout,
  hasVaultFiles,
  type Layout,
  localLayout,
  requireLocal,
  vaultNames,
  resolveRemote,
  LOCAL_VAULT_DIR,
} from '../core/layout'
import { beforeWrite } from '../core/remote'
import { loadState, readOwner } from '../core/state'
import { touchIdAvailable } from '../core/touch-id'
import { Txn } from '../core/txn'
import { readSnapshot, Vault } from '../core/vault'
import { callDaemon, isDaemonAlive, verifyMount } from '../daemon/client'
import { LiveAccess } from '../daemon/live-access'
import { ownerWindowMessage } from '../daemon/owner-window'
import { ChallengeSchema } from '../daemon/protocol'
import {
  checkDaemonUpgrade,
  ensureDaemon,
  lockedAfterUpgrade,
  LOCKED_MESSAGE,
  startSession,
  stopDaemon,
  worktreeSessions,
} from '../daemon/spawn'
import { migrateVault } from './migrate-vault'
import { note } from './output'
import { ownerChange } from './owner-change'
import { type Passwords, passwords, passwordsFromStdin } from './password'
import { promptHeader, touchIdReason, UNLOCK, unlockRequest } from './requester'

export type Env = Readonly<Record<string, string | undefined>>

const isSet = (value: string | undefined): boolean => value !== undefined && value !== ''

/** `-g` (`TYPEVAULT_GLOBAL`) or an explicit `TYPEVAULT_DIR` selects the global vault; otherwise the project's. */
export const wantsGlobal = (env: Env): boolean => {
  const global = env['TYPEVAULT_GLOBAL']?.toLowerCase()
  return (isSet(global) && global !== '0' && global !== 'false') || isSet(env['TYPEVAULT_DIR'])
}

/** The selected vault, or undefined when no project vault is found from `cwd`. Never falls back to the global one. */
export function findLayout(env: Env, cwd: string = process.cwd()): Layout | undefined {
  const grant = env['TYPEVAULT_GRANT']?.trim()
  const selected = grant ? { ...env, TYPEVAULT_VAULT: grantVault(grant, env['TYPEVAULT_VAULT']) } : env
  if (wantsGlobal(env)) return globalLayout(selected)
  const dir = findLocalVault(cwd, selected)
  return dir === undefined ? undefined : localLayout(dir, selected)
}

/** Upgrade the selected container before a CLI command or SDK operation touches it. */
export async function prepareVault(env: Env): Promise<string | undefined> {
  const layout = findLayout(env)
  return layout ? migrateVault(layout, env) : undefined
}

export function layoutFrom(env: Env, cwd: string = process.cwd()): Layout {
  const layout = findLayout(env, cwd)
  if (layout === undefined) {
    throw new TypeVaultError(
      'not_found',
      'no vault here (run `typevault init` to create one, or pass -g for the global vault)',
    )
  }
  return requireLocal(layout, env)
}

/**
 * The vault opened with this member's own key: direct mode, for owners and issuers. A machine member's key is at
 * hand; a human types their password, since only the daemon keeps an unlocked key around.
 */
export async function openDirect(env: Env, purpose = UNLOCK): Promise<Vault> {
  const layout = layoutFrom(env)
  await beforeWrite(layout, env)
  const machine = await machineKeys(env)
  const identity = readIdentity(env)
  if (machine.length === 0 && identity === undefined) {
    throw new TypeVaultError('denied', 'no grant and no identity here (set TYPEVAULT_GRANT, or run typevault join)')
  }
  const keys = machine.length > 0 ? machine : [await unlockHuman(env, identity, passwords(), purpose)]
  return Vault.open(layout, keys, env)
}

/**
 * A person's member key: through Touch ID when they turned it on and are at this Mac's terminal, else (or when Touch
 * ID fails) their password. Without a terminal it stays the password's error, so an agent can't raise the dialog.
 * At a Mac with Touch ID that they haven't turned on, the password prompt suggests it. Both say who asks and why, so a
 * person running several agents knows which one wants `purpose`.
 */
export async function unlockHuman(
  env: Env,
  identity: Identity | undefined,
  passwords: Passwords,
  purpose = UNLOCK,
): Promise<SecretKey> {
  if (identity === undefined) throw new TypeVaultError('not_found', 'no identity here (run typevault init or join)')
  if (identity.kind === 'machine') return unlockIdentity(identity)
  const atTerminal = process.stdin.isTTY === true && !passwordsFromStdin()
  const request = atTerminal ? await unlockRequest(purpose, findLayout(env)) : undefined
  const atThisMac = process.platform === 'darwin' && request !== undefined
  if (identity.touchId === undefined) {
    // The tip is optional: a probe that fails must not stand between the person and their password prompt.
    const tip = atThisMac && (await touchIdAvailable().catch(() => false))
    if (tip) note('tip: skip the password next time with `typevault touch-id enable`')
  } else if (atThisMac) {
    try {
      return await unlockIdentityWithTouchId(env, identity, identity.touchId, touchIdReason(request))
    } catch (error) {
      if (!(error instanceof TypeVaultError)) throw error
      note(`${error.message}; asking for your password instead`)
      if (error.message !== 'Touch ID was cancelled') {
        note('if your fingerprints changed, run `typevault touch-id enable` again')
      }
    }
  }
  if (request !== undefined) note(promptHeader(request))
  return unlockIdentity(identity, await passwords.ask(`Password for ${identity.name}: `))
}

/**
 * Unlocks a human member's session: their key goes to a daemon that holds it for `ttlMs`, and this user's CLI
 * reads through the session grant it writes. Returns the key it unlocked with, or undefined when a session already runs.
 */
export async function unlockSession(
  env: Env,
  passwords: Passwords,
  ttlMs: number,
  purpose = UNLOCK,
): Promise<SecretKey | undefined> {
  const selected = findLayout(env)
  const layout = selected ? resolveRemote(selected, env) : layoutFrom(env)
  if (!layout.remote) requireLocal(layout, env)
  const daemon = await checkDaemonUpgrade(layout, env)
  if (daemon.kind === 'upgraded') note(`${daemon.reason}; live grants were revoked`)
  await beforeWrite(layout, env)
  requireLocal(layout, env)
  const identity = readIdentity(env)
  if (daemon.kind === 'current' && existsSync(layout.sessionFile)) {
    if (layout.remote && identity?.kind === 'human')
      await refreshSealedCopy(await Vault.open(layout, [], env), identity)
    return undefined
  }
  const key = await unlockHuman(env, identity, passwords, purpose)
  const vault = await Vault.open(layout, [key], env)
  if (vault.member === undefined) {
    throw new TypeVaultError(
      'denied',
      `${identity?.name ?? 'you'} is not a member of this vault (share \`typevault identity show\` with an owner)`,
    )
  }
  if (identity?.kind === 'human') await refreshSealedCopy(vault, identity)
  // A daemon without a session (a machine member's, or one left from before the vault was re-created) holds no key
  // of this person's, so it can't serve them: the session replaces it.
  if (await isDaemonAlive(layout.agentSocket)) {
    await stopDaemon(layout)
    note('replaced a running daemon that held no unlocked session')
  }
  await startSession(layout, env, key, ttlMs)
  return key
}

/** Starts here the session unlocked in another worktree, if any; that worktree's daemon checks this is one. */
async function shareWorktreeSession(layout: Layout, unlocked: Layout): Promise<boolean> {
  const token = readFileSync(unlocked.sessionFile, 'utf8').trim()
  try {
    await callDaemon(unlocked.agentSocket, '/v1/attach', { vault: layout.vault }, z.object({ ok: z.literal(true) }), {
      token,
    })
  } catch (error) {
    if (error instanceof TypeVaultError) return false
    throw error
  }
  return true
}

/** After `passwd`, the copy committed in this vault still opens with the old password until it is replaced. */
async function refreshSealedCopy(vault: Vault, identity: Identity & { readonly kind: 'human' }): Promise<void> {
  const copy = sealedCopyPath(vault.layout, identity.name)
  if (existsSync(copy) && readFileSync(copy, 'utf8') !== identity.sealedKey) {
    if (vault.layout.remote) {
      try {
        await vault.write(async () => {
          vault.refresh()
          if (vault.state.members[identity.name]?.signPublic === identity.signPublic && existsSync(copy))
            await vault.commit(new Txn().put(`members/${identity.name}.key`, identity.sealedKey))
        })
      } catch (error) {
        if (!(error instanceof TypeVaultError) || !['conflict', 'unavailable', 'locked'].includes(error.code))
          throw error
        note(
          `could not update your sealed copy on the remote: ${error.message}; run typevault unlock again with push access to publish it`,
        )
      }
      return
    }
    atomicWrite(copy, identity.sealedKey)
    note(`updated ${copy} to your current password; commit it`)
  }
}

/** The vault's public, owner-signed state, readable without any key. */
export const openPublic = async (env: Env): Promise<Vault> => {
  const layout = layoutFrom(env)
  await beforeWrite(layout, env)
  return Vault.open(layout, [], env)
}

/**
 * An owner change. A machine member makes it with its own key, and a process under a grant never borrows the person's
 * session for one. A person's goes through their unlocked session (unlocking it first, as a read does), proving they
 * are there with the key that unlock used, or else asking for it once the session's owner window has closed.
 */
export async function runAdmin(env: Env, request: AdminOp): Promise<AdminResult> {
  const direct = (await machineKeys(env)).length > 0 || isSet(env['TYPEVAULT_GRANT'])
  const result = direct
    ? await runAdminOp(await openDirect(env, OWNER_CHANGE), request)
    : await sessionAdmin(env, request)
  if (!result.reloaded) {
    note(
      'the change committed, but the vault could not be reloaded after it: run typevault lock, then typevault unlock',
    )
  }
  return result
}

async function sessionAdmin(env: Env, request: AdminOp): Promise<AdminResult> {
  // Unlocking a locked vault here also approves the change, so that prompt says so too.
  const { access, unlockedWith } = await sessionAccess(env, OWNER_CHANGE)
  const { open, nonce } = await access.call('/v1/admin/challenge', {}, ChallengeSchema)
  const key = open ? undefined : (unlockedWith ?? (await ownerKey(env)))
  const proof = key === undefined ? undefined : { nonce, signature: sign(key.signSecret, ownerWindowMessage(nonce)) }
  const body = { request, change: randomToken(16), ...(proof === undefined ? {} : { proof }) }
  const { unserved, scopeRefreshed, ...result } = await ownerChange(access, layoutFrom(env), body)
  if (!scopeRefreshed && result.reloaded) {
    note('this session does not reach the tiers the change added yet: run typevault lock, then typevault unlock')
  }
  for (const name of unserved) {
    note(`ceiling "${name}" is set, but its admin socket didn't open: run typevault lock, then typevault unlock`)
  }
  return result
}

async function ownerKey(env: Env): Promise<SecretKey> {
  if (!process.stdin.isTTY && !passwordsFromStdin()) {
    throw new TypeVaultError('locked', 'owner changes need your password or Touch ID: run this at a terminal')
  }
  return unlockHuman(env, readIdentity(env), passwords(), OWNER_CHANGE)
}

const OWNER_CHANGE = 'approve an owner change'

export type ResolvedAccess =
  | { readonly kind: 'live'; readonly access: LiveAccess }
  | { readonly kind: 'sealed'; readonly access: SealedAccess }
  | { readonly kind: 'direct'; readonly access: ScopedVault }

/** `TYPEVAULT_GRANT` decides: `tvl1.` live via the daemon, `tvg1:`/`@path` sealed, unset = direct mode. */
export async function resolveAccess(env: Env): Promise<ResolvedAccess> {
  const grant = env['TYPEVAULT_GRANT']?.trim()
  if (grant === undefined || grant === '') {
    const machine = await machineKeys(env)
    if (machine.length === 0) return { kind: 'live', access: (await sessionAccess(env)).access }
    const tier = env['TYPEVAULT_TIER']
    const vault = await Vault.open(layoutFrom(env), machine, env)
    const ownTiers = vault.member === undefined ? [] : (vault.state.members[vault.member]?.tiers ?? [])
    const identity = { mode: 'direct' as const, ownTiers, ...(tier === undefined ? {} : { defaultTier: tier }) }
    return { kind: 'direct', access: new ScopedVault(vault, [], identity) }
  }
  if (grant.startsWith('tvl1.')) {
    const layout = await connectionLayout(env)
    await checkOwnerPin(layout, env)
    await ensureDaemon(layout, env)
    return { kind: 'live', access: new LiveAccess(layout.agentSocket, grant) }
  }
  if (grant.startsWith('tvg1:') || grant.startsWith('@')) {
    const token = grantText(grant)
    let layout = findLayout({ ...env, TYPEVAULT_GRANT: token })
    if (layout && hasVaultFiles(layout)) {
      layout = requireLocal(layout, env)
      await verifyMount(layout, env)
    }
    return { kind: 'sealed', access: new SealedAccess(await readSealedGrant(token), layout, env) }
  }
  throw new TypeVaultError('invalid', 'TYPEVAULT_GRANT is not a typevault grant')
}

/**
 * A human member's CLI reads through the unlocked session's grant. On a terminal a locked vault asks for the
 * password right away; anywhere else (an agent) it stays locked until a human unlocks it. `unlockedWith` is the key a
 * person just unlocked with here.
 */
async function sessionAccess(
  env: Env,
  purpose = UNLOCK,
): Promise<{ readonly access: LiveAccess; readonly unlockedWith?: SecretKey }> {
  const layout = layoutFrom(env)
  await checkOwnerPin(layout, env)
  const daemon = await checkDaemonUpgrade(layout, env)
  let unlockedWith: SecretKey | undefined
  if (!(daemon.kind === 'current' && existsSync(layout.sessionFile))) {
    const [source] =
      daemon.kind === 'upgraded' || layout.scope !== 'local'
        ? []
        : await worktreeSessions(layout, env, readOwner(layout).signPublic)
    const release = source === undefined ? daemon : await checkDaemonUpgrade(source, env, layout)
    // Attachment sends only the vault path, so the source cannot start a session at this checkout's overrides.
    const attached =
      source !== undefined &&
      release.kind === 'current' &&
      !isSet(env['TYPEVAULT_RUN_DIR']) &&
      !isSet(env['TYPEVAULT_STATE_DIR']) &&
      (await shareWorktreeSession(layout, source))
    if (!attached) {
      const identity = readIdentity(env)
      const canAsk = process.stdin.isTTY || passwordsFromStdin()
      if (release.kind === 'upgraded') {
        if (identity?.kind !== 'human' || !canAsk) throw lockedAfterUpgrade(release.reason)
        note(`${release.reason}; live grants were revoked`)
      }
      if (identity === undefined) {
        throw new TypeVaultError('denied', 'no grant and no identity here (set TYPEVAULT_GRANT, or run typevault join)')
      }
      if (identity.kind !== 'human' || !canAsk) throw new TypeVaultError('locked', LOCKED_MESSAGE)
      unlockedWith = await unlockSession(env, passwords(), DEFAULT_SESSION_MS, purpose)
    }
    await ensureDaemon(layout, env)
  }
  const access = new LiveAccess(layout.agentSocket, readFileSync(layout.sessionFile, 'utf8').trim())
  return unlockedWith === undefined ? { access } : { access, unlockedWith }
}

/**
 * A live connection reads through a daemon that may have trusted the owner without this process's pin, so a set
 * `TYPEVAULT_OWNER` is checked against the vault here, before anything is read through it.
 */
async function checkOwnerPin(layout: Layout, env: Env): Promise<void> {
  if (
    existsSync(layout.ownerFile) &&
    (isSet(env['TYPEVAULT_OWNER']) || (isSet(env['TYPEVAULT_STATE_DIR']) && existsSync(layout.trustFile)))
  )
    await readSnapshot(layout, env, async () => loadState(layout, env))
}

/** How long an unlocked session lasts unless `unlock --for` says otherwise. */
export const DEFAULT_SESSION_MS = 8 * 60 * 60_000

export const accessOf = async (env: Env): Promise<Access> => (await resolveAccess(env)).access

/** A sandbox may mount the socket without the vault files. In that case its daemon identifies the vault. */
export async function connectionLayout(env: Env, purpose: 'access' | 'status' = 'access'): Promise<Layout> {
  const mountedStatus = purpose === 'status' && (env['TYPEVAULT_RUN_DIR'] || env['TYPEVAULT_STATE_DIR'])
  // An explicit endpoint stays selected even when shutdown removes the socket used for project discovery.
  const selected = findLayout(env) ?? (mountedStatus ? localLayout(LOCAL_VAULT_DIR, env) : undefined)
  if (selected) {
    const layout = resolveRemote(selected, env)
    const serving = await verifyMount(layout, env)
    if (
      !hasVaultFiles(layout) &&
      (serving || mountedStatus) &&
      (purpose !== 'status' || layout.remote || vaultNames(layout.container).length === 0)
    )
      return layout
    return requireLocal(layout, env)
  }
  return layoutFrom(env)
}

/** A call on this process's admin socket (`TYPEVAULT_CEILING`, default `default`), starting the daemon if needed. */
export async function adminCall<T>(env: Env, path: string, body: unknown, schema: z.ZodType<T>): Promise<T> {
  await prepareVault(env)
  const layout = await connectionLayout(env)
  await checkOwnerPin(layout, env)
  await ensureDaemon(layout, env)
  const request =
    layout.remote && path === '/v1/grant' && typeof body === 'object' ? { ...body, vault: layout.name } : body
  return callDaemon(layout.adminSocket(env['TYPEVAULT_CEILING'] ?? 'default'), path, request, schema)
}
