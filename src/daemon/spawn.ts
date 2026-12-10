import { spawn } from 'node:child_process'
import { closeSync, existsSync, openSync, readFileSync, realpathSync, rmSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { z } from 'zod'

import { machineKeys } from '../access/keys'
import { appendAudit } from '../audit/log'
import { encodeSecretKey, type SecretKey } from '../core/crypto'
import { TypeVaultError } from '../core/errors'
import { ensureDir } from '../core/fsx'
import { claimDaemon, type DaemonClaim, refuseForeignDaemon } from '../core/holder'
import { configDir, type Layout, vaultLayout } from '../core/layout'
import { holdLock, isLockHeld } from '../core/lock'
import { readOwner } from '../core/owner-trust'
import { hasWorktreeOwner } from '../core/state'
import { PACKAGE_VERSION } from '../core/version'
import { worktreeVaults } from '../core/worktrees'
import { callDaemon, isDaemonAlive, servingPid, servingVersion, verifyMount } from './client'

type Env = Readonly<Record<string, string | undefined>>

const START_TIMEOUT_MS = 10_000
const POLL_MS = 50
const CLI = fileURLToPath(new URL('../cli/index.ts', import.meta.url))

export const LOCKED_MESSAGE = 'the vault is locked: ask a human to run `typevault unlock`'
export const INTERNAL_WORKER = 'TYPEVAULT_INTERNAL_WORKER'

/**
 * Starts the daemon in the background if it isn't running, like gpg-agent. Only a machine member can start one
 * unattended; a human's daemon is started by `typevault unlock`, so a locked vault stays locked.
 *
 * A daemon from another release locks the vault first. Only a machine member can then start one unattended.
 */
export async function ensureDaemon(layout: Layout, env: Env): Promise<void> {
  const daemon = await checkDaemonUpgrade(layout, env)
  if (daemon.kind === 'current') return
  await requireMachineKey(daemon, env)
  refuseForeignDaemon(layout, env)
  await startBackground(layout, env, [process.execPath, CLI, 'daemon', 'run', ...vaultArgs(layout)])
}

/**
 * Stops this checkout's daemon, if running, and starts a fresh one. Only a machine member's daemon can come back on
 * its own. A same-release unlocked session is left running; a version mismatch locks the vault first.
 */
export async function restartDaemon(layout: Layout, env: Env): Promise<void> {
  const daemon = await checkDaemonUpgrade(layout, env)
  if (daemon.kind === 'current' && existsSync(layout.sessionFile)) {
    throw new TypeVaultError(
      'conflict',
      'this daemon holds an unlocked session, which a restart would end: run `typevault lock`, then `typevault unlock`',
    )
  }
  await requireMachineKey(daemon, env)
  if (daemon.kind !== 'upgraded') await stopIfRunning(layout)
  await ensureDaemon(layout, env)
}

type DaemonRelease =
  | { readonly kind: 'absent' | 'current' }
  | { readonly kind: 'upgraded'; readonly reason: string; readonly hadSession: boolean }

export const lockedAfterUpgrade = (reason: string): TypeVaultError =>
  new TypeVaultError('locked', `${reason}; run \`typevault unlock\``)

async function requireMachineKey(daemon: DaemonRelease, env: Env): Promise<void> {
  const machine = (await machineKeys(env)).length > 0
  if (daemon.kind === 'upgraded' && (daemon.hadSession || !machine)) throw lockedAfterUpgrade(daemon.reason)
  if (!machine) throw new TypeVaultError('locked', LOCKED_MESSAGE)
}

/** Locks on a version mismatch and reports why; callers decide whether they can unlock. */
export async function checkDaemonUpgrade(layout: Layout, env: Env, selected = layout): Promise<DaemonRelease> {
  const running = await servingVersion(layout.agentSocket)
  if (running === undefined) return { kind: 'absent' }
  if (running === PACKAGE_VERSION) return { kind: 'current' }

  const hadSession = existsSync(layout.sessionFile)
  const upgrade =
    running === null
      ? 'typevault was upgraded from an older release'
      : `typevault was upgraded (${running} -> ${PACKAGE_VERSION})`
  if (!existsSync(layout.controlSocket) && !isLockHeld(layout.daemonLock)) {
    throw new TypeVaultError(
      'locked',
      `${upgrade}: ask a human to run \`typevault lock\` and \`typevault unlock\` on the host, then issue a fresh grant`,
    )
  }
  await lockVault(layout, env, { otherVaults: false, selected })
  return { kind: 'upgraded', reason: `${upgrade}: the vault was locked`, hadSession }
}

export const hasSession = async (layout: Layout, alive = isDaemonAlive): Promise<boolean> =>
  existsSync(layout.sessionFile) && (await alive(layout.agentSocket))

/** State and socket overrides select this checkout only; siblings resolve their own runtime paths. */
const siblingLayout = (vault: string, env: Env, name: string): Layout =>
  vaultLayout('local', vault, { ...env, TYPEVAULT_RUN_DIR: undefined, TYPEVAULT_STATE_DIR: undefined }, name)

/** This vault in the repository's other worktrees, where a session is unlocked: one unlock serves them all. */
export async function worktreeSessions(layout: Layout, env: Env, signPublic?: string): Promise<readonly Layout[]> {
  if (layout.scope !== 'local' || layout.remote) return []
  const sessions: Layout[] = []
  for (const vault of await worktreeVaults(layout.vault)) {
    const worktree = siblingLayout(vault, env, layout.name)
    if (signPublic !== undefined) {
      try {
        if (!hasWorktreeOwner(worktree, signPublic)) continue
      } catch (error) {
        if (error instanceof TypeVaultError) continue
        throw error
      }
    }
    if (await hasSession(worktree)) sessions.push(worktree)
  }
  return sessions
}

/** Ends the sessions and live grants reached by `typevault lock`, including those in other worktrees. */
export async function lockVault(
  layout: Layout,
  env: Env,
  { otherVaults = true, selected = layout }: { readonly otherVaults?: boolean; readonly selected?: Layout } = {},
): Promise<boolean> {
  await verifyMount(layout, env)
  // An owner that can't be read doesn't prove another vault, so lock still reaches it.
  // Every key the signature-verified handover chain passed through, ending at the current one.
  const ownerKeys = (target: Layout): ReadonlySet<string> | undefined => {
    try {
      const owner = readOwner(target)
      return new Set([...owner.handovers.map(({ from }) => from), owner.signPublic])
    } catch (error) {
      if (error instanceof TypeVaultError) return undefined
      throw error
    }
  }
  const own = ownerKeys(layout)
  const vaults = layout.scope === 'local' && !layout.remote ? await worktreeVaults(layout.vault) : []
  // A source worktree can trigger the lock, but the selected checkout still owns the caller's overrides.
  const selectedVault = selected === layout ? undefined : realpathSync(selected.vault)
  // A grant issued in a worktree outlives its daemon, so this vault's worktrees all count, running or not.
  const sameVault = vaults
    .map((vault) => (vault === selectedVault ? selected : siblingLayout(vault, env, layout.name)))
    .filter((worktree) => {
      const other = ownerKeys(worktree)
      // Any shared key from the verified chains identifies the vault, even after an owner rotation.
      return own === undefined || other === undefined || [...other].some((key) => own.has(key))
    })
  // Otherwise an unlocked session could be shared here again on the next read. A different vault keeps its grants.
  const sessions = otherVaults ? await worktreeSessions(layout, env) : []
  const otherSessions = sessions.filter((session) => !sameVault.some((worktree) => worktree.vault === session.vault))
  let locked = false
  for (const target of otherSessions) locked = (await stopIfRunning(target)) || locked
  for (const target of [...sameVault, layout]) {
    locked = (await stopIfRunning(target)) || locked
    await endLiveGrants(target, env)
  }
  return locked
}

async function stopIfRunning(layout: Layout): Promise<boolean> {
  try {
    await stopDaemon(layout)
    return true
  } catch (error) {
    if (error instanceof TypeVaultError && error.code === 'not_found') return false
    throw error
  }
}

/**
 * Starts an unlocked session daemon holding `key`, handed over stdin so it never shows up in argv or env. With
 * `sourceLock`, the session is another one's, shared with a worktree: it serves only while that one's daemon holds
 * this lock, so it ends with it however that daemon ends.
 */
export async function startSession(
  layout: Layout,
  env: Env,
  key: SecretKey,
  ttlMs: number,
  sourceLock?: string,
): Promise<void> {
  const ttl = `${Math.ceil(ttlMs / 1000)}s`
  const command = [process.execPath, CLI, 'daemon', 'run', ...vaultArgs(layout), '--key-stdin', '--ttl', ttl]
  if (sourceLock !== undefined) command.push('--source-lock', sourceLock)
  // A token left by a daemon that died would pass for this session's before it writes its own.
  rmSync(layout.sessionFile, { force: true })
  await startBackground(layout, env, command, encodeSecretKey(key))
  // The agent socket answers before the session's grant is written, and a caller reads that grant next.
  const deadline = Date.now() + START_TIMEOUT_MS
  while (!existsSync(layout.sessionFile)) {
    if (Date.now() > deadline) throw new TypeVaultError('unavailable', 'the unlocked session did not start')
    await Bun.sleep(POLL_MS)
  }
}

/**
 * Stops this checkout's daemon and waits for cleanup (`run/daemon.lock`), and on Windows for the serving process
 * to exit: releasing the lock doesn't release the process's working directory or inherited log handles.
 * Only the process that answers on the checkout's socket is signaled, by the PID it reports itself, so a stale PID
 * file can never aim the signal at an unrelated process.
 */
export async function stopDaemon(layout: Layout): Promise<void> {
  const serving = await servingPid(layout.agentSocket)
  if (!isLockHeld(layout.daemonLock)) {
    const pidFile = join(layout.run, 'daemon.pid')
    if (serving !== undefined || (await isDaemonAlive(layout.agentSocket))) {
      // Something answers but holds no daemon lock: a daemon from an older release. It can't be identified safely.
      throw new TypeVaultError(
        'conflict',
        `a typevault daemon from an older release is running without a daemon lock (PID file: ${pidFile}); see "Recover from a legacy daemon" in docs/vaults-and-members.md`,
      )
    }
    // No lock and no socket, yet the PID file names a live process: an older daemon still cleaning up, or an
    // unrelated process that reused a stale PID. Neither can be told apart safely, so nothing is signaled or replaced.
    const pid = pidIn(pidFile)
    if (pid !== undefined && isRunning(pid)) {
      throw new TypeVaultError(
        'conflict',
        `${pidFile} names a running process (pid ${pid}) that holds no daemon lock: if it is an older typevault daemon, wait for it to exit or stop it; if not, delete ${pidFile}`,
      )
    }
    throw new TypeVaultError('not_found', 'no daemon is running')
  }
  // With the lock held but no socket answering, the daemon is already shutting down: another signal would only cut
  // its cleanup short, so this just waits.
  if (serving !== undefined) await tellToStop(layout, serving)
  const deadline = Date.now() + STOP_TIMEOUT_MS
  for (;;) {
    const lockHeld = isLockHeld(layout.daemonLock)
    if (!lockHeld && !(process.platform === 'win32' && serving !== undefined && isRunning(serving))) return
    if (Date.now() > deadline) {
      const why = lockHeld ? `${layout.daemonLock} is still held` : `process ${serving} is still running`
      throw new TypeVaultError('unavailable', `the typevault daemon did not stop (${why})`)
    }
    await Bun.sleep(POLL_MS)
  }
}

/**
 * What `typevault lock` does once the daemon is gone: no live grant comes back with the next unlock. Under the daemon
 * lock and a claim on the state directory, so no daemon, on this machine or one sharing the directory, can start in
 * between and write back the grants it just loaded. The file is deleted rather than parsed, which is also how a damaged
 * one is cleared.
 */
export async function endLiveGrants(layout: Layout, env: Env): Promise<void> {
  if (!existsSync(layout.grantsFile) && !existsSync(layout.sessionFile)) return
  const release = holdLock(layout.daemonLock)
  if (release === undefined) {
    throw new TypeVaultError('conflict', 'a typevault daemon started here while locking; run `typevault lock` again')
  }
  let claim: DaemonClaim | undefined
  try {
    claim = claimDaemon(layout, env)
    rmSync(layout.grantsFile, { force: true })
    rmSync(layout.sessionFile, { force: true })
    await appendAudit(layout, { action: 'grant.revoke', mode: 'live', reason: 'typevault lock' })
  } finally {
    claim?.release()
    release()
  }
}

function pidIn(pidFile: string): number | undefined {
  if (!existsSync(pidFile)) return undefined
  const pid = Number.parseInt(readFileSync(pidFile, 'utf8'), 10)
  return Number.isInteger(pid) && pid > 0 ? pid : undefined
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'ESRCH') return false
    throw error
  }
}

/**
 * SIGTERM on Unix. Windows has no catchable signal (process.kill terminates outright, skipping cleanup), so there the
 * daemon is asked over its control socket, which only this host's user reaches (sandboxes get the agent socket).
 */
async function tellToStop(layout: Layout, pid: number): Promise<void> {
  if (process.platform === 'win32') {
    try {
      await callDaemon(layout.controlSocket, '/v1/shutdown', {}, z.object({ ok: z.literal(true) }), {
        timeoutMs: 1_000,
      })
    } catch (error) {
      // It closed its socket since answering: it is already stopping.
      if (!(error instanceof TypeVaultError)) throw error
    }
    return
  }
  try {
    process.kill(pid, 'SIGTERM')
  } catch (error) {
    if (!(error instanceof Error && 'code' in error && error.code === 'ESRCH')) throw error
  }
}

const STOP_TIMEOUT_MS = 5_000

const isSet = (value: string | undefined): boolean => value !== undefined && value !== ''

const vaultArgs = (layout: Layout): readonly string[] =>
  layout.scope === 'local' ? ['--project-dir', resolve(layout.container)] : []

/**
 * Runs `command` detached as this checkout's daemon and waits until the agent socket answers. Exported for tests,
 * which stand in their own daemon.
 */
export async function startBackground(
  layout: Layout,
  env: Env,
  command: readonly string[],
  stdin?: string,
): Promise<void> {
  ensureDir(layout.run, 0o700)
  // A daemon holding the lock without answering is still cleaning up (its sockets already closed) or still starting
  // (not serving yet): a start now would lose the lock to it. One that answers meanwhile won a race to start, as below.
  // Either gets a full start timeout, and the new daemon its own after.
  const heldUntil = Date.now() + START_TIMEOUT_MS
  while (isLockHeld(layout.daemonLock)) {
    if (await isDaemonAlive(layout.agentSocket)) return
    // The ping can take a while: the lock may have freed during it.
    if (Date.now() > heldUntil && isLockHeld(layout.daemonLock)) {
      throw new TypeVaultError(
        'unavailable',
        `the typevault daemon did not start: another typevault daemon is starting or shutting down here (${layout.daemonLock} is still held)`,
      )
    }
    await Bun.sleep(POLL_MS)
  }
  // A background daemon has no terminal: its output goes to a log, so a failed start can say why.
  const logPath = join(layout.run, 'daemon.log')
  const logOffset = existsSync(logPath) ? statSync(logPath).size : 0
  const log = openSync(logPath, 'a', 0o600)
  // The child starts in its private run directory, never the project's: Bun reads bunfig.toml (a preload) and .env from
  // its directory, and anyone who can edit a checkout (an agent) could have it read the key off stdin. So it is handed
  // the vault by path. Its private state is where this process resolved it: `env` may lack the HOME this process fell
  // back to.
  // An explicit state or run directory may be relative to this process's directory, which the child doesn't share.
  const childEnv = {
    ...env,
    [INTERNAL_WORKER]: '1',
    TYPEVAULT_VAULT: layout.name,
    TYPEVAULT_GRANT: undefined,
    XDG_CONFIG_HOME: dirname(configDir(env)),
    ...(isSet(env['TYPEVAULT_STATE_DIR']) ? { TYPEVAULT_STATE_DIR: layout.root } : {}),
    ...(isSet(env['TYPEVAULT_RUN_DIR']) ? { TYPEVAULT_RUN_DIR: layout.sockets } : {}),
  }
  const [executable = process.execPath, ...args] = command
  const child = spawn(executable, args, {
    detached: true,
    stdio: [stdin === undefined ? 'ignore' : 'pipe', log, log],
    cwd: layout.run,
    env: layout.scope === 'local' ? childEnv : { ...childEnv, TYPEVAULT_DIR: resolve(layout.container) },
  })
  closeSync(log)
  if (stdin !== undefined) child.stdin?.end(stdin)
  child.unref()
  const deadline = Date.now() + START_TIMEOUT_MS
  while (Date.now() < deadline) {
    if (await isDaemonAlive(layout.agentSocket)) return
    // A daemon that dies on startup won't come up later, so its exit ends the wait, unless another start holds the
    // daemon lock: this child lost a race to it, and the winner may still be opening its vault before it serves.
    const exited = child.exitCode !== null || child.signalCode !== null
    if (exited && !isLockHeld(layout.daemonLock)) break
    await Bun.sleep(POLL_MS)
  }
  // Two starts racing: the one that loses exits with a conflict while the other's daemon is already serving.
  if (await isDaemonAlive(layout.agentSocket)) return
  throw new TypeVaultError('unavailable', `the typevault daemon did not start: ${whyNotStarted(logPath, logOffset)}`)
}

/** Prefer the current start's cause over a runtime's source excerpt, with where to read the rest. */
function whyNotStarted(logPath: string, offset: number): string {
  const lines = existsSync(logPath)
    ? readFileSync(logPath)
        .subarray(offset)
        .toString('utf8')
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line !== '')
    : []
  const first = lines.find((line) => line.startsWith('typevault:') || /^\w*error:/i.test(line)) ?? lines[0]
  const message = first?.replace(/^typevault:\s*/, '')
  return message === undefined ? `no output (see ${logPath})` : `${message} (full log: ${logPath})`
}
