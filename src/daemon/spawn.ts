import { spawn } from 'node:child_process'
import { closeSync, existsSync, openSync, readFileSync, rmSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { z } from 'zod'

import { machineKeys } from '../access/keys'
import { appendAudit } from '../audit/log'
import { encodeSecretKey, type SecretKey } from '../core/crypto'
import { TypeVaultError } from '../core/errors'
import { ensureDir } from '../core/fsx'
import { claimDaemon, type DaemonClaim, refuseForeignDaemon } from '../core/holder'
import { configDir, type Layout } from '../core/layout'
import { holdLock, isLockHeld } from '../core/lock'
import { PACKAGE_VERSION } from '../core/version'
import { callDaemon, isDaemonAlive, servingPid, servingVersion } from './client'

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
 * A daemon from another release is replaced when it is a machine member's and this process can start one. An
 * unlocked session is never replaced: its key is gone with it, and only its human can type the password again.
 */
export async function ensureDaemon(layout: Layout, env: Env): Promise<void> {
  const running = await servingVersion(layout.agentSocket)
  if (running !== undefined) {
    if (running === PACKAGE_VERSION) return
    if (existsSync(layout.sessionFile) || machineKeys(env).length === 0) {
      throw versionMismatch(layout, running, PACKAGE_VERSION)
    }
    try {
      await stopDaemon(layout)
    } catch (error) {
      // Another command replacing it at the same time already stopped it.
      if (!(error instanceof TypeVaultError && error.code === 'not_found')) throw error
    }
  }
  if (machineKeys(env).length === 0) throw new TypeVaultError('locked', LOCKED_MESSAGE)
  refuseForeignDaemon(layout, env)
  await startBackground(layout, env, [process.execPath, CLI, 'daemon', 'run', ...vaultArgs(layout)])
}

/**
 * Stops this checkout's daemon, if running, and starts a fresh one. Only a machine member's daemon can come back on
 * its own: an unlocked session's key would be gone with it, so that one is refused before anything stops.
 */
export async function restartDaemon(layout: Layout, env: Env): Promise<void> {
  // A token with no daemon answering was left by a killed session; the new daemon clears it on start.
  if (existsSync(layout.sessionFile) && (await isDaemonAlive(layout.agentSocket))) {
    throw new TypeVaultError(
      'conflict',
      'this daemon holds an unlocked session, which a restart would end: run `typevault lock`, then `typevault unlock`',
    )
  }
  if (machineKeys(env).length === 0) throw new TypeVaultError('locked', LOCKED_MESSAGE)
  try {
    await stopDaemon(layout)
  } catch (error) {
    if (!(error instanceof TypeVaultError && error.code === 'not_found')) throw error
  }
  await ensureDaemon(layout, env)
}

function versionMismatch(layout: Layout, running: string | null, version: string): TypeVaultError {
  const from = running === null ? 'is from an older release' : `is version ${running}`
  const fix = existsSync(layout.sessionFile)
    ? 'run `typevault lock`, then `typevault unlock`'
    : 'run `typevault daemon stop`; a machine member starts the new one'
  return new TypeVaultError('conflict', `the running typevault daemon ${from}, not ${version}: ${fix}`)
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
 * Stops this checkout's daemon and waits until it is gone, cleanup included: until it releases `run/daemon.lock`.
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
        `a typevault daemon from an older release is running here; stop it (its PID is in ${pidFile}) and retry`,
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
  while (isLockHeld(layout.daemonLock)) {
    if (Date.now() > deadline) {
      throw new TypeVaultError('unavailable', `the typevault daemon did not stop (${layout.daemonLock} is still held)`)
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
  layout.scope === 'local' ? ['--vault', resolve(layout.vault)] : []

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
    XDG_CONFIG_HOME: dirname(configDir(env)),
    ...(isSet(env['TYPEVAULT_STATE_DIR']) ? { TYPEVAULT_STATE_DIR: layout.root } : {}),
    ...(isSet(env['TYPEVAULT_RUN_DIR']) ? { TYPEVAULT_RUN_DIR: layout.sockets } : {}),
  }
  const [executable = process.execPath, ...args] = command
  const child = spawn(executable, args, {
    detached: true,
    stdio: [stdin === undefined ? 'ignore' : 'pipe', log, log],
    cwd: layout.run,
    env: layout.scope === 'local' ? childEnv : { ...childEnv, TYPEVAULT_DIR: resolve(layout.vault) },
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
