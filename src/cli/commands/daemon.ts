import { defineCommand } from 'citty'
import { z } from 'zod'

import { machineKeys } from '../../access/keys'
import { parseTtl } from '../../access/scope'
import { decodeSecretKey } from '../../core/crypto'
import { TypeVaultError } from '../../core/errors'
import { LOCAL_VAULT_DIR, localLayout, requireLocal } from '../../core/layout'
import { callDaemon, isDaemonAlive } from '../../daemon/client'
import { startDaemon } from '../../daemon/daemon'
import { ensureDaemon, INTERNAL_WORKER, restartDaemon, stopDaemon } from '../../daemon/spawn'
import { connectionLayout, DEFAULT_SESSION_MS, findLayout, layoutFrom, wantsGlobal } from '../context'
import { migrateVault } from '../migrate-vault'
import { note, print, readStdin } from '../output'
import { requireCurrentProjectVersion, requireProjectVersion } from '../project-version'

const MAX_TIMER_MS = 2 ** 31 - 1

/**
 * Calls `onExpire` once `ms` have passed on the monotonic clock, so a wall-clock change can't move it, waiting in steps
 * a timer can hold: a longer delay would fire at once, and an unlock can outlast one.
 */
export function expireAfter(ms: number, onExpire: () => void): () => void {
  const deadline = performance.now() + ms
  let timer: Timer | undefined
  const wait = (): void => {
    const left = deadline - performance.now()
    if (left <= 0) return onExpire()
    timer = setTimeout(wait, Math.min(left, MAX_TIMER_MS))
  }
  wait()
  return () => clearTimeout(timer)
}

function promptPortOf(value: string | undefined): number | undefined {
  if (value === undefined || value === '') return undefined
  const port = Number(value)
  if (!Number.isInteger(port) || port < 0 || port > 65_535) {
    throw new TypeVaultError('invalid', `TYPEVAULT_PROMPT_PORT must be a port number, not "${value}"`)
  }
  return port
}

function projectRootOf(vault: string): string {
  const absolute = resolve(vault)
  for (let dir = absolute; dirname(dir) !== dir; dir = dirname(dir)) {
    if (basename(dir) === LOCAL_VAULT_DIR) return dirname(dir)
  }
  return dirname(absolute)
}

export const daemon = defineCommand({
  meta: { name: 'daemon', description: 'The background issuer (usually started automatically)' },
  subCommands: {
    run: defineCommand({
      meta: { name: 'run', description: 'Run in the foreground' },
      args: {
        'key-stdin': { type: 'boolean', description: 'Read an unlocked member key from stdin (used by unlock)' },
        ttl: { type: 'string', description: 'Stop after this long, e.g. 8h (used by unlock)' },
        'project-dir': {
          type: 'string',
          description: 'The project vault to serve, instead of the one found here (used by unlock)',
        },
        'source-lock': {
          type: 'string',
          description: 'Serve only while the daemon holding this lock runs (used to share a session with a worktree)',
        },
      },
      async run({ args }) {
        const env = process.env
        const worker = env[INTERNAL_WORKER] === '1'
        // Consume the launcher marker before doing any work that could spawn another process.
        delete env[INTERNAL_WORKER]
        if (!worker) {
          const command = process.argv.length > 4 ? ['daemon', 'run', '...'] : ['daemon', 'run']
          if (args['project-dir'] !== undefined) requireProjectVersion(projectRootOf(args['project-dir']), command)
          else if (!wantsGlobal(env)) requireCurrentProjectVersion(env, process.cwd(), command)
        }
        const promptPort = promptPortOf(env['TYPEVAULT_PROMPT_PORT'])
        const publicUrl = env['TYPEVAULT_PUBLIC_URL']
        const fromStdin = args['key-stdin'] === true
        const ttlMs = args.ttl === undefined ? undefined : parseTtl(args.ttl)
        const sourceLock = args['source-lock']
        const selected = args['project-dir'] === undefined ? findLayout(env) : localLayout(args['project-dir'], env)
        if (selected) await migrateVault(selected, env)
        const layout = selected ?? layoutFrom(env)
        const running = await startDaemon({
          layout: requireLocal(layout),
          env,
          keys: fromStdin ? [decodeSecretKey(await readStdin())] : await machineKeys(env),
          prompt: {
            ...(promptPort === undefined ? {} : { port: promptPort }),
            ...(publicUrl === undefined ? {} : { publicUrl }),
          },
          ...(fromStdin
            ? { session: { ttlMs: ttlMs ?? DEFAULT_SESSION_MS, ...(sourceLock === undefined ? {} : { sourceLock }) } }
            : {}),
        })
        note(`typevault daemon ready (admin sockets: ${running.ceilings.map((c) => c.name).join(', ') || 'none'})`)
        const { promise, resolve } = Promise.withResolvers<void>()
        // Kept through cleanup: a second stop while submitted pages are answered must not kill the process.
        process.on('SIGINT', resolve)
        process.on('SIGTERM', resolve)
        void running.stopRequested.then(resolve)
        const cancelExpiry = ttlMs === undefined ? undefined : expireAfter(ttlMs, resolve)
        await promise
        cancelExpiry?.()
        await running.stop()
      },
    }),
    start: defineCommand({
      meta: { name: 'start' },
      run: async () => ensureDaemon(layoutFrom(process.env), process.env),
    }),
    stop: defineCommand({
      meta: { name: 'stop' },
      run: async () => stopDaemon(layoutFrom(process.env)),
    }),
    restart: defineCommand({
      meta: { name: 'restart' },
      run: async () => restartDaemon(layoutFrom(process.env), process.env),
    }),
    status: defineCommand({
      meta: { name: 'status' },
      async run() {
        const layout = await connectionLayout(process.env, 'status')
        if (!(await isDaemonAlive(layout.agentSocket))) return print('not running')
        const socket = layout.adminSocket(process.env['TYPEVAULT_CEILING'] ?? 'default')
        print(JSON.stringify(await callDaemon(socket, '/v1/status', {}, z.json()), null, 2))
      },
    }),
  },
})
import { basename, dirname, resolve } from 'node:path'
