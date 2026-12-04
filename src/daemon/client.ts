import { existsSync } from 'node:fs'

import { z } from 'zod'

import { type ErrorCode, TypeVaultError } from '../core/errors'
import type { Layout } from '../core/layout'
import { readOwner, trustOwner } from '../core/owner-trust'

const ErrorSchema = z.object({ error: z.object({ code: z.string(), message: z.string() }) })
const CODES: readonly ErrorCode[] = [
  'invalid',
  'not_found',
  'denied',
  'conflict',
  'tampered',
  'expired',
  'locked',
  'unavailable',
  'in_use',
  'no_vault',
  'not_member',
]
export const toCode = (code: string): ErrorCode => CODES.find((known) => known === code) ?? 'unavailable'

export type CallOptions = { readonly token?: string; readonly timeoutMs?: number }

// A listening daemon can take longer to answer under load, notably on Windows CI.
const PING_TIMEOUT_MS = 3_000

/** One JSON request to the daemon over its unix socket. Daemon errors come back as TypeVaultError. */
export async function callDaemon<T>(
  socket: string,
  path: string,
  body: unknown,
  schema: z.ZodType<T>,
  options: CallOptions = {},
): Promise<T> {
  let response: Response
  try {
    response = await fetch(`http://typevault${path}`, {
      unix: socket,
      method: 'POST',
      body: JSON.stringify(body),
      headers: {
        'content-type': 'application/json',
        ...(options.token === undefined ? {} : { authorization: `Bearer ${options.token}` }),
      },
      signal: AbortSignal.timeout(options.timeoutMs ?? 30_000),
    })
  } catch (error) {
    if (error instanceof Error) {
      if (error.name === 'TimeoutError') {
        throw new TypeVaultError('unavailable', 'the typevault daemon request timed out', { cause: error })
      }
      throw new TypeVaultError('unavailable', `the typevault daemon is not reachable at ${socket}`, { cause: error })
    }
    throw error
  }
  let payload: unknown
  try {
    payload = await response.json()
  } catch (error) {
    // A reply cut off after its headers was lost in transport like a dropped connection: it is no answer from the daemon.
    if (error instanceof Error) {
      throw new TypeVaultError('unavailable', 'the typevault daemon reply was cut off', { cause: error })
    }
    throw error
  }
  if (!response.ok) {
    const parsed = ErrorSchema.safeParse(payload)
    throw parsed.success
      ? new TypeVaultError(toCode(parsed.data.error.code), parsed.data.error.message)
      : new TypeVaultError('unavailable', `daemon answered ${response.status}`)
  }
  const parsed = schema.safeParse(payload)
  if (!parsed.success) {
    throw new TypeVaultError('unavailable', 'the running typevault daemon does not match this CLI: restart it')
  }
  return parsed.data
}

/** The PID of the daemon answering on `socket`, or undefined when none answers (or it is too old to say). */
export async function servingPid(socket: string): Promise<number | undefined> {
  const Ping = z.object({ ok: z.literal(true), pid: z.number().int().positive() })
  try {
    return (await callDaemon(socket, '/v1/ping', {}, Ping, { timeoutMs: PING_TIMEOUT_MS })).pid
  } catch (error) {
    if (error instanceof TypeVaultError || error instanceof z.ZodError) return undefined
    if (error instanceof Error && error.name === 'TimeoutError') return undefined
    throw error
  }
}

/** Overrides are endpoints for a single vault, not containers. Verify them before a lifecycle command can stop or reuse a daemon. */
export async function verifyMount(layout: Layout, env: Readonly<Record<string, string | undefined>>): Promise<boolean> {
  if (!env['TYPEVAULT_STATE_DIR'] && !env['TYPEVAULT_RUN_DIR'] && existsSync(layout.ownerFile)) return false
  if (env['TYPEVAULT_STATE_DIR'] && existsSync(layout.trustFile) && existsSync(layout.ownerFile)) {
    trustOwner(layout, readOwner(layout), env['TYPEVAULT_OWNER'])
  }
  const serving = await servingVault(layout.agentSocket)
  if (serving?.vault !== undefined && serving.vault !== layout.name)
    throw new TypeVaultError('conflict', 'the mounted socket serves a different vault')
  return serving !== undefined
}

/** Older daemons answer ping without a name. Let the upgrade check handle their release. */
const ServingVault = z.object({ ok: z.literal(true), vault: z.string().optional() })
export async function servingVault(socket: string): Promise<z.infer<typeof ServingVault> | undefined> {
  try {
    return await callDaemon(socket, '/v1/ping', {}, ServingVault, { timeoutMs: 1000 })
  } catch (error) {
    if (error instanceof TypeVaultError && error.code === 'unavailable') return undefined
    throw error
  }
}

/** The version the daemon answering on `socket` reports: undefined when none answers, null when it is too old to say. */
export async function servingVersion(socket: string): Promise<string | null | undefined> {
  const Ping = z.object({ ok: z.literal(true), version: z.string().optional() })
  try {
    return (await callDaemon(socket, '/v1/ping', {}, Ping, { timeoutMs: PING_TIMEOUT_MS })).version ?? null
  } catch (error) {
    if (error instanceof TypeVaultError || (error instanceof Error && error.name === 'TimeoutError')) return undefined
    throw error
  }
}

export async function isDaemonAlive(socket: string): Promise<boolean> {
  try {
    await callDaemon(socket, '/v1/ping', {}, z.object({ ok: z.literal(true) }), { timeoutMs: PING_TIMEOUT_MS })
    return true
  } catch (error) {
    if (error instanceof TypeVaultError || (error instanceof Error && error.name === 'TimeoutError')) return false
    throw error
  }
}
