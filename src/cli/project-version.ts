import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

import { z } from 'zod'

import { TypeVaultError } from '../core/errors'
import { readJsonFile } from '../core/json-file'
import { findLocalVault } from '../core/layout'
import { PACKAGE_VERSION } from '../core/version'
import type { Env } from './context'

const VersionSchema = z.object({ version: z.string() })
const ManifestSchema = z.object({ packageManager: z.string() })

const RUNNERS = {
  bun: 'bunx typevault',
  pnpm: 'pnpm exec typevault',
  yarn: 'yarn exec typevault',
  npm: 'npx typevault',
} as const
type PackageManager = keyof typeof RUNNERS
const PACKAGE_MANAGERS: readonly PackageManager[] = ['bun', 'pnpm', 'yarn', 'npm']

const LOCKFILES: readonly (readonly [string, PackageManager])[] = [
  ['bun.lock', 'bun'],
  ['bun.lockb', 'bun'],
  ['pnpm-lock.yaml', 'pnpm'],
  ['yarn.lock', 'yarn'],
  ['package-lock.json', 'npm'],
]

export function requireCurrentProjectVersion(env: Env, cwd: string, command: readonly string[]): void {
  const container = findLocalVault(cwd, env)
  if (container !== undefined) requireProjectVersion(dirname(container), command)
}

/**
 * The nearest installed package wins, including a workspace's hoisted dependency. Read metadata, never code. The hint
 * names only the command, never its arguments, which can hold secrets.
 */
export function requireProjectVersion(root: string, command: readonly string[]): void {
  for (let dir = root; ; dir = dirname(dir)) {
    const manifest = join(dir, 'node_modules', 'typevault', 'package.json')
    let version: string
    try {
      version = readJsonFile(manifest, VersionSchema).version
    } catch (error) {
      if (!isMissing(error)) throw error
      if (dirname(dir) === dir) return
      continue
    }
    if (version === PACKAGE_VERSION) return
    const shown = version.replaceAll(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ')
    const suggested = [RUNNERS[packageManagerOf(root)], ...command].join(' ')
    const same = command.at(-1) === '...' ? ' (same arguments)' : ''
    throw new TypeVaultError(
      'conflict',
      `this project uses typevault ${shown}, not ${PACKAGE_VERSION}. did you mean \`${suggested}\`${same}?`,
    )
  }
}

function packageManagerOf(root: string): PackageManager {
  for (let dir = root; ; dir = dirname(dir)) {
    const named = declaredPackageManager(join(dir, 'package.json'))
    if (named !== undefined) return named
    const locked = LOCKFILES.find(([file]) => existsSync(join(dir, file)))
    if (locked !== undefined) return locked[1]
    if (dirname(dir) === dir) return 'bun'
  }
}

function declaredPackageManager(path: string): PackageManager | undefined {
  let field: string | undefined
  try {
    const manifest = ManifestSchema.safeParse(JSON.parse(readFileSync(path, 'utf8')))
    field = manifest.success ? manifest.data.packageManager : undefined
  } catch (error) {
    // The hint only picks a runner, so an unreadable or malformed manifest must not replace the version conflict.
    if (error instanceof SyntaxError || (error instanceof Error && 'code' in error)) return undefined
    throw error
  }
  const name = field?.split('@')[0]
  return PACKAGE_MANAGERS.find((manager) => manager === name)
}

const isMissing = (error: unknown): boolean =>
  error instanceof Error && 'code' in error && (error.code === 'ENOENT' || error.code === 'ENOTDIR')
