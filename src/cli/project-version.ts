import { dirname, join } from 'node:path'

import { z } from 'zod'

import { TypeVaultError } from '../core/errors'
import { readJsonFile } from '../core/json-file'
import { findLocalVault } from '../core/layout'
import { PACKAGE_VERSION } from '../core/version'
import type { Env } from './context'

const VersionSchema = z.object({ version: z.string() })

export function requireCurrentProjectVersion(env: Env, cwd: string): void {
  const container = findLocalVault(cwd, env)
  if (container !== undefined) requireProjectVersion(dirname(container))
}

/** The nearest installed package wins, including a workspace's hoisted dependency. Read metadata, never code. */
export function requireProjectVersion(root: string): void {
  for (let dir = root; ; dir = dirname(dir)) {
    const manifest = join(dir, 'node_modules', 'typevault', 'package.json')
    let version: string
    try {
      version = readJsonFile(manifest, VersionSchema).version
    } catch (error) {
      if (!(error instanceof Error && 'code' in error && (error.code === 'ENOENT' || error.code === 'ENOTDIR'))) {
        throw error
      }
      if (dirname(dir) === dir) return
      continue
    }
    if (version === PACKAGE_VERSION) return
    const shown = version.replaceAll(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ')
    throw new TypeVaultError(
      'conflict',
      `this project uses typevault ${shown}, not ${PACKAGE_VERSION}: use a trusted installation of typevault ${shown}, or this project's copy if you trust this checkout`,
    )
  }
}
