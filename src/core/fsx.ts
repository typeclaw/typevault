import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  renameSync,
  writeSync,
} from 'node:fs'
import { basename, dirname, join, sep } from 'node:path'

import { randomHex } from './crypto'
import { utf8 } from './encoding'
import { TypeVaultError } from './errors'

export const ensureDir = (path: string, mode = 0o755): void => {
  mkdirSync(path, { recursive: true, mode })
}

/**
 * Takes group and other access off an existing directory an older version or a loose umask left open, through a
 * no-follow handle on the directory itself, so a symlink or a file at `path` is left alone. Windows has no POSIX modes.
 * A directory with no such handle, or on a read-only mount or in a sandbox that refuses the change, stays as it was
 * rather than failing the command that opened it.
 */
export function ownerOnly(path: string): void {
  if (process.platform === 'win32') return
  let fd: number
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
  } catch (error) {
    if (['ENOENT', 'ENOTDIR', 'ELOOP', 'EACCES'].includes(codeOf(error))) return
    throw error
  }
  try {
    const mode = fstatSync(fd).mode & 0o7777
    if (mode & 0o077) fchmodSync(fd, mode & ~0o077)
  } catch (error) {
    if (!['EROFS', 'EPERM', 'EACCES'].includes(codeOf(error))) throw error
  } finally {
    closeSync(fd)
  }
}

const codeOf = (error: unknown): string =>
  error instanceof Error && 'code' in error && typeof error.code === 'string' ? error.code : ''

export function fsyncDir(path: string): void {
  // Windows can't open a directory as a file; NTFS journals the rename itself.
  if (process.platform === 'win32') return
  const fd = openSync(path, 'r')
  try {
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

/** Writes via a temp file in the same directory, fsync and rename: readers see the old or the new file, never a mix. */
export function atomicWrite(path: string, data: Uint8Array | string, mode = 0o644): void {
  const dir = dirname(path)
  ensureDir(dir)
  const temp = join(dir, `.${basename(path)}.${randomHex(6)}.tmp`)
  const fd = openSync(temp, 'wx', mode)
  try {
    // An owner-only file gets exactly its mode, so a restrictive umask can't leave the owner unable to read it back.
    // Other files keep what the umask allows.
    if ((mode & 0o077) === 0 && process.platform !== 'win32' && (fstatSync(fd).mode & 0o777) !== mode)
      fchmodSync(fd, mode)
    writeSync(fd, typeof data === 'string' ? utf8(data) : data)
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
  renameSync(temp, path)
  fsyncDir(dir)
}

/**
 * Throws when any existing component of `rel` under `base` is a symlink. Vault directories come from git, and a
 * committed symlink must never steer a write or delete outside the vault.
 */
export function assertNoSymlinks(base: string, rel: string): void {
  let path = base
  for (const part of rel.split(sep).filter((segment) => segment !== '')) {
    path = join(path, part)
    // lstat, not exists: a dangling symlink reads as missing yet a write through it creates its target.
    const stat = lstatSync(path, { throwIfNoEntry: false })
    if (stat === undefined) return
    if (stat.isSymbolicLink()) throw new TypeVaultError('tampered', `${path} is a symlink`)
  }
}
