import { readFileSync } from 'node:fs'

import { TypeVaultError } from '../core/errors'
import { validateVaultName } from '../core/layout'

/** A missing suffix is the original wire format, and always means default. */
export const vaultSuffix = (name: string): string => (name === 'default' ? '' : '.' + name)

export const isSealedGrant = (raw: string | undefined): boolean =>
  raw?.startsWith('tvg1:') === true || raw?.startsWith('@') === true

/** A remote's local name is routing metadata, not part of the grant secret or sealed bundle. */
export const grantAt = (token: string, name: string): string =>
  token
    .split('.')
    .slice(0, token.startsWith('tvl1.') ? 3 : 2)
    .join('.') + vaultSuffix(validateVaultName(name))

export function grantText(raw: string): string {
  if (!raw.startsWith('@')) return raw
  try {
    return readFileSync(raw.slice(1), 'utf8').trim()
  } catch (cause) {
    throw new TypeVaultError('invalid', `cannot read the sealed grant file "${raw.slice(1)}"`, { cause })
  }
}

export function grantVault(raw: string, selected: string | undefined): string {
  const text = grantText(raw)
  const parts = text.split('.')
  const count = text.startsWith('tvl1.') ? 3 : text.startsWith('tvg1:') ? 2 : 0
  if (!count || parts.length < count || parts.length > count + 1)
    throw new TypeVaultError('invalid', 'TYPEVAULT_GRANT is not a typevault grant')
  const name = validateVaultName(parts[count] ?? 'default')
  if (selected !== undefined && name !== selected)
    throw new TypeVaultError('denied', 'selected vault conflicts with the grant vault')
  return name
}
