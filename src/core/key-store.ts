import { TypeVaultError } from './errors'

/**
 * The OS credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service) through Bun.secrets: the
 * one place TypeVault touches it. Tests replace this module (`mock.module`, or the CLI preload in
 * cli/no-key-store.preload.harness.ts), so no test reaches a real store.
 */
const SERVICE = 'typevault machine key'

/** Stores `value` under `account`, readable with no prompt. False when this device has no usable store. */
export async function storeSecret(account: string, value: string): Promise<boolean> {
  if (!storesLocally(process.platform, Bun.version)) return false
  try {
    await Bun.secrets.set({ service: SERVICE, name: account, value, allowUnrestrictedAccess: true, persist: 'local' })
    return (await Bun.secrets.get({ service: SERVICE, name: account })) === value
  } catch (error) {
    if (error instanceof Error) return false
    throw error
  }
}

export async function loadSecret(account: string): Promise<string | undefined> {
  try {
    return (await Bun.secrets.get({ service: SERVICE, name: account })) ?? undefined
  } catch (error) {
    if (error instanceof Error) throw new TypeVaultError('locked', `the OS key store can't be read: ${error.message}`)
    throw error
  }
}

/** Bun before 1.4.3 ignores `persist` on Windows and saves a credential that roams to the user's other machines. */
export const storesLocally = (platform: string, version: string): boolean =>
  platform !== 'win32' || Bun.semver.order(version, '1.4.3') >= 0
