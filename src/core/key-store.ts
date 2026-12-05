import { TypeVaultError } from './errors'

/**
 * The OS credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service) through Bun.secrets: the
 * one place TypeVault touches it, read-only, to open a machine identity typevault 1.0.0 wrapped. Tests replace this module (`mock.module`, or the CLI preload in
 * cli/no-key-store.preload.harness.ts), so no test reaches a real store.
 */
const SERVICE = 'typevault machine key'

export async function loadSecret(account: string): Promise<string | undefined> {
  try {
    return (await Bun.secrets.get({ service: SERVICE, name: account })) ?? undefined
  } catch (error) {
    if (error instanceof Error) throw new TypeVaultError('locked', `the OS key store can't be read: ${error.message}`)
    throw error
  }
}
