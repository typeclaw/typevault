import { afterEach, beforeEach, expect, it, mock } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { machineKeys } from '../access/keys'
import { encodeSecretKey, publicKeyOf } from './crypto'
import { toBase64, utf8 } from './encoding'
import { createIdentity, type Identity, identityPath, readIdentity, unlockIdentity, writeIdentity } from './identity'

// The OS key store, mocked: tests never read a real Keychain, Credential Manager or Secret Service.
const store = new Map<string, string>()
mock.module('./key-store', () => ({
  loadSecret: (account: string) => Promise.resolve(store.get(account)),
}))

let dir: string
const env = () => ({ XDG_CONFIG_HOME: dir })

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'typevault-identity-'))
  store.clear()
})
afterEach(() => rmSync(dir, { recursive: true, force: true }))

// A machine identity as typevault 1.0.0 wrote it: the key sealed by a wrapping key kept in the OS key store.
async function wrappedBy100(identity: Identity): Promise<Identity> {
  if (identity.kind !== 'machine' || !('key' in identity)) throw new Error('not a plaintext machine identity')
  const wrapping = crypto.getRandomValues(new Uint8Array(32))
  const account = `${identity.name}-account`
  store.set(account, toBase64(wrapping))
  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: new Uint8Array(utf8(identity.recipient)) },
    await crypto.subtle.importKey('raw', wrapping, 'AES-GCM', false, ['encrypt']),
    new Uint8Array(utf8(identity.key)),
  )
  const { key: _, ...rest } = identity
  return { ...rest, wrappedKey: { account, nonce: toBase64(nonce), ciphertext: toBase64(new Uint8Array(sealed)) } }
}

it('keeps a new machine key in identity.json, so the identity opens on any device', async () => {
  const { identity, key } = await createIdentity('ci', 'machine')
  writeIdentity(env(), identity)

  expect(readFileSync(identityPath(env()), 'utf8')).toContain(encodeSecretKey(key))
  const saved = readIdentity(env()) ?? expect.unreachable()
  expect(await publicKeyOf(await unlockIdentity(saved))).toEqual(await publicKeyOf(key))
})

it('still opens a machine identity that typevault 1.0.0 wrapped, with the same key', async () => {
  // given a sole-owner machine identity written by 1.0.0 on this device
  const { identity, key } = await createIdentity('ci', 'machine')
  writeIdentity(env(), await wrappedBy100(identity))

  // when it is read and unlocked, then it parses and yields its original member key
  const saved = readIdentity(env()) ?? expect.unreachable()
  expect(await publicKeyOf(await unlockIdentity(saved))).toEqual(await publicKeyOf(key))
  expect(await Promise.all((await machineKeys(env())).map(publicKeyOf))).toEqual([await publicKeyOf(key)])
})

it('refuses a 1.0.0 wrapped identity.json whose key store entry is not on this device', async () => {
  writeIdentity(env(), await wrappedBy100((await createIdentity('ci', 'machine')).identity))
  store.clear()

  const copied = readIdentity(env()) ?? expect.unreachable()
  await expect(unlockIdentity(copied)).rejects.toMatchObject({ code: 'denied' })
  await expect(machineKeys(env())).rejects.toMatchObject({ code: 'denied' })
})

it("refuses a key store entry that doesn't open the wrapped key", async () => {
  const wrapped = await wrappedBy100((await createIdentity('ci', 'machine')).identity)
  for (const account of store.keys()) store.set(account, Buffer.alloc(32, 1).toString('base64'))

  await expect(unlockIdentity(wrapped)).rejects.toMatchObject({ code: 'denied' })
})
