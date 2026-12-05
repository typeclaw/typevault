import { afterEach, beforeEach, expect, it, mock } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { machineKeys } from '../access/keys'
import { encodeSecretKey, publicKeyOf } from './crypto'
import {
  createIdentity,
  identityPath,
  protectMachineKey,
  readIdentity,
  unlockIdentity,
  writeIdentity,
} from './identity'

// The OS key store, mocked: tests never write to a real Keychain, Credential Manager or Secret Service.
const store = new Map<string, string>()
let storeAvailable = true
mock.module('./key-store', () => ({
  storeSecret: (account: string, value: string) => {
    if (storeAvailable) store.set(account, value)
    return Promise.resolve(storeAvailable)
  },
  loadSecret: (account: string) => Promise.resolve(store.get(account)),
}))

let dir: string
const env = () => ({ XDG_CONFIG_HOME: dir })

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'typevault-identity-'))
  store.clear()
  storeAvailable = true
})
afterEach(() => rmSync(dir, { recursive: true, force: true }))

it('keeps a new machine key only wrapped, and unlocks it with no prompt', async () => {
  // given a new machine identity on a device with a key store
  const { identity, key } = await createIdentity('ci', 'machine')

  // when it is protected and written
  writeIdentity(env(), await protectMachineKey(identity))

  // then identity.json holds no plaintext key, and it unlocks to the same key
  const file = readFileSync(identityPath(env()), 'utf8')
  expect(file).not.toContain(encodeSecretKey(key))
  expect(JSON.parse(file)).not.toHaveProperty('key')
  const saved = readIdentity(env()) ?? expect.unreachable()
  expect(await publicKeyOf(await unlockIdentity(saved))).toEqual(await publicKeyOf(key))
  expect(await Promise.all((await machineKeys(env())).map(publicKeyOf))).toEqual([await publicKeyOf(key)])
})

it('refuses a copied identity.json whose key store entry is not on this device', async () => {
  // given a wrapped identity.json copied to a device whose key store lacks its entry
  writeIdentity(env(), await protectMachineKey((await createIdentity('ci', 'machine')).identity))
  store.clear()

  // when it is unlocked, then it is denied rather than crashing
  const copied = readIdentity(env()) ?? expect.unreachable()
  await expect(unlockIdentity(copied)).rejects.toMatchObject({ code: 'denied' })
  await expect(machineKeys(env())).rejects.toMatchObject({ code: 'denied' })
})

it("refuses a key store entry that doesn't open the wrapped key", async () => {
  const wrapped = await protectMachineKey((await createIdentity('ci', 'machine')).identity)
  for (const account of store.keys()) store.set(account, Buffer.alloc(32, 1).toString('base64'))

  await expect(unlockIdentity(wrapped)).rejects.toMatchObject({ code: 'denied' })
})

it('still unlocks a plaintext machine identity', async () => {
  const { identity, key } = await createIdentity('ci', 'machine')
  writeIdentity(env(), identity)

  const saved = readIdentity(env()) ?? expect.unreachable()
  expect(await publicKeyOf(await unlockIdentity(saved))).toEqual(await publicKeyOf(key))
})

it('keeps the plaintext key where the device has no key store', async () => {
  storeAvailable = false
  const { identity } = await createIdentity('ci', 'machine')

  expect(await protectMachineKey(identity)).toEqual(identity)
})
