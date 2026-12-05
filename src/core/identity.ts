import { existsSync } from 'node:fs'
import { join } from 'node:path'

import { z } from 'zod'

import {
  decodeSecretKey,
  encodeSecretKey,
  generateSecretKey,
  type PublicKey,
  publicKeyOf,
  randomToken,
  type SecretKey,
} from './crypto'
import { fromBase64, fromBase64Url, fromUtf8, toBase64, toBase64Url, utf8 } from './encoding'
import { TypeVaultError } from './errors'
import { assertNoSymlinks, atomicWrite, ensureDir, ownerOnly } from './fsx'
import { readJsonFile } from './json-file'
import { loadSecret } from './key-store'
import { configDir, type Layout } from './layout'
import { generateSecretKeyCode, openWithPassword, sealWithPassword } from './password'
import { type MemberKind, parseMemberName } from './state'
import { enableTouchId, openWithTouchId, type TouchIdSeal, TouchIdSealSchema } from './touch-id'

type Env = Readonly<Record<string, string | undefined>>

/**
 * Who this device acts as, in every vault. A human's member key is sealed by their password and Secret Key; a
 * machine (CI, an agent host) has no one to type a password, so its member key is held in the file, and the identity
 * moves with it to another device or container. typevault 1.0.0 wrapped a new machine key with this device's OS key
 * store instead; such an identity still opens here, through the store that holds its wrapping key.
 */
export type Identity = PublicKey &
  (
    | {
        readonly v: 1
        readonly kind: 'human'
        readonly name: string
        readonly secretKey: string
        readonly sealedKey: string
        /** The member key sealed to this Mac's Secure Enclave, opened with Touch ID instead of the password. */
        readonly touchId?: TouchIdSeal | undefined
      }
    | { readonly v: 1; readonly kind: 'machine'; readonly name: string; readonly key: string }
    | { readonly v: 1; readonly kind: 'machine'; readonly name: string; readonly wrappedKey: WrappedKey }
  )

/** A member key sealed with AES-GCM by a key stored under `account` in the OS key store (typevault 1.0.0 only). */
export type WrappedKey = z.infer<typeof WrappedKeySchema>
type WrappedMachine = Extract<Identity, { readonly wrappedKey: WrappedKey }>

export type MemberPublic = PublicKey & { readonly kind: MemberKind }

const PublicFields = { recipient: z.string(), signPublic: z.string() }
const WrappedKeySchema = z.object({ account: z.string(), nonce: z.string(), ciphertext: z.string() })
const IdentitySchema = z.union([
  z.object({
    v: z.literal(1),
    kind: z.literal('human'),
    name: z.string(),
    secretKey: z.string(),
    sealedKey: z.string(),
    touchId: TouchIdSealSchema.optional(),
    ...PublicFields,
  }),
  z.object({ v: z.literal(1), kind: z.literal('machine'), name: z.string(), key: z.string(), ...PublicFields }),
  z.object({
    v: z.literal(1),
    kind: z.literal('machine'),
    name: z.string(),
    wrappedKey: WrappedKeySchema,
    ...PublicFields,
  }),
])
const MemberPublicSchema = z.object({
  kind: z.enum(['human', 'machine']),
  recipient: z.string().startsWith('age1'),
  signPublic: z.string(),
})
const PUBLIC_PREFIX = 'tvp1:'

export const identityPath = (env: Env): string => join(configDir(env), 'identity.json')

export function readIdentity(env: Env): Identity | undefined {
  ownerOnly(configDir(env))
  const path = identityPath(env)
  return existsSync(path) ? readJsonFile(path, IdentitySchema) : undefined
}

export function writeIdentity(env: Env, identity: Identity): void {
  ensureDir(configDir(env), 0o700)
  atomicWrite(identityPath(env), `${JSON.stringify(identity, null, 2)}\n`, 0o600)
}

export async function createIdentity(
  rawName: string,
  kind: MemberKind,
  password?: string,
): Promise<{ readonly identity: Identity; readonly key: SecretKey }> {
  const name = parseMemberName(rawName)
  const key = await generateSecretKey({ kind: 'member', name })
  const pub = await publicKeyOf(key)
  if (kind === 'machine') return { identity: { v: 1, kind, name, key: encodeSecretKey(key), ...pub }, key }
  if (password === undefined || password === '') throw new TypeVaultError('invalid', 'a human member needs a password')
  const secretKey = generateSecretKeyCode()
  const sealedKey = await sealMemberKey(key, password, secretKey)
  return { identity: { v: 1, kind, name, secretKey, sealedKey, ...pub }, key }
}

export const memberPublicOfIdentity = (identity: Identity): MemberPublic => ({
  kind: identity.kind,
  recipient: identity.recipient,
  signPublic: identity.signPublic,
})

/**
 * Where a person's sealed member key is committed in a vault. The vault comes from git, so a planted symlink here
 * must never steer a read or a write outside it (onto identity.json, say).
 */
export function sealedCopyPath(layout: Layout, name: string): string {
  const rel = join('members', `${parseMemberName(name)}.key`)
  assertNoSymlinks(layout.vault, rel)
  return join(layout.vault, rel)
}

export const sealMemberKey = (key: SecretKey, password: string, secretKey: string): Promise<string> =>
  sealWithPassword(utf8(encodeSecretKey(key)), password, secretKey)

/** The member key inside a sealed copy (an identity's, or the one committed in a vault's members/). */
export async function openMemberKey(sealedKey: string, password: string, secretKey: string): Promise<SecretKey> {
  const key = decodeSecretKey(fromUtf8(await openWithPassword(sealedKey, password, secretKey)))
  if (key.role.kind !== 'member') throw new TypeVaultError('invalid', 'the sealed key is not a member key')
  return key
}

export function unlockIdentity(identity: Identity, password?: string): Promise<SecretKey> {
  if (identity.kind === 'machine') {
    return 'key' in identity ? Promise.resolve(decodeSecretKey(identity.key)) : unwrapMachineKey(identity)
  }
  if (password === undefined) throw new TypeVaultError('locked', 'a password is needed to unlock this identity')
  return openMemberKey(identity.sealedKey, password, identity.secretKey)
}

async function unwrapMachineKey(identity: WrappedMachine): Promise<SecretKey> {
  const { account, nonce, ciphertext } = identity.wrappedKey
  const stored = await loadSecret(account)
  if (stored === undefined) {
    throw new TypeVaultError(
      'denied',
      `this device's key store has no key for machine identity "${identity.name}" (identity.json comes from another device, or the entry was removed)`,
    )
  }
  let opened: ArrayBuffer
  try {
    opened = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: new Uint8Array(fromBase64(nonce)),
        additionalData: new Uint8Array(utf8(identity.recipient)),
      },
      await wrappingKey(fromBase64(stored)),
      new Uint8Array(fromBase64(ciphertext)),
    )
  } catch (error) {
    if (error instanceof Error) {
      throw new TypeVaultError('denied', `the key store's key does not open machine identity "${identity.name}"`)
    }
    throw error
  }
  const key = decodeSecretKey(fromUtf8(new Uint8Array(opened)))
  const pub = await publicKeyOf(key)
  if (key.role.kind !== 'member' || pub.recipient !== identity.recipient || pub.signPublic !== identity.signPublic) {
    throw new TypeVaultError('tampered', "the wrapped key is not this identity's key")
  }
  return key
}

const wrappingKey = (raw: Uint8Array): Promise<CryptoKey> =>
  crypto.subtle.importKey('raw', new Uint8Array(raw), 'AES-GCM', false, ['encrypt', 'decrypt'])

export const sealMemberKeyForTouchId = (env: Env, key: SecretKey): Promise<TouchIdSeal> =>
  enableTouchId(env, utf8(encodeSecretKey(key)))

/** The member key through Touch ID; it must be this identity's own, whatever identity.json was given. */
export async function unlockIdentityWithTouchId(
  env: Env,
  identity: Identity,
  seal: TouchIdSeal,
  reason: string,
): Promise<SecretKey> {
  const key = decodeSecretKey(fromUtf8(await openWithTouchId(env, seal, reason)))
  const pub = await publicKeyOf(key)
  if (key.role.kind !== 'member' || pub.recipient !== identity.recipient || pub.signPublic !== identity.signPublic) {
    throw new TypeVaultError('tampered', "the Touch ID copy is not this identity's key")
  }
  return key
}

export const encodeMemberPublic = (member: MemberPublic): string =>
  PUBLIC_PREFIX + toBase64Url(utf8(JSON.stringify(member)))

export function decodeMemberPublic(text: string): MemberPublic {
  const trimmed = text.trim()
  if (!trimmed.startsWith(PUBLIC_PREFIX)) throw new TypeVaultError('invalid', 'not a member public key (tvp1:...)')
  try {
    return MemberPublicSchema.parse(JSON.parse(fromUtf8(fromBase64Url(trimmed.slice(PUBLIC_PREFIX.length)))))
  } catch (error) {
    if (error instanceof Error) throw new TypeVaultError('invalid', 'malformed member public key')
    throw error
  }
}
