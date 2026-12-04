import { generateX25519Identity, identityToRecipient } from 'age-encryption'
import { z } from 'zod'

import { appendAudit } from '../audit/log'
import { generateSigningKey, randomHex, seal, type SecretKey, unseal } from '../core/crypto'
import { fromBase64, fromBase64Url, fromUtf8, toBase64, toBase64Url, utf8 } from '../core/encoding'
import { CertSchema, issueCert, signerOf } from '../core/entries'
import { TypeVaultError } from '../core/errors'
import { reach } from '../core/state'
import { resolveName, type Vault } from '../core/vault'
import { grantText, vaultSuffix } from './grant-vault'
import { EntryValueSchema, toEntryValue } from './schemas'
import { allowsEntry, type GrantScope } from './scope'
import { type EntryValue, toValue, writtenFromAbove } from './types'

const PREFIX = 'tvg1:'

const BundleSchema = z
  .object({
    v: z.literal(1),
    id: z.string(),
    label: z.string(),
    tiers: z.array(z.string()),
    only: z.array(z.string()),
    exp: z.iso.datetime(),
    entries: z.array(EntryValueSchema),
    signatures: z.record(z.string(), z.string()).optional(),
    remote: z.string().optional(),
    write: z.object({ signSecret: z.string(), cert: CertSchema }).optional(),
  })
  .refine((bundle) => (bundle.remote === undefined ? bundle.write !== undefined : bundle.write === undefined))

export type SealedBundle = {
  readonly id: string
  readonly label: string
  readonly scope: GrantScope
  readonly exp: string
  readonly entries: readonly EntryValue[]
  readonly signatures?: Readonly<Record<string, string>> | undefined
  readonly remote?: string | undefined
  readonly write?: z.infer<typeof BundleSchema>['write']
}

export type SealedRequest = GrantScope & { readonly ttlMs: number; readonly label: string }

/** Re-seals every entry the scope allows into a self-contained grant. The issuer's own key never leaves. */
export async function issueSealedGrant(vault: Vault, request: SealedRequest): Promise<string> {
  const issuer = vault.keyring.owner ?? (await memberTierKey(vault, request.tiers))
  if (issuer === undefined) throw new TypeVaultError('denied', 'no key here reaches every requested tier')
  for (const tier of request.tiers) {
    if (vault.state.tiers[tier] === undefined) throw new TypeVaultError('not_found', `no tier "${tier}"`)
  }
  const chain = [{ tiers: request.tiers, only: request.only }]
  const { entries } = await vault.scan()
  const allowed = entries.filter((entry) => allowsEntry(chain, vault.state, entry.envelope.tier, entry.payload.name))
  const copies = [...Map.groupBy(allowed, (entry) => entry.payload.name).values()].flatMap(
    (copies) => resolveName(vault.state.tiers, copies) ?? [],
  )
  const granted = copies.map((entry) => ({
    ...toValue(entry.envelope.tier, entry.envelope.id, entry.envelope.rev, entry.payload),
    trustedWriter: writtenFromAbove(entry.envelope.signer, vault.state, request.tiers),
  }))
  const id = randomHex(8)
  const exp = new Date(Date.now() + request.ttlMs).toISOString()
  const bundle = {
    v: 1,
    id,
    label: request.label,
    tiers: request.tiers,
    only: request.only,
    exp,
    entries: granted,
    ...(vault.layout.remote
      ? {
          remote: vault.layout.remote.url,
          signatures: Object.fromEntries(copies.map(({ envelope }) => [envelope.id, envelope.sig])),
        }
      : { write: issueWrite(issuer, request, granted, exp) }),
  }
  const identity = await generateX25519Identity()
  const sealed = await seal([await identityToRecipient(identity)], utf8(JSON.stringify(bundle)))
  await appendAudit(
    vault.layout,
    {
      action: 'grant.issue',
      mode: 'sealed',
      grant: id,
      label: request.label,
      tiers: request.tiers,
      entries: granted.map((value) => value.name),
    },
    vault.anchorsFile,
  )
  return `${PREFIX}${toBase64Url(utf8(identity))}.${toBase64Url(sealed)}${vaultSuffix(vault.layout.name)}`
}

function issueWrite(issuer: SecretKey, request: SealedRequest, entries: readonly EntryValue[], exp: string) {
  const signing = generateSigningKey()
  const cert = issueCert(
    {
      signPublic: signing.signPublic,
      tiers: [...request.tiers],
      only: [...request.only],
      ids: entries.map((value) => value.id),
      exp,
    },
    signerOf(issuer),
  )
  return { signSecret: toBase64(signing.signSecret), cert }
}

/** The key of a tier this member holds that reaches every one of `tiers`, to sign the grant's certificate. */
async function memberTierKey(vault: Vault, tiers: readonly string[]): Promise<SecretKey | undefined> {
  const held = vault.member === undefined ? [] : (vault.state.members[vault.member]?.tiers ?? [])
  for (const tier of held) {
    if (!tiers.every((wanted) => reach(vault.state.tiers, tier).has(wanted))) continue
    const key = await vault.keyring.unlock(tier)
    if (key !== undefined) return key
  }
  return undefined
}

/** Opens `tvg1:...` or `@/path/to/file` holding one. */
export async function readSealedGrant(raw: string): Promise<SealedBundle> {
  const text = grantText(raw)
  try {
    const token = text.trim()
    const [identity, ciphertext, , extra] = token.slice(PREFIX.length).split('.')
    if (!token.startsWith(PREFIX) || !identity || !ciphertext || extra !== undefined) {
      throw new TypeVaultError('invalid', 'not a sealed typevault grant')
    }
    const plaintext = await unseal([fromUtf8(fromBase64Url(identity))], fromBase64Url(ciphertext))
    const parsed = BundleSchema.parse(JSON.parse(fromUtf8(plaintext)))
    const { tiers, only, entries, ...rest } = parsed
    return {
      ...rest,
      scope: { tiers, only },
      entries: entries.map(toEntryValue),
    }
  } catch (error) {
    if (!(error instanceof Error)) throw error
    throw new TypeVaultError('invalid', 'TYPEVAULT_GRANT is not a sealed typevault grant')
  }
}

export function sealedSigner(bundle: SealedBundle) {
  if (!bundle.write || bundle.remote !== undefined)
    throw new TypeVaultError('denied', 'writes to a remote vault need a live grant')
  return { ref: { kind: 'cert' as const, cert: bundle.write.cert }, signSecret: fromBase64(bundle.write.signSecret) }
}
