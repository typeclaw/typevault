import { existsSync } from 'node:fs'
import { join } from 'node:path'

import { appendAudit, type AuditEvent } from '../audit/log'
import { migrateVault } from '../cli/migrate-vault'
import { EnvelopeSchema, signerAuthority, verifyEnvelope } from '../core/entries'
import { TypeVaultError } from '../core/errors'
import { readJsonFile } from '../core/json-file'
import { type Layout, NO_LOCAL_MIRROR } from '../core/layout'
import { type EntryName, matchesOnly } from '../core/naming'
import { RevisionMarks } from '../core/revisions'
import { loadState } from '../core/state'
import { readSnapshot, Vault } from '../core/vault'
import { secretValues } from './env'
import { allowsEntry } from './scope'
import { type SealedBundle, sealedSigner } from './sealed'
import {
  type Access,
  type EntrySummary,
  type EntryValue,
  entryInputOf,
  putOptionsOf,
  type SetInput,
  toSummary,
} from './types'

type Env = Readonly<Record<string, string | undefined>>

/**
 * Access backed by a sealed grant: reads come from the bundle, writes go straight to the vault directory
 * signed with the grant's certificate. Expiry is advisory (the bytes stay decryptable) but always enforced here.
 */
export class SealedAccess implements Access {
  readonly #bundle: SealedBundle
  readonly #layout: Layout | undefined
  readonly #env: Env

  /** `layout` is undefined where no vault is selected: reads still work, writes refuse. */
  constructor(bundle: SealedBundle, layout: Layout | undefined, env: Env) {
    if (
      (bundle.remote !== undefined || bundle.signatures !== undefined) &&
      (!layout?.remote || !existsSync(layout.ownerFile) || layout.remote.url !== bundle.remote)
    )
      throw new TypeVaultError('unavailable', NO_LOCAL_MIRROR)
    if (layout?.remote && (!bundle.signatures || bundle.entries.some((entry) => !bundle.signatures?.[entry.id])))
      throw new TypeVaultError('invalid', 'remote sealed grant lacks envelope signatures; issue a new sealed grant')
    this.#bundle = bundle
    this.#layout = layout
    this.#env = env
  }

  #live(): SealedBundle {
    if (Date.parse(this.#bundle.exp) <= Date.now()) throw new TypeVaultError('expired', 'this sealed grant has expired')
    return this.#bundle
  }

  async #entries(): Promise<readonly EntryValue[]> {
    const bundle = this.#live()
    const layout = this.#layout
    if (!layout?.remote) return bundle.entries
    // A grant has the plaintext it was issued, not a tier key. It cannot decrypt replacements in the
    // mirror. Return only bundled revisions still present and trusted, never widen the original grant.
    return readSnapshot(layout, this.#env, async () => {
      const state = loadState(layout, this.#env)
      const marks = new RevisionMarks(layout.revisionsFile)
      return bundle.entries.filter((entry) => {
        if (!EnvelopeSchema.shape.id.safeParse(entry.id).success) return false
        const path = join(layout.entries, entry.id + '.json')
        if (!existsSync(path)) return false
        const envelope = readJsonFile(path, EnvelopeSchema)
        return (
          envelope.id === entry.id &&
          envelope.rev === entry.rev &&
          envelope.tier === entry.tier &&
          envelope.sig === bundle.signatures?.[entry.id] &&
          marks.allows(entry.id, entry.rev) &&
          verifyEnvelope(envelope, state) === undefined
        )
      })
    })
  }

  async #entry(name: EntryName): Promise<EntryValue> {
    const entry = (await this.#entries()).find((value) => value.name === name)
    if (entry === undefined) throw new TypeVaultError('not_found', `no entry named ${name}`)
    return entry
  }

  async #vault(): Promise<Vault> {
    this.#writable()
    if (this.#layout) await migrateVault(this.#layout, this.#env)
    if (this.#layout === undefined || !existsSync(this.#layout.ownerFile)) {
      throw new TypeVaultError('unavailable', 'writing with a sealed grant needs the vault directory')
    }
    return Vault.open(this.#layout, [], this.#env)
  }

  #writable(): void {
    if (this.#layout?.remote) throw new TypeVaultError('denied', 'writes to a remote vault need a live grant')
  }

  /**
   * Best effort: a sealed grant may run where no vault directory exists. Writes pass the anchors file of the vault they
   * opened; reads don't open it, so they have none.
   */
  async #audit(event: Omit<AuditEvent, 'mode' | 'grant' | 'label'>, anchorsFile?: string): Promise<void> {
    const layout = this.#layout
    if (layout === undefined || !existsSync(layout.ownerFile)) return
    const record = { ...event, mode: 'sealed' as const, grant: this.#bundle.id, label: this.#bundle.label }
    await appendAudit(layout, record, anchorsFile ?? layout.fixedAnchorsFile)
  }

  async list(): Promise<readonly EntrySummary[]> {
    return (await this.#entries()).map(toSummary)
  }

  /** Its entries travel inside the sealed bundle, so there are no files here to fail. */
  async unreadableEntries(): Promise<number> {
    return 0
  }

  async get(name: EntryName, reason?: string): Promise<EntryValue> {
    const entry = await this.#entry(name)
    await this.#audit({ action: 'read', entries: [name], ...(reason === undefined ? {} : { reason }) })
    return entry
  }

  async values(only: readonly string[], reason?: string): Promise<readonly EntryValue[]> {
    const picked = (await this.#entries()).filter((value) => only.length === 0 || matchesOnly(value.name, only))
    await this.#audit({
      action: 'read',
      entries: picked.map((value) => value.name),
      ...(reason === undefined ? {} : { reason }),
    })
    return picked
  }

  async set(input: SetInput): Promise<EntrySummary> {
    this.#writable()
    // A blind writer sees only the bundled snapshot, not what the name holds now, so it can neither check the entry's
    // id nor carry its current rotation warning forward. Refuse rather than report a guarantee it didn't give.
    if (input.ifId !== undefined || input.rotates === false) {
      throw new TypeVaultError(
        'unavailable',
        `a sealed grant can't verify the entry it replaces, so it can't take ${input.ifId === undefined ? 'rotates: false' : 'ifId'}; use a live grant`,
      )
    }
    const bundle = this.#live()
    const vault = await this.#vault()
    const prior = bundle.entries.find((value) => value.name === input.name)
    const tier = input.tier ?? prior?.tier ?? bundle.scope.tiers[0]
    if (tier === undefined || !allowsEntry([bundle.scope], vault.state, tier, input.name)) {
      throw new TypeVaultError('denied', `this grant cannot write ${input.name} in tier "${tier ?? '?'}"`)
    }
    // Blind writes can't remove the old copy (that takes reading it), so moving tiers would leave two.
    if (prior !== undefined && prior.tier !== tier) {
      throw new TypeVaultError('denied', `${input.name} is in tier "${prior.tier}"; a sealed grant cannot move it`)
    }
    const stored = await vault.put(entryInputOf(input, tier), sealedSigner(bundle), {
      ...putOptionsOf(input),
      ...(prior === undefined ? {} : { base: prior }),
    })
    await this.#audit({ action: 'write', entries: [input.name], tiers: [tier] }, vault.anchorsFile)
    const { envelope, payload } = stored
    return {
      name: payload.name,
      tier,
      rev: envelope.rev,
      tags: payload.tags,
      rotated: payload.rotated,
      needsRotation: false,
      fieldNames: Object.keys(payload.fields),
    }
  }

  /**
   * The bundle is holder-editable (whoever holds the grant can re-seal it), so only the issuer-signed
   * certificate bounds what may be deleted: its tiers, `--only` and expiry, checked against the file on disk.
   * The entry must still be the revision this grant carried (of an id its certificate lists), or one this grant's
   * certificate wrote since.
   */
  async remove(name: EntryName, _tier?: string): Promise<void> {
    this.#writable()
    const entry = await this.#entry(name)
    const { cert } = sealedSigner(this.#bundle).ref
    const vault = await this.#vault()
    await vault.removeById(
      entry.id,
      (envelope) =>
        envelope.tier === entry.tier &&
        ((cert.ids.includes(envelope.id) && envelope.rev === entry.rev) ||
          (envelope.signer.kind === 'cert' && envelope.signer.cert.signPublic === cert.signPublic)) &&
        allowsEntry([{ tiers: cert.tiers, only: cert.only }], vault.state, envelope.tier, name) &&
        signerAuthority({ kind: 'cert', cert }, envelope.tier, vault.state, new Date().toISOString()) !== undefined,
    )
    await this.#audit({ action: 'remove', entries: [name] }, vault.anchorsFile)
  }

  async move(from: EntryName, to: EntryName): Promise<void> {
    this.#writable()
    const entry = await this.#entry(from)
    await this.set({
      name: to,
      fields: entry.fields,
      tier: entry.tier,
      tags: entry.tags,
      ...(entry.source === undefined ? {} : { source: entry.source }),
    })
    await this.remove(from)
  }

  async ownTiers(): Promise<readonly string[]> {
    return this.#bundle.scope.tiers
  }

  async readValues(): Promise<readonly string[]> {
    return secretValues(this.#layout?.remote ? await this.#entries() : this.#bundle.entries)
  }
}
