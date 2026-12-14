import { appendAudit, type AuditEvent, type AuditMode } from '../audit/log'
import { canonicalJson, type Json } from '../core/encoding'
import { signerOf } from '../core/entries'
import { TypeVaultError } from '../core/errors'
import { type EntryName, type Field, matchesOnly } from '../core/naming'
import { postPublish } from '../core/publication'
import { resolveName, type StoredEntry, type Vault } from '../core/vault'
import { needsRefresh, refreshOAuth } from '../oauth/refresh'
import { secretValues } from './env'
import { allowsEntry, allowsTier, type ScopeChain } from './scope'
import {
  type Access,
  type EntrySummary,
  type EntryValue,
  entryInputOf,
  type SetInput,
  putOptionsOf,
  toSummary,
  toValue,
  writtenFromAbove,
} from './types'

export type ScopedIdentity = {
  readonly mode: AuditMode
  readonly grant?: string
  readonly label?: string
  /** The owner's own session, never a grant delegated from it. */
  readonly owner?: boolean
  /** Tiers held directly; see `Access.ownTiers`. */
  readonly ownTiers?: readonly string[]
  /** Tier used by `set` when the caller names none. */
  readonly defaultTier?: string
}

// Writes that keep landing during each refresh retry are a writer storm, not a race to wait out.
const REFRESH_ATTEMPTS = 3

// Key order means nothing in a field, so a writer that re-serializes an OAuth map must not look like a replacement.
const sameEnvelope = (a: StoredEntry, b: StoredEntry): boolean =>
  canonicalJson(a.envelope as unknown as Json) === canonicalJson(b.envelope as unknown as Json)

const sameField = (a: Field | undefined, b: Field | undefined): boolean =>
  a !== undefined && b !== undefined && canonicalJson(a as Json) === canonicalJson(b as Json)

const valueOf = (entry: StoredEntry): EntryValue =>
  toValue(entry.envelope.tier, entry.envelope.id, entry.envelope.rev, entry.payload)

/**
 * Vault access bounded by a scope chain, with every read and write audited. The daemon wraps each live
 * grant in one; direct mode uses an empty chain. Values it hands out are remembered for redaction.
 */
export class ScopedVault implements Access {
  readonly #vault: Vault
  #chain: ScopeChain
  readonly #identity: ScopedIdentity
  readonly #handedOut = new Set<string>()

  constructor(vault: Vault, chain: ScopeChain, identity: ScopedIdentity) {
    this.#vault = vault
    this.#chain = chain
    this.#identity = identity
  }

  async #audit(event: Omit<AuditEvent, 'mode' | 'grant' | 'label'>): Promise<void> {
    const { mode, grant, label } = this.#identity
    await postPublish('audit append', () =>
      appendAudit(
        this.#vault.layout,
        {
          ...event,
          mode,
          ...(grant === undefined ? {} : { grant }),
          ...(label === undefined ? {} : { label }),
        },
        this.#vault.anchorsFile,
      ),
    )
  }

  /** A new scope for the same grant; the values handed out so far stay remembered for redaction. */
  rescope(chain: ScopeChain): void {
    this.#chain = chain
  }

  #allows(entry: StoredEntry): boolean {
    return allowsEntry(this.#chain, this.#vault.state, entry.envelope.tier, entry.payload.name)
  }

  /** One entry per name: the copy each name resolves to within this scope (see `resolveName`). */
  async #visible(): Promise<readonly StoredEntry[]> {
    const { entries } = await this.#vault.scan()
    const byName = Map.groupBy(
      entries.filter((entry) => this.#allows(entry)),
      (entry) => entry.payload.name,
    )
    return [...byName.values()].flatMap((copies) => resolveName(this.#vault.state.tiers, copies) ?? [])
  }

  /** The copy of `name` this scope sees, chosen as `#visible` chooses it, without resolving any other name. */
  async #visibleCopy(name: EntryName): Promise<StoredEntry | undefined> {
    const { entries } = await this.#vault.scan()
    const copies = entries.filter((entry) => entry.payload.name === name && this.#allows(entry))
    return resolveName(this.#vault.state.tiers, copies)
  }

  async unreadableEntries(): Promise<number> {
    return (await this.#vault.scan()).problems.length
  }

  async #find(name: EntryName, fetchOnMiss = false): Promise<StoredEntry> {
    let entry = await this.#vault.find(name)
    if (!entry && fetchOnMiss && (await this.#vault.fetchOnMiss())) entry = await this.#vault.find(name)
    if (entry === undefined || !this.#allows(entry)) throw new TypeVaultError('not_found', `no entry named ${name}`)
    return entry
  }

  async #signerFor(tier: string): Promise<ReturnType<typeof signerOf>> {
    // The owner signs its own writes in direct mode or its own session. Delegated grants use tier keys,
    // so a grant's writes never look owner-authored.
    const owner =
      this.#identity.mode === 'direct' || this.#identity.owner === true ? this.#vault.keyring.owner : undefined
    const key = owner ?? (await this.#vault.keyring.unlock(tier)) ?? this.#vault.keyring.owner
    if (key === undefined) throw new TypeVaultError('denied', `no key here can write tier "${tier}"`)
    return signerOf(key)
  }

  /** OAuth fields past their expiry are refreshed and written back before anyone reads them. */
  async #fresh(entry: StoredEntry): Promise<StoredEntry> {
    const now = new Date()
    const fields: Record<string, Field> = { ...entry.payload.fields }
    let changed = false
    try {
      for (const [name, field] of Object.entries(fields)) {
        switch (field.type) {
          case 'oauth':
            if (needsRefresh(field.value, now)) {
              if (this.#vault.layout.remote)
                throw new TypeVaultError(
                  'unavailable',
                  "this OAuth token needs refreshing; refresh it and set it again (automatic refresh isn't available for remote vaults yet)",
                )
              fields[name] = { type: 'oauth', value: await refreshOAuth(field.value, now) }
              changed = true
            }
            break
          case 'secret':
          case 'text':
          case 'totp':
          case 'passkey':
            break
          default:
            throw new TypeVaultError('invalid', `unexpected field ${JSON.stringify(field satisfies never)}`)
        }
      }
    } catch (error) {
      // A provider may have rotated an earlier field's refresh token already: store it before failing.
      if (changed) await this.#storeRefreshed(entry, fields)
      throw error
    }
    return changed ? this.#storeRefreshed(entry, fields) : entry
  }

  /**
   * Stores the refreshed OAuth fields of `entry`. The provider call ran outside the vault lock, so another write may
   * have landed since `entry` was read: the write is a compare-and-swap, and after a conflict only the OAuth fields
   * still holding the value refreshed from are replaced, leaving every other change as it was. The re-read goes
   * through this grant's scope against the vault's current tiers, so an entry the grant lost meanwhile is neither
   * written nor returned. A removed or replaced entry gets nothing, and neither does one whose refreshed fields were
   * all rewritten by someone else: there is nothing left to store, so it is returned as it stands.
   */
  async #storeRefreshed(entry: StoredEntry, fields: Readonly<Record<string, Field>>): Promise<StoredEntry> {
    const refreshed = Object.entries(fields).filter(([field, value]) => value !== entry.payload.fields[field])
    let current = entry
    for (let attempt = 0; attempt < REFRESH_ATTEMPTS; attempt++) {
      const read = current
      const merged = { ...read.payload.fields }
      let applied = false
      for (const [field, value] of refreshed) {
        if (!sameField(current.payload.fields[field], entry.payload.fields[field])) continue
        merged[field] = value
        applied = true
      }
      if (!applied) return current
      try {
        const stored = await this.#vault.put(
          this.#refreshInput(current, merged),
          signerOf(await this.#refreshKey(current)),
          // A refresh replaces short-lived tokens, not the credentials a rotation warning is about.
          {
            copy: read.envelope.id,
            ifRev: read.envelope.rev,
            rotates: false,
            // Access can be withdrawn, or another copy can come to win the name in this scope, without this copy's
            // revision changing, so both are judged under the lock, not just here. Two writes from one sealed bundle
            // even share an id and revision, so the copy must also be byte for byte the one this attempt read.
            allows: (found, copies) => {
              if (!this.#allows(found)) return false
              const winner = resolveName(
                this.#vault.state.tiers,
                copies.filter((copy) => this.#allows(copy)),
              )
              if (winner?.envelope.id !== found.envelope.id || !sameEnvelope(found, read)) {
                throw new TypeVaultError(
                  'conflict',
                  `${found.payload.name} changed while its token was refreshed; read it again`,
                )
              }
              return true
            },
          },
        )
        await this.#audit({ action: 'refresh', entries: [entry.payload.name] })
        return stored
      } catch (error) {
        if (!(error instanceof TypeVaultError) || error.code !== 'conflict') throw error
      }
      // The copy this grant sees, chosen as `values()` chose it, so a same-name copy in another tier never stands in.
      const found = await this.#visibleCopy(entry.payload.name)
      if (found === undefined) throw new TypeVaultError('not_found', `no entry named ${entry.payload.name}`)
      if (found.envelope.id !== entry.envelope.id) {
        throw new TypeVaultError(
          'conflict',
          `${entry.payload.name} changed while its token was refreshed; read it again`,
        )
      }
      current = found
    }
    throw new TypeVaultError(
      'conflict',
      `${entry.payload.name} kept changing while its token was refreshed; read it again`,
    )
  }

  #refreshInput(entry: StoredEntry, fields: Readonly<Record<string, Field>>) {
    const { name, env, origin, tags } = entry.payload
    return {
      name,
      fields,
      tier: entry.envelope.tier,
      tags,
      ...(env === undefined ? {} : { env }),
      ...(origin === undefined ? {} : { origin }),
    }
  }

  // A read must not promote the original writer's metadata to the reader's authority. Reuse its owner/tier key when
  // held; certificates and unavailable signing keys narrow to the entry's own tier.
  async #refreshKey(entry: StoredEntry) {
    const { signer, tier } = entry.envelope
    const original =
      signer.kind === 'owner'
        ? this.#vault.keyring.owner
        : signer.kind === 'tier'
          ? await this.#vault.keyring.unlock(signer.tier)
          : undefined
    const key = original ?? (await this.#vault.keyring.unlock(tier))
    if (key === undefined) throw new TypeVaultError('denied', `no key here can refresh tier "${tier}"`)
    return key
  }

  #remember(value: EntryValue): EntryValue {
    for (const secret of secretValues([value])) this.#handedOut.add(secret)
    return value
  }

  async list(): Promise<readonly EntrySummary[]> {
    return (await this.#visible()).map((entry) => this.#summary(entry))
  }

  async get(name: EntryName, reason?: string): Promise<EntryValue> {
    const entry = await this.#fresh(await this.#find(name, true))
    await this.#audit({ action: 'read', entries: [name], ...(reason === undefined ? {} : { reason }) })
    return this.#remember(valueOf(entry))
  }

  async values(only: readonly string[], reason?: string): Promise<readonly EntryValue[]> {
    const picked = (await this.#visible()).filter((entry) => only.length === 0 || matchesOnly(entry.payload.name, only))
    const fresh = await Promise.all(picked.map((entry) => this.#fresh(entry)))
    const names = fresh.map((entry) => entry.payload.name)
    await this.#audit({ action: 'read', entries: names, ...(reason === undefined ? {} : { reason }) })
    return fresh.map((entry) => this.#remember(this.#valueWithWriter(entry)))
  }

  #valueWithWriter(entry: StoredEntry): EntryValue {
    const own = this.#identity.ownTiers ?? []
    return { ...valueOf(entry), trustedWriter: writtenFromAbove(entry.envelope.signer, this.#vault.state, own) }
  }

  #summary(entry: StoredEntry): EntrySummary {
    return toSummary(this.#valueWithWriter(entry), this.#identity.ownTiers ?? [])
  }

  // The tier is chosen under the same exclusive lock as the write, from freshly read state, so a tier another
  // process adds in between makes the choice ambiguous instead of silently picking the old only tier.
  set(input: SetInput): Promise<EntrySummary> {
    return this.#vault.write(async () => {
      this.#vault.refresh()
      return this.#write(input, input.tier ?? this.#identity.defaultTier ?? (await this.#onlyWritableTier()))
    })
  }

  /** Only infer when there is exactly one answer: the tier decides who can read the secret. */
  async #onlyWritableTier(): Promise<string> {
    const { state, keyring } = this.#vault
    const writable = [...(await keyring.reachableTiers())].filter((name) => allowsTier(this.#chain, state, name))
    const [only, ...others] = writable
    if (only === undefined) {
      throw new TypeVaultError('invalid', 'no tier to write to yet: create one with `typevault tier add <name>`')
    }
    if (others.length === 0) return only
    const viaEnv = this.#identity.mode === 'direct' ? ' or set TYPEVAULT_TIER' : ''
    throw new TypeVaultError('invalid', `choose a tier with --tier (one of: ${writable.join(', ')})${viaEnv}`)
  }

  /**
   * Writes every input into `tier` as one transaction (an import): all of them land, or none do. As in `set`, the
   * scope is checked under the write's lock against freshly read state.
   */
  importEntries(inputs: readonly SetInput[], tier: string): Promise<readonly EntrySummary[]> {
    return this.#vault.write(async () => {
      this.#vault.refresh()
      for (const input of inputs) this.#checkWritable(input.name, tier)
      const stored = await this.#vault.putMany(
        inputs.map((input) => entryInputOf(input, tier)),
        (target) => this.#signerFor(target),
        (found) => this.#allows(found),
      )
      await this.#audit({ action: 'import', entries: stored.map((entry) => entry.payload.name), tiers: [tier] })
      return stored.map((entry) => this.#summary(entry))
    })
  }

  #checkWritable(name: EntryName, tier: string): void {
    if (!allowsTier(this.#chain, this.#vault.state, tier) || !allowsEntry(this.#chain, this.#vault.state, tier, name)) {
      throw new TypeVaultError('denied', `this grant cannot write ${name} in tier "${tier}"`)
    }
  }

  async #write(input: SetInput, tier: string): Promise<EntrySummary> {
    this.#checkWritable(input.name, tier)
    const existing = await this.#vault.find(input.name)
    if (existing !== undefined && !this.#allows(existing)) {
      throw new TypeVaultError('denied', `the name ${input.name} is not available to this grant`)
    }
    const stored = await this.#vault.put(entryInputOf(input, tier), await this.#signerFor(tier), putOptionsOf(input))
    await this.#audit({ action: 'write', entries: [input.name], tiers: [tier] })
    return this.#summary(stored)
  }

  // The name is resolved once and the delete targets that copy's id: resolving it again could land on a copy that
  // arrived in between (another process, or a git pull, which takes no lock), say in a tier above this scope.
  remove(name: EntryName, tier?: string): Promise<void> {
    return this.#vault.write(async () => {
      let entry: StoredEntry | undefined
      if (tier === undefined) entry = await this.#find(name)
      else {
        const { entries } = await this.#vault.scan()
        entry = entries.find((copy) => copy.payload.name === name && copy.envelope.tier === tier)
        if (entry === undefined || !this.#allows(entry)) throw new TypeVaultError('not_found', `no entry named ${name}`)
      }
      await this.#vault.removeById(entry.envelope.id, (envelope) =>
        allowsEntry(this.#chain, this.#vault.state, envelope.tier, name),
      )
      await this.#audit({ action: 'remove', entries: [name], ...(tier === undefined ? {} : { tiers: [tier] }) })
    })
  }

  async move(from: EntryName, to: EntryName): Promise<void> {
    return this.#vault.write(async () => {
      const entry = await this.#find(from)
      if (!allowsEntry(this.#chain, this.#vault.state, entry.envelope.tier, to)) {
        throw new TypeVaultError('denied', `this grant cannot use the name ${to}`)
      }
      await this.#vault.move(from, to, await this.#signerFor(entry.envelope.tier))
      await this.#audit({ action: 'move', entries: [from, to] })
    })
  }

  async ownTiers(): Promise<readonly string[]> {
    return this.#identity.ownTiers ?? []
  }

  async readValues(): Promise<readonly string[]> {
    return [...this.#handedOut]
  }
}
