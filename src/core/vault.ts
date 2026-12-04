import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'

import { randomHex, type SecretKey } from './crypto'
import { fromUtf8 } from './encoding'
import {
  type Envelope,
  type VerifyOptions,
  EnvelopeSchema,
  openEntry,
  sealEntry,
  signCiphertext,
  certEntryId,
  type SignerContext,
  type SignerRef,
  verifyEnvelope,
} from './entries'
import { TypeVaultError } from './errors'
import { assertNoSymlinks } from './fsx'
import { refuseForeignDaemon } from './holder'
import { heldMembers, Keyring, unwrapOwner } from './keyring'
import type { Layout } from './layout'
import { withLock } from './lock'
import type { EntryName, Field } from './naming'
import type { EntryPayload } from './payload'
import { fetchMirror, publish, writeSnapshot } from './remote'
import { RevisionMarks } from './revisions'
import { type Tiers, loadState, reach, type VaultState } from './state'
import { recoverTxns, Txn } from './txn'

export type StoredEntry = { readonly envelope: Envelope; readonly payload: EntryPayload }
export type ScanProblem = { readonly file: string; readonly reason: string }
export type Scan = { readonly entries: readonly StoredEntry[]; readonly problems: readonly ScanProblem[] }

/** What a writer that can't read the current entry (a sealed grant) knows about it. */
export type EntryBase = {
  readonly id: string
  readonly rev: number
  readonly created: string
  readonly rotated: string
  readonly source?: string
}

export type PutOptions = {
  readonly ifRev?: number
  readonly ifId?: string
  /** False for a write that changes fields without rotating the entry's credentials (an OAuth refresh, a counter). */
  readonly rotates?: boolean
  /**
   * Replace exactly the copy with this id instead of the copy the name resolves to: a scoped writer's own copy of a
   * name that several tiers hold. A copy no longer stored is a conflict.
   */
  readonly copy?: string
  /**
   * Judges the copy being replaced under the write lock, against the state that lock just loaded, given every verified
   * copy of the name: a scoped writer's own check that it may still write that copy, and that the copy is still the
   * one its scope resolves the name to. An owner-backed vault would otherwise pass any copy it can open. Refused is
   * not found.
   */
  readonly allows?: (found: StoredEntry, copies: readonly StoredEntry[]) => boolean
  readonly base?: EntryBase
}

export type EntryInput = {
  readonly name: EntryName
  readonly fields: Readonly<Record<string, Field>>
  readonly tier: string
  readonly env?: string
  readonly origin?: string
  readonly source?: string
  readonly tags?: readonly string[]
}

type Env = Readonly<Record<string, string | undefined>>

function parseJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(fromUtf8(bytes))
  } catch (error) {
    if (error instanceof SyntaxError || error instanceof TypeError) return undefined
    throw error
  }
}

function copyIn(copies: readonly StoredEntry[], name: EntryName, id: string): StoredEntry {
  const copy = copies.find((entry) => entry.envelope.id === id)
  if (copy === undefined) throw new TypeVaultError('conflict', `${name} no longer has the copy ${id}`)
  return copy
}

const sameFields = (a: Readonly<Record<string, Field>>, b: Readonly<Record<string, Field>>): boolean =>
  JSON.stringify(Object.entries(a).sort()) === JSON.stringify(Object.entries(b).sort())

/**
 * The entry a name means when several files carry it. A copy in a tier that reaches the other's tier wins, so a
 * lower tier can never shadow a higher one (timestamps are writer-chosen and never decide). Within one tier the
 * higher revision wins. Copies in tiers neither reaches are a conflict for `doctor`.
 */
export function resolveName(tiers: Tiers, copies: readonly StoredEntry[]): StoredEntry | undefined {
  return copies.reduce<StoredEntry | undefined>((best, entry) => {
    if (best === undefined) return entry
    const [a, b] = [best.envelope, entry.envelope]
    if (a.tier === b.tier) return b.rev > a.rev || (b.rev === a.rev && b.id > a.id) ? entry : best
    if (reach(tiers, a.tier).has(b.tier)) return best
    if (reach(tiers, b.tier).has(a.tier)) return entry
    throw new TypeVaultError(
      'conflict',
      `${entry.payload.name} exists in unrelated tiers "${a.tier}" and "${b.tier}" (run typevault doctor)`,
    )
  }, undefined)
}

/** An opened vault directory plus the keys this process holds. All reads and writes go through the vault lock. */
const pendingTxn = (layout: Layout): boolean => existsSync(layout.txnDir) && readdirSync(layout.txnDir).length > 0

/**
 * Runs `read` under the shared vault lock, never on a half-applied transaction: a rotation re-signs manifests and wraps
 * before owner.json, so an unlocked or unrecovered read could mix generations. A transaction left by a writer that died
 * is rolled forward first; one that appears while waiting for the lock sends the read around again.
 */
export async function readSnapshot<T>(layout: Layout, env: Env, read: () => Promise<T>): Promise<T> {
  // Recovery rewrites the journal, and the vault lock doesn't reach another host sharing this state directory.
  refuseForeignDaemon(layout, env)
  for (;;) {
    if (pendingTxn(layout)) await withLock(layout.lockFile, 'exclusive', async () => recoverTxns(layout))
    const snapshot = await withLock(layout.lockFile, 'shared', async () =>
      pendingTxn(layout) ? undefined : { value: await read() },
    )
    if (snapshot !== undefined) return snapshot.value
  }
}

export class Vault {
  readonly layout: Layout
  readonly #keys: readonly SecretKey[]
  readonly #openedOwner: string
  readonly #env: Env
  readonly #member: string | undefined
  #state: VaultState
  #keyring: Keyring

  private constructor(layout: Layout, keys: readonly SecretKey[], env: Env, state: VaultState, member?: string) {
    this.layout = layout
    this.#keys = keys
    this.#env = env
    this.#openedOwner = state.owner.signPublic
    this.#member = member
    this.#state = state
    this.#keyring = new Keyring(layout, state, keys)
  }

  /** Opens the vault with `keys`. An owner member's key also brings the owner key it unwraps. */
  static async open(layout: Layout, keys: readonly SecretKey[], env: Env = process.env): Promise<Vault> {
    return readSnapshot(layout, env, async () => {
      const state = loadState(layout, env)
      const owner = await unwrapOwner(layout, state, keys)
      const [member] = await heldMembers(state, keys)
      const all = owner === undefined || keys.includes(owner) ? keys : [...keys, owner]
      return new Vault(layout, all, env, state, member?.name)
    })
  }

  get state(): VaultState {
    return this.#state
  }

  write<T>(fn: () => Promise<T>): Promise<T> {
    return writeSnapshot(this.layout, this.#env, fn)
  }

  commit(txn: Txn): Promise<boolean> {
    return publish(this.layout, txn, this.#env)
  }

  #commitEntries(
    txn: Txn,
    targets: readonly { name: EntryName; id: string }[],
    options: PutOptions = {},
  ): Promise<boolean> {
    return publish(this.layout, txn, this.#env, async (stage, changed) => {
      // Names are encrypted. Check the validated tip with the writer's keys, before applying any draft.
      const candidate = await Vault.open(stage, this.#keys, this.#env)
      const { entries, problems } = await candidate.scan()
      if (problems.some(({ file }) => changed.has(`entries/${file}`)))
        throw new TypeVaultError('conflict', 'cannot check a changed remote entry; nothing was published')
      for (const { name, id } of targets) {
        const copies = entries.filter((entry) => entry.payload.name === name)
        if (copies.some(({ envelope: e }) => e.id !== id && changed.has(`entries/${e.id}.json`)))
          throw new TypeVaultError('conflict', `${name} was claimed by another readable entry`)
        if (options.ifRev === undefined && options.ifId === undefined && !options.allows) continue
        const current = options.copy ? copyIn(copies, name, options.copy) : resolveName(candidate.state.tiers, copies)
        if (
          (options.ifRev !== undefined && options.ifRev !== (current?.envelope.rev ?? 0)) ||
          (options.ifId !== undefined && options.ifId !== current?.envelope.id) ||
          (current && options.allows && !options.allows(current, copies))
        )
          throw new TypeVaultError('conflict', `${name} no longer matches the requested write precondition`)
      }
    })
  }

  async fetchOnMiss(): Promise<boolean> {
    const remote = this.layout.remote
    if (!remote) return false
    try {
      await fetchMirror(this.layout, remote.url, this.#env, 1_500)
    } catch (error) {
      if (error instanceof TypeVaultError && error.code === 'unavailable') return false
      throw error
    }
    return true
  }

  /** The audit anchors file this vault's validated state names: the only one its audit writes checkpoint to. */
  get anchorsFile(): string {
    return this.layout.anchorsFileFor(this.#state.origin)
  }

  get keyring(): Keyring {
    return this.#keyring
  }

  get keys(): readonly SecretKey[] {
    return this.#keys
  }

  /** The member this process acts as, when it holds a member key the vault lists. */
  get member(): string | undefined {
    return this.#member
  }

  /** Re-reads owner-signed state; call after another process may have changed it. */
  refresh(): void {
    this.reload()
    if (this.#state.owner.signPublic !== this.#openedOwner) {
      throw new TypeVaultError(
        'locked',
        'the vault owner rotated; reopen the vault (for a session, run typevault lock then typevault unlock)',
      )
    }
  }

  /** Apply committed state without transferring an already-open handle's authority across a handover. */
  reload(): void {
    this.#state = loadState(this.layout, this.#env)
    const keys = this.#state.owner.signPublic === this.#openedOwner ? this.#keys : []
    this.#keyring = new Keyring(this.layout, this.#state, keys)
  }

  /** Every entry this process can open. Untrustworthy files are reported, never returned. */
  scan(options: VerifyOptions = {}): Promise<Scan> {
    return withLock(this.layout.lockFile, 'shared', async () => {
      this.refresh()
      const entries: StoredEntry[] = []
      const problems: ScanProblem[] = []
      assertNoSymlinks(dirname(this.layout.vault), join(basename(this.layout.vault), 'entries'))
      const files = existsSync(this.layout.entries) ? readdirSync(this.layout.entries) : []
      const marks = new RevisionMarks(this.layout.revisionsFile)
      for (const file of files.filter(
        (name) => name.endsWith('.json') && lstatSync(join(this.layout.entries, name)).isFile(),
      )) {
        const parsed = EnvelopeSchema.safeParse(parseJson(readFileSync(join(this.layout.entries, file))))
        if (!parsed.success) {
          problems.push({ file, reason: 'malformed entry file' })
          continue
        }
        const reason =
          file === `${parsed.data.id}.json`
            ? verifyEnvelope(parsed.data, this.#state, options)
            : 'file name does not match its entry id'
        if (reason !== undefined) {
          problems.push({ file, reason })
          continue
        }
        // Accepting expired certificates must not move the marks: a backdated high revision nobody adopts would
        // otherwise lock out the trusted one.
        const current =
          options.acceptExpiredCerts === true
            ? marks.allows(parsed.data.id, parsed.data.rev)
            : marks.accept(parsed.data.id, parsed.data.rev)
        if (!current) {
          problems.push({ file, reason: `revision ${parsed.data.rev} was replaced or deleted on this machine` })
          continue
        }
        // One unreadable file must never take the whole vault down with it.
        const opened = await openEntry(parsed.data, this.#keyring).then(
          (payload) => ({ payload }),
          (error: unknown) => {
            if (error instanceof TypeVaultError) return { problem: error.message }
            throw error
          },
        )
        if ('problem' in opened) problems.push({ file, reason: opened.problem })
        else if (opened.payload !== undefined) entries.push({ envelope: parsed.data, payload: opened.payload })
      }
      marks.save()
      return { entries, problems }
    })
  }

  /** The entry `name` resolves to among the readable ones (see `resolveName`). */
  async find(name: EntryName): Promise<StoredEntry | undefined> {
    const { entries } = await this.scan()
    return resolveName(
      this.#state.tiers,
      entries.filter((entry) => entry.payload.name === name),
    )
  }

  async #copies(name: EntryName): Promise<readonly StoredEntry[]> {
    const { entries } = await this.scan()
    return entries.filter((entry) => entry.payload.name === name)
  }

  /** The envelope that writing `input` over `found` (or a blind writer's `base`) produces. */
  async #draft(
    input: EntryInput,
    found: StoredEntry | undefined,
    options: PutOptions,
    signer: SignerContext,
  ): Promise<StoredEntry> {
    const prior = found === undefined ? options.base : { ...found.envelope, ...found.payload }
    const currentRev = prior?.rev ?? 0
    if (options.ifRev !== undefined && currentRev !== options.ifRev) {
      throw new TypeVaultError('conflict', `${input.name} is at revision ${currentRev}, not ${options.ifRev}`)
    }
    // A name deleted and recreated can be back at the same revision; the id tells the two entries apart.
    if (options.ifId !== undefined && prior?.id !== options.ifId) {
      throw new TypeVaultError('conflict', `${input.name} is not the entry ${options.ifId}`)
    }
    const now = new Date().toISOString()
    const changed =
      (found === undefined || !sameFields(found.payload.fields, input.fields)) && options.rotates !== false
    const source = input.source ?? prior?.source
    const payload: EntryPayload = {
      v: 1,
      name: input.name,
      fields: input.fields,
      tags: input.tags ?? found?.payload.tags ?? [],
      created: prior?.created ?? now,
      rotated: changed ? now : (prior?.rotated ?? now),
      ...(input.env === undefined ? {} : { env: input.env }),
      ...(input.origin === undefined ? {} : { origin: input.origin }),
      ...(source === undefined ? {} : { source }),
      ...(changed || found?.payload.needsRotation !== true ? {} : { needsRotation: true }),
    }
    // A renamed entry gets a fresh id, as in `move`: a grant issued for the old name must not follow it.
    const renamed = found !== undefined && found.payload.name !== input.name
    const id = entryIdIn(signer.ref, input.tier, input.name, renamed ? undefined : prior?.id)
    const draft = { id, tier: input.tier, rev: currentRev + 1, at: now, payload }
    return { envelope: await sealEntry(draft, this.#state, signer), payload }
  }

  /**
   * Creates or replaces an entry. `ifRev` makes it a compare-and-swap against the current revision;
   * `base` stands in for the current entry when this process can't read it.
   */
  put(input: EntryInput, signer: SignerContext, options: PutOptions = {}): Promise<StoredEntry> {
    return this.write(async () => {
      const copies =
        options.copy === undefined && options.allows === undefined ? undefined : await this.#copies(input.name)
      const found =
        copies === undefined
          ? await this.find(input.name)
          : options.copy === undefined
            ? resolveName(this.#state.tiers, copies)
            : copyIn(copies, input.name, options.copy)
      if (
        found !== undefined &&
        copies !== undefined &&
        options.allows !== undefined &&
        !options.allows(found, copies)
      ) {
        throw new TypeVaultError('not_found', `no entry named ${input.name}`)
      }
      const stored = await this.#draft(input, found, options, signer)
      const txn = new Txn().put(`entries/${stored.envelope.id}.json`, `${JSON.stringify(stored.envelope, null, 2)}\n`)
      // A certificate may only replace the files it was issued with, never delete another one.
      if (found !== undefined && found.envelope.id !== stored.envelope.id && signer.ref.kind !== 'cert') {
        txn.remove(`entries/${found.envelope.id}.json`)
      }
      await this.#commitEntries(txn, [{ name: input.name, ...stored.envelope }], options)
      return stored
    })
  }

  /**
   * Writes many entries as one transaction (an import): all of them land, or none do. An input with a `source` takes
   * over the entry imported from that item, renaming it when the item was renamed; a name held by another item's
   * entry is a conflict, never overwritten. An entry it would replace that `allows` refuses fails the whole import.
   */
  putMany(
    inputs: readonly EntryInput[],
    signerFor: (tier: string) => Promise<SignerContext>,
    allows: (found: StoredEntry) => boolean = () => true,
  ): Promise<readonly StoredEntry[]> {
    return this.write(async () => {
      const { entries } = await this.scan()
      const txn = new Txn()
      const stored: StoredEntry[] = []
      const byName = (name: EntryName) =>
        resolveName(
          this.#state.tiers,
          entries.filter((entry) => entry.payload.name === name),
        )
      const bySource = (source: string | undefined) =>
        source === undefined
          ? undefined
          : resolveName(
              this.#state.tiers,
              entries.filter((entry) => entry.payload.source === source),
            )
      const matches = inputs.map((input) => ({ input, held: byName(input.name), own: bySource(input.source) }))
      // An entry this import renames frees its old name, so two items may trade names in one import.
      const claimed = new Set(matches.flatMap(({ own }) => (own === undefined ? [] : [own.envelope.id])))
      const targets = matches.map(({ input, held, own }) => {
        const other =
          held !== undefined && held.envelope.id !== own?.envelope.id && !claimed.has(held.envelope.id)
            ? held
            : undefined
        // An entry with no source (written by hand, or by an older import) is taken over only by a new item.
        if (other !== undefined && (own !== undefined || other.payload.source !== undefined)) {
          throw new TypeVaultError(
            'conflict',
            `${input.name} already holds another entry; rename or remove it, then import again`,
          )
        }
        const found = own ?? other
        if (found !== undefined && !allows(found)) {
          throw new TypeVaultError('denied', `the name ${input.name} is not available to this grant`)
        }
        return { input, found }
      })
      for (const { input, found } of targets) {
        const signer = await signerFor(input.tier)
        const entry = await this.#draft(input, found, {}, signer)
        txn.put(`entries/${entry.envelope.id}.json`, `${JSON.stringify(entry.envelope, null, 2)}\n`)
        if (found !== undefined && found.envelope.id !== entry.envelope.id && signer.ref.kind !== 'cert') {
          txn.remove(`entries/${found.envelope.id}.json`)
        }
        stored.push(entry)
      }
      await this.#commitEntries(
        txn,
        stored.map(({ envelope, payload }) => ({ name: payload.name, ...envelope })),
      )
      return stored
    })
  }

  /** Removes the entry `name` resolves to, or the copy in `tier` (how a cross-tier conflict is settled). */
  remove(name: EntryName, tier?: string): Promise<StoredEntry> {
    return this.write(async () => {
      const existing =
        tier === undefined
          ? await this.find(name)
          : (await this.scan()).entries.find((entry) => entry.payload.name === name && entry.envelope.tier === tier)
      if (existing === undefined) throw new TypeVaultError('not_found', `no entry named ${name}`)
      await this.commit(new Txn().remove(`entries/${existing.envelope.id}.json`))
      return existing
    })
  }

  /** Stores a payload encrypted elsewhere under `name`, replacing any entry of that name. */
  putCiphertext(name: EntryName, tier: string, ciphertext: Uint8Array, signer: SignerContext): Promise<Envelope> {
    return this.write(async () => {
      const existing = await this.find(name)
      const id = entryIdIn(signer.ref, tier, name, existing?.envelope.id)
      const draft = { id, tier, rev: (existing?.envelope.rev ?? 0) + 1 }
      const envelope = signCiphertext({ ...draft, at: new Date().toISOString() }, ciphertext, this.#state, signer)
      const txn = new Txn().put(`entries/${envelope.id}.json`, `${JSON.stringify(envelope, null, 2)}\n`)
      if (existing !== undefined && existing.envelope.id !== envelope.id && signer.ref.kind !== 'cert') {
        txn.remove(`entries/${existing.envelope.id}.json`)
      }
      await this.#commitEntries(txn, [{ name, id }])
      return envelope
    })
  }

  /**
   * Deletes an entry file by id, for writers that can't read the entry (sealed grants).
   * `allows` judges the verified envelope under the lock; the file stays unless it returns true.
   */
  removeById(id: string, allows: (envelope: Envelope) => boolean): Promise<void> {
    return this.write(async () => {
      if (!EnvelopeSchema.shape.id.safeParse(id).success) throw new TypeVaultError('invalid', 'invalid entry id')
      this.refresh()
      const path = join(this.layout.entries, `${id}.json`)
      if (!existsSync(path)) throw new TypeVaultError('not_found', 'entry is already gone')
      const parsed = EnvelopeSchema.safeParse(parseJson(readFileSync(path)))
      if (!parsed.success || parsed.data.id !== id || verifyEnvelope(parsed.data, this.#state) !== undefined) {
        throw new TypeVaultError('denied', 'refusing to remove an entry file that does not verify')
      }
      if (!allows(parsed.data)) throw new TypeVaultError('denied', 'this grant cannot remove that entry')
      await this.commit(new Txn().remove(`entries/${id}.json`))
    })
  }

  move(from: EntryName, to: EntryName, signer: SignerContext): Promise<StoredEntry> {
    return this.write(async () => {
      const existing = await this.find(from)
      if (existing === undefined) throw new TypeVaultError('not_found', `no entry named ${from}`)
      if ((await this.find(to)) !== undefined) throw new TypeVaultError('conflict', `${to} already exists`)
      const payload = { ...existing.payload, name: to }
      const { tier } = existing.envelope
      // A fresh id: a grant issued for the old name lists the old one, and must not follow the entry to its new name.
      const draft = { id: entryIdIn(signer.ref, tier, to, undefined), tier, rev: existing.envelope.rev + 1 }
      const envelope = await sealEntry({ ...draft, at: new Date().toISOString(), payload }, this.#state, signer)
      await this.#commitEntries(
        new Txn()
          .put(`entries/${envelope.id}.json`, `${JSON.stringify(envelope, null, 2)}\n`)
          .remove(`entries/${existing.envelope.id}.json`),
        [{ name: to, id: envelope.id }],
      )
      return { envelope, payload }
    })
  }
}

/**
 * An entry keeps its id only within its tier: the id names the tier (see `verifyEnvelope`), so a retier mints a new one.
 * A certificate keeps only an id it was issued with; a blind writer's `current` comes from a holder-editable bundle.
 */
const entryIdIn = (signer: SignerRef, tier: string, name: string, current: string | undefined): string => {
  const kept = current?.startsWith(`${tier}.`) === true ? current : undefined
  if (signer.kind !== 'cert') return kept ?? `${tier}.${randomHex(16)}`
  return kept !== undefined && signer.cert.ids.includes(kept) ? kept : certEntryId(signer.cert, tier, name)
}
