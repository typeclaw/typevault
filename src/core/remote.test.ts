import { afterEach, beforeEach, expect, it, mock, setSystemTime, spyOn } from 'bun:test'
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir, devNull } from 'node:os'
import { join, parse } from 'node:path'
import { pathToFileURL } from 'node:url'

import { z } from 'zod'

import { ScopedVault } from '../access/scoped'
import { issueSealedGrant, readSealedGrant } from '../access/sealed'
import { SealedAccess } from '../access/sealed-access'
import * as audit from '../audit/log'
import { ownerChange } from '../cli/owner-change'
import { periodicFetch, startDaemon } from '../daemon/daemon'
import { LiveAccess } from '../daemon/live-access'
import { ownerWindowMessage } from '../daemon/owner-window'
import { ChallengeSchema } from '../daemon/protocol'
import { openVault } from '../owner'
import { Admin, runAdminOp } from './admin'
import { decodeSecretKey, encodeSecretKey, randomToken, seal, sign, unseal } from './crypto'
import { fromBase64Url, fromUtf8, utf8 } from './encoding'
import { signerOf } from './entries'
import { createIdentity } from './identity'
import { founderOf, initLayout } from './init'
import { gitUrl, localLayout, mirrorLayout, requireLocal, type Layout, vaultIdOf } from './layout'
import { holdLock, withLock } from './lock'
import { parseEntryName } from './naming'
import { readOwner } from './owner-trust'
import { PUBLISH_BUDGET_MS } from './publication'
import { fetchMirror } from './remote'
import { Txn } from './txn'
import { Vault } from './vault'

mock.module('./secure-enclave', () => ({ hasTouchId: () => false }))
let dir: string
let bare: string
let url: string
let env: Record<string, string>
let source: Vault
let mirror: Layout
let vault: Vault
let access: ScopedVault
let memberKey: string
const name = parseEntryName('sample')
const git = (cwd: string, ...args: string[]) =>
  execFileSync(
    'git',
    [
      '-c',
      `core.hooksPath=${devNull}`,
      '-c',
      'user.name=Test',
      '-c',
      'user.email=test@example.com',
      '-c',
      'commit.gpgSign=false',
      '-c',
      'core.autocrlf=false',
      ...args,
    ],
    {
      cwd,
      env: { ...env, GIT_CONFIG_NOSYSTEM: '1' },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  ).trim()
const write = (v: Vault, value: string, entry = name) =>
  v.put({ name: entry, tier: 'team', fields: { key: { type: 'text', value } } }, signerOf(source.keys[0]!))
const head = () => git(mirror.vault, 'rev-parse', 'HEAD')
const send = () => {
  git(source.layout.vault, 'add', '-A')
  git(source.layout.vault, 'commit', '-qm', 'update')
  git(source.layout.vault, 'push', '-q', bare, 'HEAD:main')
}
const sync = () => fetchMirror(mirror, url, env)

beforeEach(async () => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), 'tv-remote-')))
  bare = join(dir, 'upstream.git')
  url = 'git+' + pathToFileURL(bare).href
  env = {
    HOME: dir,
    PATH: process.env['PATH'] ?? '',
    XDG_CONFIG_HOME: dir,
    NODE_ENV: 'test',
    TYPEVAULT_TEST_FILE_REMOTE: '1',
  }
  const layout = localLayout(join(dir, 'source'), env)
  const { identity, key } = await createIdentity('member', 'machine')
  memberKey = encodeSecretKey(key)
  const { owner } = await initLayout(layout, founderOf(identity))
  source = await Vault.open(layout, [owner], env)
  await new Admin(source).addTier('team')
  git(dir, 'init', '--bare', '-b', 'main', bare)
  git(layout.vault, 'init', '-b', 'main')
  send()
  const project = localLayout(join(dir, 'project'), env)
  // Real per-host config (the mirror deliberately strips GIT_* overrides).
  writeFileSync(join(dir, '.gitconfig'), '[core]\n\tautocrlf = true\n')
  const cache = mirrorLayout(project, url, env)
  const pin = await fetchMirror(cache, url, env)
  expect(pin).toBe(vaultIdOf(source.state.owner.signPublic))
  mkdirSync(project.vault, { recursive: true })
  await Bun.write(join(project.vault, 'remote.json'), JSON.stringify({ url, vault: pin }))
  mirror = requireLocal(project, env)
  vault = await Vault.open(mirror, [owner], env)
  access = new ScopedVault(vault, [], { mode: 'direct' })
})
afterEach(() => rmSync(dir, { recursive: true, force: true }))

it('publishes a write, shares the mirror across projects and refuses production file URLs', async () => {
  expect(git(mirror.vault, 'config', '--global', 'core.autocrlf')).toBe('true')
  expect(git(mirror.vault, 'config', '--local', 'core.autocrlf')).toBe('false')
  const { envelope } = await write(vault, 'published')
  const path = `entries/${envelope.id}.json`
  expect(readFileSync(join(mirror.vault, path), 'utf8')).toBe(git(bare, 'show', 'HEAD:' + path) + '\n')
  expect(git(bare, 'rev-parse', 'HEAD')).toBe(head())
  expect((await access.get(name)).fields['key']).toEqual({ type: 'text', value: 'published' })
  const alias = mirrorLayout(localLayout(join(dir, 'another'), env), url, env)
  expect(alias.agentSocket).toBe(mirror.agentSocket)
  expect(() => gitUrl(url, {})).toThrow('git+ssh:// or git+https://')
})

it('says what each publish changed without naming entries', async () => {
  const subject = () => git(bare, 'log', '-1', '--format=%s')
  await write(vault, 'first')
  expect(subject()).toBe('vault: add 1 entry')
  await write(vault, 'second')
  expect(subject()).toBe('vault: update 1 entry')
  await access.remove(name)
  expect(subject()).toBe('vault: remove 1 entry')
})

it('counts several entries and metadata in one publish, and claims nothing for an unchanged tree', async () => {
  const subject = () => git(bare, 'log', '-1', '--format=%s')
  const fields = { key: { type: 'text' as const, value: 'batch' } }
  await access.importEntries(
    [
      { name: parseEntryName('one'), fields },
      { name: parseEntryName('two'), fields },
    ],
    'team',
  )
  expect(subject()).toBe('vault: add 2 entries')
  await new Admin(vault).rotate('team')
  expect(subject()).toBe('vault: update 2 entries; update tiers')
  const tiers = readFileSync(join(mirror.vault, 'tiers.json'))
  await vault.write(() => vault.commit(new Txn().put('tiers.json', tiers)))
  expect(subject()).toMatch(/^vault: (no data changes|update audit anchors)$/)
})

it('refuses to publish a tree another mirror could not fetch', async () => {
  const original = git(bare, 'rev-parse', 'HEAD')
  // Unlike the reserved name "con", this non-vault path can be staged on every OS.
  await expect(vault.write(() => vault.commit(new Txn().put('notes.txt', 'not vault data')))).rejects.toThrow(
    'not a regular vault data file',
  )
  expect(git(bare, 'rev-parse', 'HEAD')).toBe(original)
  expect(head()).toBe(original)
  const peerEnv = { ...env, XDG_CONFIG_HOME: join(dir, 'peer') }
  const peer = mirrorLayout(mirror, url, peerEnv)
  expect(await fetchMirror(peer, url, peerEnv)).toBe(vaultIdOf(source.state.owner.signPublic))
  expect(git(peer.vault, 'rev-parse', 'HEAD')).toBe(original)
})

it('publishes the validated bytes despite a host clean filter', async () => {
  const attributes = join(dir, 'attributes')
  writeFileSync(attributes, 'entries/*.json filter=rewrite\n')
  git(mirror.vault, 'config', '--global', 'core.attributesFile', attributes)
  git(mirror.vault, 'config', '--global', 'filter.rewrite.clean', 'git hash-object --stdin')
  expect(git(mirror.vault, 'hash-object', '--path=entries/probe.json', 'owner.json')).not.toBe(
    git(mirror.vault, 'hash-object', '--no-filters', 'owner.json'),
  )
  const { envelope } = await write(vault, 'unchanged')
  const path = `entries/${envelope.id}.json`
  expect(git(bare, 'rev-parse', `HEAD:${path}`)).toBe(git(mirror.vault, 'hash-object', '--no-filters', path))
  const home = join(dir, 'peer')
  const peerEnv = { ...env, HOME: home, XDG_CONFIG_HOME: home }
  const peer = mirrorLayout(mirror, url, peerEnv)
  await fetchMirror(peer, url, peerEnv)
  expect((await (await Vault.open(peer, source.keys, peerEnv)).find(name))?.payload.fields['key']?.value).toBe(
    'unchanged',
  )
})

it('opens a named remote in the owner SDK with its own state directory', async () => {
  const selected = localLayout(mirror.container, { ...env, TYPEVAULT_VAULT: 'shared' })
  renameSync(localLayout(mirror.container, env).vault, selected.vault)
  const stateDir = join(dir, 'sdk-state')
  await write(vault, 'cached')
  const settings = { XDG_CONFIG_HOME: dir, TYPEVAULT_TEST_FILE_REMOTE: '1' }
  const saved = Object.entries(settings).map(([k]) => [k, process.env[k]] as const)
  try {
    Object.assign(process.env, settings)
    const sdk = await openVault({ dir: mirror.container, vault: 'shared', stateDir, key: memberKey })
    expect((await sdk.entries.get(name)).fields['key']).toEqual({ type: 'text', value: 'cached' })
    await sdk.tiers.add('sdk')
    expect(git(bare, 'show', 'HEAD:tiers.json')).toContain('"sdk"')
    expect(existsSync(join(stateDir, 'trust.json'))).toBe(true)
  } finally {
    for (const [key, value] of saved)
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
  }
})

it('fetches a read miss once, serves cached reads offline, and refuses an offline write', async () => {
  const refresh = spyOn(vault, 'fetchOnMiss')
  await write(source, 'remote')
  send()
  expect((await access.get(name)).fields['key']).toEqual({ type: 'text', value: 'remote' })
  expect(refresh).toHaveBeenCalledTimes(1)
  const current = head()
  renameSync(bare, bare + '.offline')
  expect((await access.get(name)).fields['key']).toEqual({ type: 'text', value: 'remote' })
  await expect(write(vault, 'offline')).rejects.toThrow('fetch failed')
  expect(head()).toBe(current)
  expect((await access.get(name)).fields['key']).toEqual({ type: 'text', value: 'remote' })
  expect(refresh).toHaveBeenCalledTimes(1)
})

it('restores an omitted entry without forgetting its revision; an explicit remove publishes the deletion', async () => {
  const { envelope } = await write(source, 'original')
  send()
  await sync()
  const original = head()
  git(source.layout.vault, 'rm', '--', `entries/${envelope.id}.json`)
  send()
  await sync()
  expect(await vault.find(name)).toBeUndefined()
  git(bare, 'update-ref', 'refs/heads/main', original)
  await sync()
  expect((await access.get(name)).fields['key']).toEqual({ type: 'text', value: 'original' })
  const peer = Object.assign(mirrorLayout(mirror, url, { ...env, XDG_CONFIG_HOME: join(dir, 'peer') }), {
    remote: mirror.remote!,
  })
  await fetchMirror(peer, url, env)
  await access.remove(name)
  await fetchMirror(peer, url, env)
  expect(await (await Vault.open(peer, source.keys, env)).find(name)).toBeUndefined()
  git(bare, 'update-ref', 'refs/heads/main', original)
  await sync()
  expect((await access.get(name)).fields['key']).toEqual({ type: 'text', value: 'original' })
})

it.each([false, true])(
  'refuses a stale write without publishing any of the transaction (import: %p)',
  async (batch) => {
    await write(source, 'base')
    send()
    // A second host wins the upstream race after the first host fetched its base.
    await vault.write(async () => {
      await write(source, 'second')
      await write(source, 'third')
      send()
      const winning = git(bare, 'rev-parse', 'HEAD')
      const fields = { key: { type: 'text' as const, value: 'stale' } }
      const attempt = batch
        ? access.importEntries(
            [
              { name: parseEntryName('also'), fields },
              { name, fields },
            ],
            'team',
          )
        : write(vault, 'stale')
      await expect(attempt).rejects.toMatchObject({ code: 'conflict' })
      expect(git(bare, 'rev-parse', 'HEAD')).toBe(winning)
    })
    await sync()
    expect(await vault.find(parseEntryName('also'))).toBeUndefined()
    expect((await access.get(name)).fields['key']).toEqual({ type: 'text', value: 'third' })
  },
)

it('retries disjoint writes against the new upstream tip', async () => {
  await vault.write(async () => {
    await write(source, 'peer', parseEntryName('other'))
    send()
    await write(vault, 'mine')
  })
  expect(head()).toBe(git(bare, 'rev-parse', 'HEAD'))
  expect((await access.list()).map((entry) => entry.name).sort()).toEqual([parseEntryName('other'), name])
})

it('checks ifRev against a peer that advanced exactly once', async () => {
  await write(source, 'first')
  send()
  await vault.write(async () => {
    const peer = await write(source, 'peer')
    send()
    expect(peer.envelope.rev).toBe(2)
    const tip = git(bare, 'rev-parse', 'HEAD')
    await expect(
      access.set({ name, tier: 'team', fields: { key: { type: 'text', value: 'later' } }, ifRev: 1 }),
    ).rejects.toMatchObject({ code: 'conflict' })
    expect(git(bare, 'rev-parse', 'HEAD')).toBe(tip)
  })
})

it('rejects a concurrent same-tier name claim even when the ciphertext filenames are disjoint', async () => {
  await vault.write(async () => {
    const peer = await write(source, 'peer')
    send()
    const tip = git(bare, 'rev-parse', 'HEAD')
    await expect(write(vault, 'mine')).rejects.toMatchObject({ code: 'conflict' })
    expect(git(bare, 'rev-parse', 'HEAD')).toBe(tip)
    expect(git(bare, 'ls-tree', '--name-only', 'HEAD:entries')).toBe(peer.envelope.id + '.json')
  })
})

it('refuses a rename when its destination was concurrently claimed in another readable tier', async () => {
  await new Admin(source).addTier('other')
  await write(source, 'original')
  send()
  const to = parseEntryName('destination')
  await vault.write(async () => {
    await source.put(
      { name: to, tier: 'other', fields: { key: { type: 'text', value: 'claimed' } } },
      signerOf(source.keys[0]!),
    )
    send()
    const claimed = git(bare, 'rev-parse', 'HEAD')
    await expect(access.move(name, to)).rejects.toMatchObject({ code: 'conflict' })
    expect(git(bare, 'rev-parse', 'HEAD')).toBe(claimed)
  })
  await sync()
  expect((await access.get(name)).fields['key']?.value).toBe('original')
  expect((await access.get(to)).tier).toBe('other')
})

it('refuses automatic OAuth refresh without calling the provider even when Git is reachable', async () => {
  let calls = 0
  const provider = Bun.serve({
    hostname: '127.0.0.1',
    port: 0,
    fetch: () => {
      calls++
      return Response.json({ access_token: 'replacement' })
    },
  })
  try {
    await vault.put(
      {
        name,
        tier: 'team',
        fields: {
          token: {
            type: 'oauth',
            value: {
              access_token: 'expired',
              refresh_token: 'original',
              expires_at: new Date(0).toISOString(),
              token_url: provider.url.href,
            },
          },
        },
      },
      signerOf(source.keys[0]!),
    )
    git(bare, 'config', 'receive.denyCurrentBranch', 'refuse')
    git(bare, 'config', 'core.bare', 'false')
    await sync()
    await expect(access.get(name)).rejects.toThrow("automatic refresh isn't available for remote vaults")
    expect(calls).toBe(0)
  } finally {
    await provider.stop(true)
  }
})

it('returns success after a confirmed push if checkout fails, then repairs without replay', async () => {
  const before = head()
  const lock = join(mirror.vault, '.git', 'index.lock')
  const note = spyOn(console, 'error').mockImplementation(() => {})
  try {
    await vault.write(async () => {
      await Bun.write(lock, '')
      expect((await write(vault, 'published')).envelope.rev).toBe(1)
    })
    expect(note).toHaveBeenCalledWith(
      expect.stringContaining('the write is committed, but local mirror refresh failed:'),
    )
    expect(head()).toBe(before)
  } finally {
    note.mockRestore()
    rmSync(lock, { force: true })
  }
  expect((await access.get(name)).fields['key']).toEqual({ type: 'text', value: 'published' })
  expect(git(bare, 'rev-list', '--count', before + '..HEAD')).toBe('1')
  expect(head()).toBe(git(bare, 'rev-parse', 'HEAD'))
})

it('preserves a confirmed result when removing its temporary candidate fails', async () => {
  const before = head()
  const note = spyOn(console, 'error').mockImplementation(() => {})
  const remove = fs.rmSync
  const fault = spyOn(fs, 'rmSync').mockImplementation((path, options) => {
    if (String(path).includes('candidate-') && git(bare, 'rev-parse', 'HEAD') !== before)
      throw Error('injected cleanup failure')
    remove(path, options)
  })
  try {
    expect((await write(vault, 'published')).envelope.rev).toBe(1)
    expect(note).toHaveBeenCalledWith(
      expect.stringContaining('the write is committed, but candidate cleanup failed: injected cleanup failure'),
    )
    expect(head()).toBe(git(bare, 'rev-parse', 'HEAD'))
  } finally {
    fault.mockRestore()
    note.mockRestore()
  }
})

it('reports a committed owner change as not reloaded when reset fails', async () => {
  const before = head()
  const lock = join(mirror.vault, '.git', 'index.lock')
  try {
    const result = await vault.write(async () => {
      await Bun.write(lock, '')
      return runAdminOp(vault, { op: 'tier.add', name: 'added' })
    })
    expect(result.reloaded).toBe(false)
    expect(head()).toBe(before)
    expect(vault.state.tiers['added']).toBeUndefined()
    expect(git(bare, 'show', 'HEAD:tiers.json')).toContain('"added"')
  } finally {
    rmSync(lock, { force: true })
  }
})

it('publishes a browser submission after the opening RPC budget has expired', async () => {
  const short = process.platform === 'win32' ? join(parse(tmpdir()).root, 'tmp') : '/tmp'
  mkdirSync(short, { recursive: true })
  const sockets = mkdtempSync(join(short, 'tvr-'))
  const host = { ...env, TYPEVAULT_RUN_DIR: sockets }
  const layout = requireLocal(localLayout(mirror.container, host), host)
  const daemon = await startDaemon({ layout, env: host, keys: source.keys, session: { ttlMs: 60_000 } })
  let elapsed = 0
  const now = performance.now.bind(performance)
  const clock = spyOn(performance, 'now').mockImplementation(() => now() + elapsed)
  try {
    const live = new LiveAccess(layout.agentSocket, readFileSync(layout.sessionFile, 'utf8').trim())
    const { url, id } = await live.call(
      '/v1/request',
      { name, tier: 'team', reason: 'supply a test value' },
      z.object({ url: z.string(), id: z.string() }),
    )
    elapsed = PUBLISH_BUDGET_MS + 1
    const at = new Date().toISOString()
    const fields = { key: { type: 'text' as const, value: 'submitted' } }
    const body = await seal(
      [vault.state.tiers['team']!.recipient, vault.state.owner.recipient],
      utf8(JSON.stringify({ v: 1, name, fields, tags: [], created: at, rotated: at })),
    )
    const before = head()
    const posted = await fetch(url, {
      method: 'POST',
      body: new Uint8Array(body),
      headers: { 'content-type': 'application/octet-stream' },
    })
    expect(await live.call('/v1/request/wait', { id }, z.object({ stored: z.string() }))).toEqual({ stored: name })
    expect(posted.status).toBe(204)
    expect((await live.get(name)).fields).toEqual(fields)
    expect(git(bare, 'rev-list', '--count', before + '..HEAD')).toBe('1')
  } finally {
    clock.mockRestore()
    await daemon.stop()
    rmSync(sockets, { recursive: true, force: true })
  }
})

it.each(['slow', 'expired', 'descendant', 'rewritten', 'audit'])(
  'handles the actual upstream outcome after delaying the live push reply: %s',
  async (outcome) => {
    const short = process.platform === 'win32' ? join(parse(tmpdir()).root, 'tmp') : '/tmp'
    mkdirSync(short, { recursive: true })
    const sockets = mkdtempSync(join(short, 'tvr-'))
    const host = { ...env, TYPEVAULT_RUN_DIR: sockets }
    const layout = requireLocal(localLayout(mirror.container, host), host)
    const serve = spyOn(Bun, 'serve')
    const daemon = await startDaemon({ layout, env: host, keys: source.keys, session: { ttlMs: 60_000 } })
    const agent = serve.mock.results[0]?.value as ReturnType<typeof Bun.serve>
    serve.mockRestore()
    const idle = spyOn(agent, 'timeout')
    const clientTimeout = spyOn(AbortSignal, 'timeout')
    const live = new LiveAccess(layout.agentSocket, readFileSync(layout.sessionFile, 'utf8').trim())
    const sent = Promise.withResolvers<void>(),
      release = Promise.withResolvers<void>()
    let elapsed = 0
    let unlockAudit: (() => void) | undefined
    let pushes = 0
    const remove = fs.rmSync
    const cleanup = spyOn(fs, 'rmSync').mockImplementation((path, options) => {
      if (outcome === 'expired' && pushes && String(path).includes('candidate-'))
        throw Error('injected cleanup failure')
      remove(path, options)
    })
    const note = spyOn(console, 'error').mockImplementation(() => {})
    const now = performance.now.bind(performance)
    const clock = spyOn(performance, 'now').mockImplementation(() => now() + elapsed)
    const append = audit.appendAudit
    const auditing = spyOn(audit, 'appendAudit').mockImplementation((...args) => {
      if (outcome === 'audit' && args[1].action === 'write') elapsed = 21_000
      return append(...args)
    })
    const spawn = Bun.spawn
    const holdPush = spyOn(Bun, 'spawn').mockImplementation((...args) => {
      const child = Reflect.apply(spawn, Bun, args)
      if (!Array.isArray(args[0]) || !args[0].includes('push')) return child
      pushes++
      return new Proxy(child, {
        get(target, key) {
          if (key === 'exited')
            return target.exited.then(async (code: number) => {
              sent.resolve()
              await release.promise
              return outcome === 'slow' || outcome === 'audit' ? code : 1
            })
          return Reflect.get(target, key, target)
        },
      })
    })
    try {
      const before = head()
      const update = live.set({ name, tier: 'team', fields: { key: { type: 'text', value: 'slow' } }, ifRev: 0 })
      // Hold the actual push's ACK while advancing the publish clock past Bun's default idle budget.
      await Promise.race([
        sent.promise,
        update.then(() => {
          throw Error('push not intercepted')
        }),
      ])
      const held = now()
      if (outcome === 'slow') {
        expect(
          idle.mock.calls.some(
            ([req, seconds]) => new URL(req.url).pathname === '/v1/set' && seconds * 1000 > PUBLISH_BUDGET_MS,
          ),
        ).toBe(true)
        expect(clientTimeout.mock.calls[0]?.[0]).toBeGreaterThan(PUBLISH_BUDGET_MS)
      }
      if (outcome === 'descendant') {
        git(source.layout.vault, 'fetch', bare, 'main')
        git(source.layout.vault, 'reset', '--hard', 'FETCH_HEAD')
        await write(source, 'disjoint', parseEntryName('other'))
        send()
      }
      if (outcome === 'rewritten') {
        // The push landed, its reply was lost, and another writer replaced its history.
        await write(source, 'replacement', parseEntryName('peer'))
        git(source.layout.vault, 'add', '.')
        git(source.layout.vault, 'commit', '-qm', 'rewrite upstream')
        git(source.layout.vault, 'push', '--force', bare, 'HEAD:main')
      }
      if (outcome === 'audit') {
        unlockAudit = holdLock(layout.auditLock)
        expect(unlockAudit).toBeDefined()
      }
      // Only the advance counts as publish time, not the harness's own Git work while the reply is held.
      elapsed = (outcome === 'expired' ? 21_000 : 12_000) - (now() - held)
      release.resolve()
      if (outcome === 'expired' || outcome === 'rewritten') {
        await expect(update).rejects.toThrow('remote push outcome unknown')
        if (outcome === 'expired')
          expect(note).toHaveBeenCalledWith('typevault: candidate cleanup failed: injected cleanup failure')
        expect(pushes).toBe(1)
        expect(head()).toBe(before)
      } else {
        expect((await update).rev).toBe(1)
        if (outcome === 'audit') {
          expect(note).toHaveBeenCalledWith(
            expect.stringMatching(/the write is committed, but audit append failed: .*lock/),
          )
          unlockAudit?.()
          unlockAudit = undefined
        }
        expect((await live.get(name)).fields['key']).toEqual({ type: 'text', value: 'slow' })
        if (outcome === 'descendant') {
          expect(head()).toBe(git(bare, 'rev-parse', 'HEAD'))
          expect(git(bare, 'rev-list', '--count', before + '..HEAD')).toBe('2')
          expect((await vault.find(parseEntryName('other')))?.payload.fields['key']).toEqual({
            type: 'text',
            value: 'disjoint',
          })
        }
      }
    } finally {
      release.resolve()
      cleanup.mockRestore()
      unlockAudit?.()
      idle.mockRestore()
      clientTimeout.mockRestore()
      note.mockRestore()
      auditing.mockRestore()
      holdPush.mockRestore()
      clock.mockRestore()
      await daemon.stop()
      rmSync(sockets, { recursive: true, force: true })
    }
  },
)

it('refuses a revision rollback but follows a new root with the same validated tree', async () => {
  await write(source, 'one')
  send()
  const old = git(bare, 'rev-parse', 'HEAD')
  await write(source, 'two')
  send()
  await sync()
  const current = head()
  git(bare, 'update-ref', 'refs/heads/main', old)
  await expect(sync()).rejects.toThrow('rolled-back revision')
  expect(head()).toBe(current)
  const rewritten = git(bare, 'commit-tree', `${current}^{tree}`, '-m', 'new root')
  git(bare, 'update-ref', 'refs/heads/main', rewritten)
  await sync()
  expect(head()).toBe(rewritten)
})

it('rejects a substituted owner before changing the checked-out owner or trust', async () => {
  const other = localLayout(join(dir, 'other'), env)
  const { identity } = await createIdentity('other', 'machine')
  await initLayout(other, founderOf(identity))
  const current = head()
  const trusted = readFileSync(mirror.trustFile, 'utf8')
  await Bun.write(source.layout.ownerFile, Bun.file(other.ownerFile))
  send()
  await expect(sync()).rejects.toThrow('pinned vault id')
  expect(head()).toBe(current)
  expect(readFileSync(mirror.trustFile, 'utf8')).toBe(trusted)
})

it('accepts a signed handover but will not move back to its ancestor', async () => {
  const admin = new Admin(source)
  const { identity } = await createIdentity('successor', 'machine')
  await admin.addMember('successor', { ...founderOf(identity).member, owner: true, tiers: [] })
  send()
  await sync()
  const previous = head()
  await admin.removeMember('member')
  send()
  await sync()
  expect(vaultIdOf(readOwner(mirror).signPublic)).not.toBe(mirror.remote?.vault)
  const rotated = head()
  git(bare, 'update-ref', 'refs/heads/main', previous)
  await expect(sync()).rejects.toThrow()
  expect(head()).toBe(rotated)
})

it('keeps the checked-out files and revision marks on a server-side push refusal', async () => {
  const prior = head()
  const marks = readFileSync(mirror.revisionsFile)
  git(bare, 'config', 'receive.denyCurrentBranch', 'refuse')
  git(bare, 'config', 'core.bare', 'false')
  await expect(write(vault, 'unpublished')).rejects.toThrow('remote push refused')
  expect(head()).toBe(prior)
  expect(await vault.find(name)).toBeUndefined()
  expect(readFileSync(mirror.revisionsFile)).toEqual(marks)
})

it('keeps sealed access within existing mirrored revisions and never publishes or fetches', async () => {
  await write(vault, 'bundled')
  const grant = await issueSealedGrant(vault, { tiers: ['team'], only: [], ttlMs: 60_000, label: 'test' })
  // Check the actual bytes given to the holder, not just the fields the SDK exposes.
  const [key, ciphertext] = grant.slice('tvg1:'.length).split('.')
  const wire = JSON.parse(fromUtf8(await unseal([fromUtf8(fromBase64Url(key!))], fromBase64Url(ciphertext!))))
  expect(Object.hasOwn(wire, 'write')).toBe(false)
  const sealed = new SealedAccess(await readSealedGrant(grant), mirror, { ...env, TYPEVAULT_GRANT: grant })
  renameSync(bare, bare + '.offline')
  expect((await sealed.get(name)).fields['key']).toEqual({ type: 'text', value: 'bundled' })
  await expect(sealed.remove(name)).rejects.toThrow('writes to a remote vault need a live grant')
  rmSync(mirror.vault, { recursive: true })
  expect(() => requireLocal(localLayout(mirror.container, env), env)).toThrow(
    'this remote vault has no local copy here',
  )
  expect(existsSync(mirror.vault)).toBe(false)
})

it('refuses unbound remote bundles and does not serve same-revision replacements', async () => {
  await write(source, 'base')
  send()
  const first = await write(vault, 'issued')
  const request = { tiers: ['team'], only: [], ttlMs: 60_000, label: 'bound' }
  const bundle = await readSealedGrant(await issueSealedGrant(vault, request))
  expect(() => new SealedAccess(bundle, undefined, env)).toThrow('this remote vault has no local copy here')
  expect(() => new SealedAccess(bundle, source.layout, env)).toThrow('this remote vault has no local copy here')
  const sealed = new SealedAccess(bundle, mirror, env)
  expect((await sealed.get(name)).fields['key']).toEqual({ type: 'text', value: 'issued' })
  const unbound = await readSealedGrant(await issueSealedGrant(source, request))
  expect(await new SealedAccess(unbound, undefined, env).get(name)).toHaveProperty('name', name)
  expect(() => new SealedAccess(unbound, mirror, env)).toThrow('lacks envelope signatures')
  expect(await new SealedAccess(unbound, source.layout, env).get(name)).toHaveProperty('name', name)
  const replacement = await write(source, 'replacement')
  expect([replacement.envelope.id, replacement.envelope.rev]).toEqual([first.envelope.id, first.envelope.rev])
  git(source.layout.vault, 'add', '.')
  git(source.layout.vault, 'commit', '-qm', 'replace')
  git(source.layout.vault, 'push', '--force', bare, 'HEAD:main')
  await sync()
  expect((await access.get(name)).fields['key']).toEqual({ type: 'text', value: 'replacement' })
  await expect(sealed.get(name)).rejects.toMatchObject({ code: 'not_found' })
  expect(await sealed.readValues()).toEqual([])
})

it('delivers the member-removal receipt when the remote session expires during its push', async () => {
  const { identity } = await createIdentity('departing', 'machine')
  await new Admin(source).addMember('departing', { ...founderOf(identity).member, owner: false, tiers: ['team'] })
  await write(source, 'rotate me')
  send()
  await sync()
  const short = process.platform === 'win32' ? join(parse(tmpdir()).root, 'tmp') : '/tmp'
  mkdirSync(short, { recursive: true })
  const sockets = mkdtempSync(join(short, 'tvr-'))
  const host = { ...env, TYPEVAULT_RUN_DIR: sockets }
  const layout = requireLocal(localLayout(mirror.container, host), host)
  const key = decodeSecretKey(memberKey)
  const daemon = await startDaemon({ layout, env: host, keys: [key], session: { ttlMs: 60_000 } })
  const live = new LiveAccess(layout.agentSocket, readFileSync(layout.sessionFile, 'utf8').trim())
  const pushing = Promise.withResolvers<void>(),
    release = Promise.withResolvers<void>(),
    draining = Promise.withResolvers<void>()
  const spawn = Bun.spawn
  const hold = spyOn(Bun, 'spawn').mockImplementation((...args) => {
    const child = Reflect.apply(spawn, Bun, args)
    if (!Array.isArray(args[0]) || !args[0].includes('push')) return child
    return new Proxy(child, {
      get(target, k) {
        if (k === 'exited')
          return target.exited.then(async (code: number) => {
            pushing.resolve()
            await release.promise
            return code
          })
        return Reflect.get(target, k, target)
      },
    })
  })
  let stopped: Promise<void> | undefined
  try {
    const { nonce } = await live.call('/v1/admin/challenge', {}, ChallengeSchema)
    const body = {
      change: randomToken(16),
      request: { op: 'member.rm', name: 'departing' },
      proof: { nonce, signature: sign(key.signSecret, ownerWindowMessage(nonce)) },
    }
    const result = ownerChange(
      {
        call: async (path, request, schema) => {
          if (path !== '/v1/admin/wait') return live.call(path, request, schema)
          await draining.promise
          const receipt = await live.call(path, { change: body.change, waitMs: 0 }, schema)
          release.resolve()
          return receipt
        },
      },
      layout,
      body,
    )
    await Promise.race([pushing.promise, result])
    setSystemTime(new Date(Date.now() + 60_001))
    stopped = daemon.stop() // The same stop invoked by session expiry.
    draining.resolve()
    expect(await result).toMatchObject({ removed: ['departing'], affected: [name], reloaded: true })
    await stopped
    expect(head()).toBe(git(bare, 'rev-parse', 'HEAD'))
  } finally {
    setSystemTime()
    release.resolve()
    draining.resolve()
    hold.mockRestore()
    await (stopped ?? daemon.stop())
    rmSync(sockets, { recursive: true, force: true })
  }
})

it('cancels an in-flight session tick before it installs a new remote tip', async () => {
  await write(source, 'periodic')
  send()
  const before = head()
  const started = Promise.withResolvers<AbortSignal>(),
    aborted = Promise.withResolvers<void>()
  let tick: (() => void) | undefined
  let cancelled = false
  const stop = periodicFetch(
    async (signal) => {
      started.resolve(signal)
      signal.addEventListener('abort', () => aborted.resolve(), { once: true })
      return fetchMirror(mirror, url, env, undefined, signal)
    },
    (callback) => {
      tick = callback
      return () => {
        cancelled = true
      }
    },
  )
  // Hold the real fetch before installation; release the writer lock only when stop signals cancellation.
  const writer = withLock(mirror.vault + '.sync.lock', 'exclusive', () => aborted.promise)
  tick?.()
  const signal = await started.promise
  await stop()
  await writer
  expect(signal.aborted).toBe(true)
  expect(cancelled).toBe(true)
  expect(head()).toBe(before)
  expect(head()).not.toBe(git(bare, 'rev-parse', 'HEAD'))
})
