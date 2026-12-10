import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { basename, dirname, join, sep } from 'node:path'

import { stageRemoteAnchor } from '../audit/log'
import { EnvelopeSchema, verifyEnvelope } from './entries'
import { TypeVaultError } from './errors'
import { atomicWrite, ensureDir } from './fsx'
import { refuseForeignDaemon } from './holder'
import { readJsonFile } from './json-file'
import { checkRemotePin, gitUrl, type Layout, vaultIdOf, vaultLayout } from './layout'
import { operationDeadline, withLock } from './lock'
import { readOwner } from './owner-trust'
import { postPublish, publication, PUBLISH_BUDGET_MS } from './publication'
import { RevisionMarks } from './revisions'
import { loadState } from './state'
import { commitTxn, type Txn } from './txn'

type Env = Readonly<Record<string, string | undefined>>
type Candidate = { readonly dir: string; readonly index: string }

export function withPublishBudget<T>(fn: () => T): T {
  return operationDeadline.getStore() === undefined
    ? operationDeadline.run(performance.now() + PUBLISH_BUDGET_MS, fn)
    : fn()
}

// The checkout receives only vault data. In particular no symlinks, gitlinks, attributes, config, hooks or
// case-insensitive aliases can affect either Git's checkout or a subsequent vault operation.
const dataPath =
  /^(?:(?:owner|tiers|members|signers|ceilings)\.json|audit-anchors\.jsonl|(?:entries|tiers|members|owner|audit-anchors)\/(?:[a-z0-9_-]+\/)*[a-z0-9_-]+(?:\.[a-z0-9_-]+)+)$/

function runner(layout: Layout, url: string, env: Env, timeout: number, signal?: AbortSignal) {
  if (env['TYPEVAULT_GRANT']) throw new TypeVaultError('denied', 'remote sync needs a host session')
  const transport = gitUrl(url, env)
  const protocol = new URL(transport).protocol.slice(0, -1)
  const host = Object.fromEntries(
    Object.entries({ ...process.env, ...env }).filter(([key]) => !/^(GIT_|TYPEVAULT_|BUN_|NODE_OPTIONS$)/i.test(key)),
  )
  return async (args: string[], candidate?: Candidate, allowFailure = false, input?: string) => {
    signal?.throwIfAborted()
    const cwd = candidate?.dir ?? layout.vault
    const setup = [
      '-c',
      `core.hooksPath=${join(layout.vault, '.git', 'typevault-disabled-hooks')}`,
      '-c',
      'core.fsmonitor=false',
      '-c',
      'core.autocrlf=false',
      '-c',
      'core.eol=lf',
      '-c',
      'fetch.recurseSubmodules=false',
      '-c',
      'submodule.recurse=false',
      '-c',
      'maintenance.auto=false',
      '-c',
      'credential.interactive=false',
      '-c',
      'commit.gpgSign=false',
    ]
    const remaining = Math.ceil((operationDeadline.getStore() ?? Infinity) - performance.now())
    if (remaining <= 0) throw new TypeVaultError('unavailable', 'remote publish deadline exceeded')
    const p = Bun.spawn(
      [
        'git',
        ...setup,
        ...(candidate ? [`--git-dir=${join(layout.vault, '.git')}`, `--work-tree=${cwd}`] : []),
        ...args,
      ],
      {
        cwd,
        env: {
          ...host,
          LC_ALL: 'C',
          GIT_ALLOW_PROTOCOL: protocol,
          GIT_TERMINAL_PROMPT: '0',
          GIT_CEILING_DIRECTORIES: layout.vault,
          ...(candidate ? { GIT_INDEX_FILE: candidate.index } : {}),
        },
        stdin: input === undefined ? 'ignore' : Buffer.from(input),
        stdout: 'pipe',
        stderr: 'ignore',
        timeout: Math.min(timeout, remaining),
        killSignal: 'SIGKILL',
        ...(signal ? { signal } : {}),
      },
    )
    const [code, text] = await Promise.all([p.exited, new Response(p.stdout).text()])
    if (code !== 0 && !allowFailure)
      throw new TypeVaultError(
        'unavailable',
        `remote git ${args[0]} failed; check network access and host git credentials`,
      )
    return { code, text: text.trimEnd() }
  }
}
type Git = ReturnType<typeof runner>

async function safeTree(git: Git, tree: string) {
  for (const record of (await git(['ls-tree', '-rz', tree])).text.split('\0').filter(Boolean)) {
    const [header, path] = record.split('\t')
    if (
      !header?.startsWith('100644 blob ') ||
      !path ||
      record.includes('\t', record.indexOf('\t') + 1) ||
      !dataPath.test(path) ||
      path.split('/').some((part) => /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/.test(part))
    )
      throw new TypeVaultError('tampered', `not a regular vault data file: ${JSON.stringify(path)}`)
  }
}

function validate(layout: Layout, env: Env, pin?: string) {
  const owner = readOwner(layout)
  if (pin !== undefined) checkRemotePin(owner, pin)
  const state = loadState(layout, env)
  const marks = new RevisionMarks(layout.revisionsFile)
  for (const name of existsSync(layout.entries) ? readdirSync(layout.entries) : []) {
    const entry = readJsonFile(join(layout.entries, name), EnvelopeSchema)
    const problem = verifyEnvelope(entry, state)
    if (name !== entry.id + '.json' || problem || !marks.accept(entry.id, entry.rev))
      throw new TypeVaultError(
        'tampered',
        `refusing remote entry ${name}: ${problem ?? 'invalid id or rolled-back revision'}`,
      )
  }
  marks.save()
  return state
}

// Validate in disposable state seeded from the real high-water marks. A bad *last* entry must not allow the
// preceding manifests or entries to advance the real trust pin or marks.
async function inspect<T>(
  layout: Layout,
  git: Git,
  tip: string,
  env: Env,
  pin: string | undefined,
  fn: (stage: Layout, candidate: Candidate) => Promise<T>,
): Promise<T> {
  await safeTree(git, tip)
  const dir = mkdtempSync(join(layout.vault, '.git', 'candidate-'))
  try {
    const candidate = { dir: join(dir, 'tree'), index: join(dir, 'index') }
    ensureDir(candidate.dir)
    const stage = vaultLayout(
      layout.scope,
      candidate.dir,
      { ...env, TYPEVAULT_STATE_DIR: join(dir, 'state') },
      layout.name,
    )
    ensureDir(stage.run)
    for (const [from, to] of [
      [layout.trustFile, stage.trustFile],
      [layout.revisionsFile, stage.revisionsFile],
    ] as const)
      if (existsSync(from)) copyFileSync(from, to)
    await git(['read-tree', '--reset', '-u', tip], candidate)
    validate(stage, env, pin)
    return await fn(stage, candidate)
  } finally {
    await postPublish('candidate cleanup', () => rmSync(dir, { recursive: true, force: true }), 'cleanup')
  }
}

async function install(layout: Layout, git: Git, tip: string, stage: Layout, signal?: AbortSignal) {
  await withLock(layout.lockFile, 'exclusive', async () => {
    // Cancellation wins until installation begins; don't interrupt a validated reset halfway through.
    signal?.throwIfAborted()
    await git(['reset', '--hard', tip])
    // Carry the checks already made over with their exact result. A certificate expiring during reset must
    // not turn an accepted candidate into a refused fetch after the checkout has moved.
    atomicWrite(layout.trustFile, readFileSync(stage.trustFile), 0o600)
    atomicWrite(layout.revisionsFile, readFileSync(stage.revisionsFile), 0o600)
    atomicWrite(join(layout.vault, '.git', 'typevault-sync'), new Date().toISOString())
  })
}

export function lastSync(layout: Layout): string {
  const path = join(layout.vault, '.git', 'typevault-sync')
  return existsSync(path) ? readFileSync(path, 'utf8') : '-'
}

async function fetched(git: Git, ref: string) {
  await git(['fetch', '--no-tags', '--no-recurse-submodules', 'origin', ref])
  return (await git(['rev-parse', '--verify', 'FETCH_HEAD^{commit}'])).text
}

export async function fetchMirror(
  layout: Layout,
  url: string,
  env: Env,
  timeout = 15_000,
  signal?: AbortSignal,
): Promise<string> {
  refuseForeignDaemon(layout, env)
  return withLock(layout.vault + '.sync.lock', 'exclusive', async () => {
    signal?.throwIfAborted()
    const git = runner(layout, url, env, timeout, signal)
    ensureDir(layout.vault, 0o700)
    const first = !existsSync(join(layout.vault, '.git'))
    try {
      if (first) {
        await git([
          'clone',
          '--config',
          'core.autocrlf=false',
          '--no-checkout',
          '--no-tags',
          '--single-branch',
          '--no-local',
          '--template=',
          '--',
          gitUrl(url, env),
          '.',
        ])
      }
      const ref = await branch(git)
      const tip = await fetched(git, ref)
      return await inspect(layout, git, tip, env, layout.remote?.vault, async (stage) => {
        const id = vaultIdOf(readOwner(stage).signPublic)
        await install(layout, signal ? runner(layout, url, env, timeout) : git, tip, stage, signal)
        return id
      })
    } catch (error) {
      if (first)
        await postPublish('clone cleanup', () => rmSync(layout.vault, { recursive: true, force: true }), 'cleanup')
      throw error
    }
  })
}

async function branch(git: Git) {
  const name = (await git(['symbolic-ref', 'HEAD'])).text
  if (!name.startsWith('refs/heads/')) throw new TypeVaultError('invalid', 'remote HEAD must name a branch')
  return name
}

export async function beforeWrite(layout: Layout, env: Env) {
  if (layout.remote) await fetchMirror(layout, layout.remote.url, env)
}

export function writeSnapshot<T>(layout: Layout, env: Env, fn: () => Promise<T>): Promise<T> {
  if (!layout.remote) return withLock(layout.lockFile, 'exclusive', fn)
  if (publication.getStore()?.vault === layout.vault) return fn()
  return withPublishBudget(() =>
    publication.run({ vault: layout.vault, confirmed: false }, () =>
      withLock(layout.vault + '.sync.lock', 'exclusive', async () => {
        await beforeWrite(layout, env)
        return fn()
      }),
    ),
  )
}

/** Caller holds the vault writer lock from fetch through drafting and publish. Only the disposable index/tree
 * sees the draft until the remote acknowledges a push against the exact base. False means committed but not installed. */
export async function publish(
  layout: Layout,
  txn: Txn,
  env: Env,
  recheck?: (stage: Layout, changed: ReadonlySet<string>) => Promise<void>,
): Promise<boolean> {
  if (!layout.remote) {
    commitTxn(layout, txn)
    const removed = [...txn.removes].filter((path) => dirname(path) === 'entries')
    if (removed.length) {
      const marks = new RevisionMarks(layout.revisionsFile)
      for (const path of removed) marks.tombstone(basename(path, '.json'))
      marks.save()
    }
    return true
  }
  const write = publication.getStore()
  if (!write || write.vault !== layout.vault)
    throw new TypeVaultError('invalid', 'remote publish requires the writer lock')
  write.confirmed = false
  if (txn.isEmpty) return true
  await stageRemoteAnchor(layout, txn)
  const { url, vault: pin } = layout.remote
  const git = runner(layout, url, env, 15_000)
  const ref = await branch(git)
  const base = (await git(['rev-parse', 'HEAD'])).text
  let tip = base
  for (let attempt = 0; attempt < 3; attempt++) {
    const next = await inspect(layout, git, tip, env, pin, async (stage, candidate) => {
      const changes = new Set(
        (await git(['diff', '--name-only', '--no-renames', '-z', base, tip])).text.split('\0').filter(Boolean),
      )
      if ([...changes].some((path) => !path.startsWith('entries/') && !path.startsWith('audit-anchors/')))
        throw new TypeVaultError('conflict', 'remote manifests changed; retry with the current vault state')
      if (tip !== base) await recheck?.(stage, changes)
      for (const rel of txn.removes) {
        const path = rel.split(sep).join('/')
        if ([...changes].some((p) => p === path || p.startsWith(path + '/')))
          throw new TypeVaultError('conflict', 'remote delete conflict')
        rmSync(join(stage.vault, rel), { recursive: true, force: true })
      }
      for (const [rel, data] of txn.puts) {
        const path = rel.split(sep).join('/')
        const target = join(stage.vault, rel)
        if (changes.has(path)) {
          if (!path.startsWith('entries/') || !existsSync(target))
            throw new TypeVaultError('conflict', 'remote file conflict')
          const incoming = readJsonFile(target, EnvelopeSchema)
          const ours = EnvelopeSchema.parse(JSON.parse(new TextDecoder().decode(data)))
          if (verifyEnvelope(ours, loadState(stage, env)))
            throw new TypeVaultError('tampered', 'local entry signature does not verify')
          if (incoming.rev > ours.rev || (incoming.rev === ours.rev && incoming.at > ours.at))
            throw new TypeVaultError('conflict', 'a newer remote entry would replace this write; nothing was published')
        }
        atomicWrite(target, data)
      }
      validate(stage, env, pin)
      // Keep unchanged blobs from the fetched index. A host clean filter must not rewrite validated draft bytes.
      if (txn.removes.size) {
        const paths = [...txn.removes].map((rel) => rel.split(sep).join('/'))
        await git(
          [
            '--literal-pathspecs',
            'rm',
            '--cached',
            '-rf',
            '--ignore-unmatch',
            '--pathspec-from-file=-',
            '--pathspec-file-nul',
          ],
          candidate,
          false,
          paths.join('\0') + '\0',
        )
      }
      if (txn.puts.size) {
        const paths = [...txn.puts.keys()].map((rel) => rel.split(sep).join('/'))
        const blobs = await git(
          ['hash-object', '--no-filters', '-w', '--stdin-paths'],
          candidate,
          false,
          paths.map((path) => JSON.stringify(path)).join('\n') + '\n',
        )
        const ids = blobs.text.split('\n')
        await git(
          ['update-index', '-z', '--index-info'],
          candidate,
          false,
          paths.map((path, i) => `100644 ${ids[i]}\t${path}\0`).join(''),
        )
      }
      const tree = (await git(['write-tree'], candidate)).text
      await safeTree(git, tree)
      const diff = (await git(['diff-tree', '-r', '-z', '--no-renames', '--name-status', tip, tree])).text
      const message = commitMessage(diff.split('\0').filter(Boolean))
      const identity = []
      for (const [key, value] of [
        ['user.name', 'TypeVault'],
        ['user.email', 'typevault@localhost'],
      ] as const)
        if ((await git(['config', '--get', key], undefined, true)).code !== 0) identity.push('-c', `${key}=${value}`)
      const commit = (await git([...identity, 'commit-tree', tree, '-p', tip, '-m', message], candidate)).text
      const pushed = await git(
        ['push', '--porcelain', '--no-follow-tags', `--force-with-lease=${ref}:${tip}`, 'origin', `${commit}:${ref}`],
        undefined,
        true,
      )
      let published = commit
      if (pushed.code !== 0) {
        // Only the ref's explicit stale-lease rejection proves this push never landed.
        const status = pushed.text
          .split('\n')
          .find((line) => line.startsWith(`!\t${commit}:${ref}\t`))
          ?.split('\t')[2]
        if (status === '[rejected] (stale info)') return fetched(git, ref)
        if (status?.startsWith('[remote rejected]') || status?.startsWith('[rejected]'))
          throw new TypeVaultError('unavailable', 'remote push refused; no local change was applied')
        try {
          published = await fetched(git, ref)
          if (published !== commit) {
            const { code } = await git(['merge-base', '--is-ancestor', commit, published], undefined, true)
            if (code !== 0) throw new Error('remote tip does not confirm publication')
          }
        } catch (cause) {
          throw new TypeVaultError(
            'unavailable',
            'remote push outcome unknown; mirror unchanged; check before retrying',
            { cause },
          )
        }
      }
      write.confirmed = true
      return postPublish('local mirror refresh', async () => {
        // Ancestry confirms our publication, not the trustworthiness of a subsequent writer's tree.
        if (published !== commit) {
          await safeTree(git, published)
          await git(['read-tree', '--reset', '-u', published], candidate)
          validate(stage, env, pin)
        }
        await install(layout, git, published, stage)
      })
    })
    if (typeof next === 'boolean') return next
    tip = next
  }
  throw new TypeVaultError('conflict', 'remote kept changing; retry the write')
}

/** Says what a publish changed using only what the commit's tree diff already shows: opaque entry ids are
 * counted, never named. Audit anchors ride along with most publishes, so they are named only when alone.
 * `diff` is `git diff-tree --name-status -z` output split into status/path pairs. */
function commitMessage(diff: readonly string[]): string {
  const counts = { A: 0, M: 0, D: 0 }
  const areas = new Set<string>()
  for (let i = 0; i + 1 < diff.length; i += 2) {
    const [status, path] = [diff[i] as keyof typeof counts, diff[i + 1]!]
    if (dirname(path) === 'entries') counts[status]++
    else areas.add(path.split('/')[0]!.replace(/\.jsonl?$/, ''))
  }
  const entries = (verb: string, n: number) => (n ? [`${verb} ${n} ${n === 1 ? 'entry' : 'entries'}`] : [])
  const data = [...areas].filter((area) => area !== 'audit-anchors').sort()
  const parts = [
    ...entries('add', counts.A),
    ...entries('update', counts.M),
    ...entries('remove', counts.D),
    ...(data.length ? [`update ${data.join(', ')}`] : []),
  ]
  if (!parts.length && areas.size) parts.push('update audit anchors')
  return `vault: ${parts.join('; ') || 'no data changes'}`
}
