import { expect, it } from 'bun:test'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'

import { generateSecretKey, publicKeyOf } from '../../core/crypto'
import { globalLayout, localLayout, vaultLayout, type Layout } from '../../core/layout'
import { ownerDoc } from '../../core/owner-trust'
import { PACKAGE_VERSION } from '../../core/version'
import { servingPid, servingVersion } from '../../daemon/client'
import { GrantStore } from '../../daemon/grants'
import { ensureDaemon } from '../../daemon/spawn'
import { base, cli, otherReleaseDaemon, owner, PASSWORD, project, succeeds } from './admin.harness'

it.each([
  [
    'does not narrow from separate child arguments',
    ['--only', 'typevault://stripe'],
    ['run', '--only', 'typevault://openai'],
    '1,0',
  ],
  ['does not widen from an equals child argument', ['--only=typevault://stripe'], ['run'], '0,0'],
])('%s', async (_, childArgs, runArgs, expected) => {
  succeeds(await cli(['unlock', '--vault-password-stdin'], owner, `${PASSWORD}\n`))
  succeeds(await cli(['set', 'typevault://openai', '--preset', 'api_key', '--stdin'], owner, 'sk-test-1'))
  succeeds(await cli(['set', 'typevault://stripe', '--preset', 'api_key', '--stdin'], owner, 'sk-test-2'))
  const child = join(base, 'only-child.ts')
  writeFileSync(
    child,
    "console.log([process.env.OPENAI === undefined ? 0 : 1, process.env.STRIPE === undefined ? 0 : 1].join(','))",
  )

  const result = succeeds(await cli([...runArgs, '--', process.execPath, child, ...childArgs], owner))

  expect(result.stdout).toBe(`${expected}\n`)
})

it('returns the shell status for a missing command without a stack', async () => {
  succeeds(await cli(['unlock', '--vault-password-stdin'], owner, `${PASSWORD}\n`))
  const result = await cli(['run', '--', 'definitely-not-a-command'], owner)
  expect(result.code).toBe(127)
  expect(result.stderr.trim().split('\n')).toHaveLength(1)
})

it.skipIf(process.platform === 'win32')(
  'returns the shell status for a not executable command without a stack',
  async () => {
    succeeds(await cli(['unlock', '--vault-password-stdin'], owner, `${PASSWORD}\n`))
    const executable = join(base, 'not-executable')
    writeFileSync(executable, '#!/bin/sh\nexit 0\n', { mode: 0o600 })
    const result = await cli(['run', '--', executable], owner)
    expect(result.code).toBe(126)
    expect(result.stderr.trim().split('\n')).toHaveLength(1)
  },
)

it.each([
  [
    'the sealed copy',
    (vault: string, outside: string) => {
      rmSync(join(vault, 'members', 'alice.key'))
      symlinkSync(outside, join(vault, 'members', 'alice.key'))
    },
  ],
  [
    'its directory',
    (vault: string, outside: string) => {
      const dir = join(base, 'elsewhere')
      mkdirSync(dir)
      symlinkSync(outside, join(dir, 'alice.key'))
      rmSync(join(vault, 'members'), { recursive: true })
      symlinkSync(dir, join(vault, 'members'))
    },
  ],
])('refuses to unlock through a symlinked %s, leaving the target untouched', async (_, plant) => {
  // given the committed sealed copy redirected to a file outside the vault, and a password change to sync
  const outside = join(base, 'outside.txt')
  writeFileSync(outside, 'keep me')
  succeeds(await cli(['passwd', '--vault-password-stdin'], owner, `${PASSWORD}\nnew password\n`))
  const vault = localLayout(join(project, '.typevault'), owner).vault
  plant(vault, outside)

  // when the owner unlocks
  const run = await cli(['unlock', '--vault-password-stdin'], owner, 'new password\n')

  // then it is refused and the outside file keeps its content
  expect({ code: run.code, refused: run.stderr.includes('is a symlink') }).toEqual({ code: 1, refused: true })
  expect(readFileSync(outside, 'utf8')).toBe('keep me')
})

/** Adds a machine member, `ci`, and a ceiling its daemon can serve. Returns its key. */
async function addMachineMember(): Promise<string> {
  const machine = { PATH: owner['PATH'] ?? '', XDG_CONFIG_HOME: join(base, 'ci') }
  const joined = succeeds(await cli(['join', '--machine', '--name', 'ci'], machine))
  const publicKey = joined.stdout.split(' ').find((word) => word.startsWith('tvp1:')) ?? ''
  succeeds(
    await cli(
      ['member', 'add', 'ci', publicKey, '--tier', 'default', '--vault-password-stdin'],
      owner,
      `${PASSWORD}\n`,
    ),
  )
  succeeds(await cli(['ceiling', 'set', 'bot', 'default'], owner))
  // The owner's first command unlocked a session; the tests start from a checkout no daemon serves.
  succeeds(await cli(['lock'], owner))
  return JSON.parse(readFileSync(join(base, 'ci', 'typevault', 'identity.json'), 'utf8')).key
}

it('replaces a machine daemon from another release with this one', async () => {
  // given a machine member, and a daemon from another release serving this checkout
  const key = await addMachineMember()
  const layout = localLayout(join(project, '.typevault'), owner)
  const other = await otherReleaseDaemon(layout)
  writeFileSync(layout.grantsFile, 'old grants', { mode: 0o600 })

  // when the machine member uses the vault
  succeeds(await cli(['daemon', 'start'], { ...owner, TYPEVAULT_KEY: key }))

  // then that daemon stopped, and this release's serves instead
  expect(await other.exited).toBe(0)
  expect(await servingVersion(layout.agentSocket)).toBe(PACKAGE_VERSION)
  expect(JSON.parse(readFileSync(layout.grantsFile, 'utf8'))).toEqual([])
}, 30_000)

it('restarts a machine daemon as a new process', async () => {
  // given a machine member's daemon serving this checkout
  const key = await addMachineMember()
  const machine = { ...owner, TYPEVAULT_KEY: key }
  const layout = localLayout(join(project, '.typevault'), owner)
  succeeds(await cli(['daemon', 'start'], machine))
  const before = await servingPid(layout.agentSocket)

  // when it is restarted
  succeeds(await cli(['daemon', 'restart'], machine))

  // then another process of this release serves instead
  const after = await servingPid(layout.agentSocket)
  expect({ running: after !== undefined, replaced: after !== before }).toEqual({ running: true, replaced: true })
  expect(await servingVersion(layout.agentSocket)).toBe(PACKAGE_VERSION)
}, 30_000)

it('restarts over a session token left by a killed daemon', async () => {
  // given a machine member, and an unlocked session whose daemon was killed before its cleanup
  const key = await addMachineMember()
  succeeds(await cli(['unlock', '--vault-password-stdin'], owner, `${PASSWORD}\n`))
  const layout = localLayout(join(project, '.typevault'), owner)
  const pid = Number(readFileSync(join(layout.run, 'daemon.pid'), 'utf8'))
  process.kill(pid, 'SIGKILL')
  while (isProcessRunning(pid)) await Bun.sleep(10)

  // when the machine member restarts the daemon
  succeeds(await cli(['daemon', 'restart'], { ...owner, TYPEVAULT_KEY: key }))

  // then this release serves, and the stale token is gone
  expect(await servingVersion(layout.agentSocket)).toBe(PACKAGE_VERSION)
  expect(existsSync(layout.sessionFile)).toBe(false)
}, 30_000)

function isProcessRunning(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

it('refuses to restart an unlocked session, and leaves it running', async () => {
  // given an unlocked session
  succeeds(await cli(['unlock', '--vault-password-stdin'], owner, `${PASSWORD}\n`))
  const layout = localLayout(join(project, '.typevault'), owner)
  const before = await servingPid(layout.agentSocket)

  // when the owner restarts the daemon
  const run = await cli(['daemon', 'restart'], owner)

  // then they are told how to replace it, and the session keeps serving
  expect({ code: run.code, stderr: run.stderr }).toEqual({
    code: 1,
    stderr:
      'typevault: this daemon holds an unlocked session, which a restart would end: ' +
      'run `typevault lock`, then `typevault unlock`\n',
  })
  expect(await servingPid(layout.agentSocket)).toBe(before)
}, 30_000)

async function addLinkedWorktree(): Promise<string> {
  const git = (args: readonly string[]) =>
    Bun.$`git -c user.name=Test -c user.email=test@example.com -c commit.gpgsign=false ${args}`.cwd(project).quiet()
  const worktree = join(base, 'wt')
  await git(['init', '-q'])
  await git(['add', '-f', '.typevault'])
  await git(['commit', '-qm', 'vault'])
  await git(['worktree', 'add', '-q', '--detach', worktree])
  return worktree
}

it.each([
  ['read', ['ls'], undefined],
  ['restart', ['daemon', 'restart'], undefined],
  ['read with a socket directory override', ['ls'], 'TYPEVAULT_RUN_DIR'],
  ['read with a state directory override', ['ls'], 'TYPEVAULT_STATE_DIR'],
] as const)(
  '%s locks a session from another release and clears grants across worktrees',
  async (_, args, override) => {
    // given a session daemon from another release and grants here and in a linked worktree
    const worktree = await addLinkedWorktree()
    const env = override === undefined ? owner : { ...owner, [override]: join(base, 'override') }
    const layout = localLayout(join(project, '.typevault'), env)
    const sibling = localLayout(join(worktree, '.typevault'), owner)
    const other = await otherReleaseDaemon(layout)
    mkdirSync(sibling.run, { recursive: true })
    for (const target of [layout, sibling]) {
      writeFileSync(target.sessionFile, 'old session', { mode: 0o600 })
      writeFileSync(target.grantsFile, 'old grants', { mode: 0o600 })
    }

    // when the owner reads or explicitly restarts
    const run = await cli(args, env)

    // then the old daemon stops, both worktrees lose their sessions and grants, and the owner must unlock
    expect({ code: run.code, stderr: run.stderr }).toEqual({
      code: 1,
      stderr:
        `typevault: typevault was upgraded (0.0.0-other -> ${PACKAGE_VERSION}): ` +
        'the vault was locked; run `typevault unlock`\n',
    })
    expect(await other.exited).toBe(0)
    for (const target of [layout, sibling]) {
      expect(existsSync(target.sessionFile)).toBe(false)
      expect(existsSync(target.grantsFile)).toBe(false)
    }
  },
  30_000,
)

it('reports locked when the old daemon has no version or session', async () => {
  const layout = localLayout(join(project, '.typevault'), owner)
  const other = await otherReleaseDaemon(layout, null)
  writeFileSync(layout.grantsFile, 'old grants', { mode: 0o600 })

  await expect(ensureDaemon(layout, owner)).rejects.toMatchObject({
    code: 'locked',
    message: 'typevault was upgraded from an older release: the vault was locked; run `typevault unlock`',
  })
  expect(await other.exited).toBe(0)
  expect(existsSync(layout.grantsFile)).toBe(false)
})

const passwordCli = join(import.meta.dir, 'password-cli.harness.ts')

function issueSavedGrant(layout: Layout): string {
  return new GrantStore(layout.grantsFile).issue({
    tiers: ['default'],
    only: [],
    ttlMs: 60_000,
    label: 'test grant',
    ceiling: 'default',
  }).token
}

it.each(['unlock', 'ls'])(
  '%s unlocks in one command after locking an old session',
  async (command) => {
    const layout = localLayout(join(project, '.typevault'), owner)
    const other = await otherReleaseDaemon(layout)
    const token = issueSavedGrant(layout)
    writeFileSync(layout.sessionFile, token, { mode: 0o600 })

    const run = succeeds(await cli([command, '--vault-password-stdin'], owner, `${PASSWORD}\n`, passwordCli))

    expect(run.stderr).toContain(`typevault was upgraded (0.0.0-other -> ${PACKAGE_VERSION})`)
    expect(run.stderr).toContain('live grants were revoked')
    expect(await other.exited).toBe(0)
    expect(await servingVersion(layout.agentSocket)).toBe(PACKAGE_VERSION)
    expect((await cli(['ls'], { ...owner, TYPEVAULT_GRANT: token })).stderr).toContain('unknown grant')
    succeeds(await cli(['ls'], owner))
  },
  30_000,
)

it('does not list through an old global session for a project lookup hint', async () => {
  const layout = globalLayout({ ...owner, HOME: base })
  await otherReleaseDaemon(layout)
  writeFileSync(layout.sessionFile, issueSavedGrant(layout), { mode: 0o600 })

  const miss = await cli(['get', 'missing', '--vault-password-stdin'], { ...owner, HOME: base }, `${PASSWORD}\n`)
  expect(miss.code).toBe(1)
  expect(miss.stderr).toContain('no entry')
  expect(miss.stderr).not.toContain('global vault')
  expect(existsSync(join(layout.sockets, 'requests'))).toBe(false)
})

it.each(['TYPEVAULT_RUN_DIR', 'TYPEVAULT_STATE_DIR'])(
  'unlocks locally with password stdin when %s is set and a sibling is unlocked',
  async (override) => {
    const worktree = await addLinkedWorktree()
    const env = { ...owner, [override]: join(base, 'selected') }
    const target = localLayout(join(project, '.typevault'), env)
    try {
      succeeds(await cli(['unlock', '--vault-password-stdin'], owner, `${PASSWORD}\n`, passwordCli, worktree))
      succeeds(await cli(['ls', '--vault-password-stdin'], env, `${PASSWORD}\n`, passwordCli))

      expect(await servingVersion(target.agentSocket)).toBe(PACKAGE_VERSION)
      // A local unlock does not depend on the sibling that was already unlocked.
      succeeds(await cli(['daemon', 'stop'], owner, '', passwordCli, worktree))
      succeeds(await cli(['ls'], env))
    } finally {
      await cli(['lock'], env)
    }
  },
  30_000,
)

it.each([
  ['without a password prompt', false, undefined],
  ['with password stdin', true, undefined],
  ['with a selected state directory override', false, 'TYPEVAULT_STATE_DIR'],
  ['with password stdin and a selected socket directory override', true, 'TYPEVAULT_RUN_DIR'],
] as const)(
  'locks an old source worktree before attachment %s',
  async (_, canAsk, override) => {
    const worktree = await addLinkedWorktree()
    const source = localLayout(join(worktree, '.typevault'), owner)
    const env = override === undefined ? owner : { ...owner, [override]: join(base, 'selected') }
    const target = localLayout(join(project, '.typevault'), env)
    const other = await otherReleaseDaemon(source)
    const token = issueSavedGrant(source)
    writeFileSync(source.sessionFile, token, { mode: 0o600 })
    mkdirSync(target.run, { recursive: true })
    issueSavedGrant(target)

    try {
      const run = canAsk
        ? await cli(['ls', '--vault-password-stdin'], env, `${PASSWORD}\n`, passwordCli)
        : await cli(['ls'], env)

      expect(run.code).toBe(canAsk ? 0 : 1)
      expect(run.stderr).toContain(`typevault was upgraded (0.0.0-other -> ${PACKAGE_VERSION})`)
      expect(run.stderr).toContain(canAsk ? 'live grants were revoked' : 'run `typevault unlock`')
      expect(await other.exited).toBe(0)
      expect(existsSync(join(source.sockets, 'requests'))).toBe(false)
      expect(existsSync(source.grantsFile)).toBe(false)
      expect(existsSync(source.sessionFile)).toBe(false)
      expect(await servingVersion(target.agentSocket)).toBe(canAsk ? PACKAGE_VERSION : undefined)
      if (!canAsk) expect(existsSync(target.grantsFile)).toBe(false)
    } finally {
      if (override !== undefined) await cli(['lock'], env)
    }
  },
  30_000,
)

it('locks a current-release sibling and revokes its grants when upgrading this worktree', async () => {
  const worktree = await addLinkedWorktree()
  const layout = localLayout(join(project, '.typevault'), owner)
  const sibling = localLayout(join(worktree, '.typevault'), owner)
  succeeds(await cli(['unlock', '--vault-password-stdin'], owner, `${PASSWORD}\n`, passwordCli, worktree))
  expect(await servingVersion(sibling.agentSocket)).toBe(PACKAGE_VERSION)
  const token = readFileSync(sibling.sessionFile, 'utf8').trim()
  succeeds(await cli(['ls'], { ...owner, TYPEVAULT_GRANT: token }, '', passwordCli, worktree))
  const old = await otherReleaseDaemon(layout)

  expect((await cli(['ls', '--json'], { ...owner, TYPEVAULT_GRANT: token })).stderr).toContain('the vault was locked')

  expect(await old.exited).toBe(0)
  expect(await servingVersion(sibling.agentSocket)).toBeUndefined()
  expect(existsSync(sibling.sessionFile)).toBe(false)
  expect(existsSync(sibling.grantsFile)).toBe(false)
}, 30_000)

it('leaves a different vault’s worktree session usable when upgrading this vault', async () => {
  const worktree = await addLinkedWorktree()
  const layout = localLayout(join(project, '.typevault'), owner)
  const sibling = localLayout(join(worktree, '.typevault'), owner)
  rmSync(sibling.vault, { recursive: true })
  succeeds(await cli(['init', '--vault-password-stdin'], owner, `${PASSWORD}\n`, passwordCli, worktree))
  succeeds(await cli(['unlock', '--vault-password-stdin'], owner, `${PASSWORD}\n`, passwordCli, worktree))
  const pid = await servingPid(sibling.agentSocket)
  const token = readFileSync(sibling.sessionFile, 'utf8').trim()
  const old = await otherReleaseDaemon(layout)

  expect((await cli(['ls'], owner)).stderr).toContain('the vault was locked')

  expect(await old.exited).toBe(0)
  expect(await servingPid(sibling.agentSocket)).toBe(pid)
  succeeds(await cli(['ls'], { ...owner, TYPEVAULT_GRANT: token }, '', passwordCli, worktree))
}, 30_000)

it('leaves a different-owner worktree’s old session and grants untouched on read', async () => {
  const worktree = await addLinkedWorktree()
  const source = localLayout(join(worktree, '.typevault'), owner)
  const otherOwner = await publicKeyOf(await generateSecretKey({ kind: 'owner' }))
  writeFileSync(source.ownerFile, ownerDoc(otherOwner))
  const old = await otherReleaseDaemon(source)
  const token = issueSavedGrant(source)
  writeFileSync(source.sessionFile, token, { mode: 0o600 })
  const grants = readFileSync(source.grantsFile, 'utf8')

  const run = succeeds(await cli(['ls', '--vault-password-stdin'], owner, `${PASSWORD}\n`, passwordCli))

  expect(run.stderr).not.toContain('typevault was upgraded')
  expect(await servingPid(source.agentSocket)).toBe(old.pid)
  expect(readFileSync(source.sessionFile, 'utf8')).toBe(token)
  expect(readFileSync(source.grantsFile, 'utf8')).toBe(grants)
  expect(existsSync(join(source.sockets, 'requests'))).toBe(false)
}, 30_000)

it('replaces a daemon that holds no session when its owner unlocks', async () => {
  // given a daemon for this checkout that holds no session: here a machine member's, started without a password
  const key = await addMachineMember()
  succeeds(await cli(['daemon', 'start'], { ...owner, TYPEVAULT_KEY: key }))
  expect((await cli(['ls'], owner)).stderr).toContain('the vault is locked')

  // when the owner unlocks
  const unlocked = succeeds(await cli(['unlock', '--vault-password-stdin'], owner, `${PASSWORD}\n`))

  // then the session replaced that daemon, and the owner's commands go through it
  expect(unlocked.stdout).toContain('unlocked vault')
  succeeds(await cli(['set', 'typevault://openai', '--preset', 'api_key', '--stdin'], owner, 'sk-test-1'))
  expect(JSON.parse(succeeds(await cli(['ls', '--json'], owner)).stdout)).toMatchObject([{ name: 'openai' }])
}, 30_000)

it.each([false, true])('locks an old root-layout daemon before migration (explicit mounts: %s)', async (explicit) => {
  const container = join(project, '.typevault')
  const next = localLayout(container, owner)
  const env = explicit ? { ...owner, TYPEVAULT_STATE_DIR: next.root, TYPEVAULT_RUN_DIR: join(base, 'sockets') } : owner
  const old = vaultLayout('local', container, env, 'default', container)
  for (const file of readdirSync(next.vault)) renameSync(join(next.vault, file), join(container, file))
  rmSync(join(container, 'vaults'), { recursive: true })
  if (!explicit) renameSync(next.root, old.root)
  const daemon = await otherReleaseDaemon(old)
  writeFileSync(old.grantsFile, '[]')
  succeeds(await cli(['identity', 'show'], env))
  expect(await daemon.exited).toBe(0)
  expect(existsSync(next.ownerFile)).toBe(true)
  expect(existsSync(next.grantsFile)).toBe(false)
})

it('stops an unnamed legacy daemon on explicit mounts for a named vault', async () => {
  succeeds(await cli(['vault', 'add', 'ops'], owner))
  const ops = localLayout(join(project, '.typevault'), { ...owner, TYPEVAULT_VAULT: 'ops' })
  const env = {
    ...owner,
    TYPEVAULT_VAULT: 'ops',
    TYPEVAULT_STATE_DIR: ops.root,
    TYPEVAULT_RUN_DIR: join(base, 'sockets'),
  }
  const daemon = await otherReleaseDaemon(localLayout(ops.container, env))
  succeeds(await cli(['daemon', 'stop'], env))
  expect(await daemon.exited).toBe(0)
})

it.each(['ls', 'daemon stop'])('locks an old daemon for %j on a pulled vault with fixed state', async (command) => {
  const key = await addMachineMember()
  const container = join(project, '.typevault')
  const layout = localLayout(container, owner)
  const env = {
    ...owner,
    TYPEVAULT_STATE_DIR: layout.root,
    TYPEVAULT_RUN_DIR: join(base, 'sockets'),
    TYPEVAULT_KEY: key,
  }
  const old = vaultLayout('local', container, env, 'default', container)
  const daemon = await otherReleaseDaemon(old)
  const token = issueSavedGrant(old)
  succeeds(await cli(command.split(' '), env))
  expect(await servingPid(old.agentSocket)).toBeUndefined()
  expect(await daemon.exited).toBe(0)
  expect(() => new GrantStore(old.grantsFile).resolve(token)).toThrow('unknown grant')
})

it.each(['select', 'add'])('migrates default with its own state when mounts select ops (%s)', async (mode) => {
  const container = join(project, '.typevault')
  const next = localLayout(container, owner),
    old = vaultLayout('local', container, owner, 'default', container)
  const pin = readFileSync(next.trustFile)
  for (const name of readdirSync(next.vault)) renameSync(join(next.vault, name), join(container, name))
  rmSync(join(container, 'vaults'), { recursive: true })
  renameSync(next.root, old.root)
  const defaultToken = issueSavedGrant(old)
  const env = { ...owner, TYPEVAULT_STATE_DIR: join(base, 'ops-state'), TYPEVAULT_RUN_DIR: join(base, 'ops-run') }
  if (mode === 'select') {
    const ops = localLayout(container, { ...env, TYPEVAULT_VAULT: 'ops' })
    mkdirSync(ops.run, { recursive: true })
    const token = issueSavedGrant(ops)
    succeeds(await cli(['--vault', 'ops', 'identity', 'show'], env))
    expect(new GrantStore(ops.grantsFile).resolve(token).record.label).toBe('test grant')
  } else {
    succeeds(await cli(['vault', 'add', 'ops'], env))
    expect(existsSync(join(env.TYPEVAULT_STATE_DIR, 'upgrade.lock'))).toBe(false)
  }
  expect(readFileSync(next.trustFile)).toEqual(pin)
  expect(existsSync(old.root)).toBe(false)
  expect(() => new GrantStore(next.grantsFile).resolve(defaultToken)).toThrow('unknown grant')
})
