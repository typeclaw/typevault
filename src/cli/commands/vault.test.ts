import { expect, it, mock } from 'bun:test'
import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

import { localLayout, requireLocal, vaultIdOf } from '../../core/layout'
import { readOwner } from '../../core/owner-trust'
import { isDaemonAlive } from '../../daemon/client'
import { base, cli, owner, PASSWORD, project, succeeds } from './admin.harness'

mock.module('../../core/secure-enclave', () => ({ hasTouchId: () => false }))

it('creates, selects, lists and removes a named vault without changing default', async () => {
  const named = { ...owner, TYPEVAULT_VAULT: 'ops' }
  const ops = localLayout(join(project, '.typevault'), named)
  try {
    succeeds(await cli(['vault', 'add', 'ops'], owner))
    expect((await cli(['vault', 'add', 'ops'], owner)).stderr).toContain('already exists')
    expect((await cli(['vault', 'add', '../outside'], owner)).code).toBe(1)
    expect((await cli(['vault', 'add', 'remote', 'url'], owner)).stderr).toContain('remote URL must start with')
    succeeds(await cli(['--vault', 'ops', 'unlock', '--vault-password-stdin'], owner, PASSWORD + '\n'))
    succeeds(await cli(['tier', 'add', 'private', '--vault', 'ops', '--vault-password-stdin'], owner, PASSWORD + '\n'))
    const issued = succeeds(await cli(['grant', '--vault', 'ops', '--tier', 'private'], owner)).stdout.trim()
    const agent = { ...owner, TYPEVAULT_GRANT: issued }
    succeeds(await cli(['ls'], agent))
    expect((await cli(['ls', '--vault', 'default'], agent)).stderr).toContain('conflicts with the grant vault')
    expect(succeeds(await cli(['tier', 'ls'], named)).stdout).toContain('private')
    expect(succeeds(await cli(['tier', 'ls'], owner)).stdout).not.toContain('private')
    expect((await cli(['tier', 'ls', '--vault', 'missing'], owner)).stderr).toContain('existing vaults: default, ops')
    expect(succeeds(await cli(['vault', 'ls'], owner)).stdout).toMatch(/ops\s+local\s+unlocked/)
    expect((await cli(['vault', 'rm', 'ops'], owner)).stderr).toContain('--yes')
    expect(existsSync(ops.ownerFile)).toBe(true)
    succeeds(await cli(['vault', 'rm', 'ops', '--yes'], owner))
    expect(await isDaemonAlive(ops.agentSocket)).toBe(false)
    expect(existsSync(ops.vault)).toBe(false)
    expect(succeeds(await cli(['vault', 'ls'], owner)).stdout).toMatch(/default\s+local\s+locked/)
  } finally {
    if (existsSync(ops.ownerFile)) await cli(['lock'], named)
  }
})

it.skipIf(process.platform === 'win32')(
  'creates the global root owner-only under a loose umask, and keeps an existing one as it is',
  async () => {
    const root = join(base, 'owner-only-global')
    const checkout = join(base, 'shared-checkout')
    mkdirSync(checkout)
    chmodSync(checkout, 0o755)
    const previous = process.umask(0o022)
    try {
      succeeds(await cli(['-g', 'vault', 'add', 'ops'], { ...owner, TYPEVAULT_DIR: root }))
      succeeds(await cli(['-g', 'vault', 'add', 'ops'], { ...owner, TYPEVAULT_DIR: checkout }))
    } finally {
      process.umask(previous)
    }
    expect(statSync(root).mode & 0o777).toBe(0o700)
    expect(statSync(checkout).mode & 0o777).toBe(0o755)
  },
)

it('uses the selected vault mounts only for its row', async () => {
  const ops = { ...owner, TYPEVAULT_STATE_DIR: join(base, 'ops-state'), TYPEVAULT_RUN_DIR: join(base, 'ops-run') }
  succeeds(await cli(['vault', 'add', 'ops'], ops))
  try {
    succeeds(await cli(['unlock', '--vault-password-stdin'], owner, PASSWORD + '\n'))
    succeeds(await cli(['--vault', 'ops', 'unlock', '--vault-password-stdin'], ops, PASSWORD + '\n'))
    const list = succeeds(await cli(['--vault', 'ops', 'vault', 'ls'], ops)).stdout
    expect(list).toMatch(/default\s+local\s+unlocked/)
    expect(list).toMatch(/ops\s+local\s+unlocked/)
  } finally {
    await cli(['--vault', 'ops', 'lock'], ops)
  }
})

it('lists a machine daemon without an unlocked session as locked', async () => {
  const env = { ...owner, TYPEVAULT_DIR: join(base, 'global'), XDG_CONFIG_HOME: join(base, 'machine') }
  succeeds(await cli(['init', '--machine', '--name', 'machine'], env))
  try {
    succeeds(await cli(['daemon', 'start'], env))
    expect(succeeds(await cli(['vault', 'ls'], env)).stdout).toMatch(/default\s+local\s+locked/)
  } finally {
    await cli(['daemon', 'stop'], env)
  }
})

it('shows the device identity when the project has only ops', async () => {
  succeeds(await cli(['vault', 'add', 'ops'], owner))
  succeeds(await cli(['vault', 'rm', 'default', '--yes'], owner))
  expect(succeeds(await cli(['identity', 'show'], owner)).stdout).toContain('alice')
  expect((await cli(['identity', 'restore', 'alice'], owner)).stderr).toContain('unknown vault "default"')
})

function upstream() {
  const container = join(project, '.typevault')
  const env = { ...owner, HOME: base, NODE_ENV: 'test', TYPEVAULT_TEST_FILE_REMOTE: '1' }
  const local = localLayout(container, env)
  const pin = vaultIdOf(readOwner(local).signPublic)
  const bare = join(base, 'remote.git')
  const url = 'git+' + pathToFileURL(bare).href
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-c', 'core.autocrlf=false', '-c', 'user.name=Test', '-c', 'user.email=test@example.com', ...args],
      {
        cwd: project,
        env,
        encoding: 'utf8',
      },
    ).trim()
  git('-C', local.vault, 'init', '--template=', '-b', 'main')
  git('-C', local.vault, 'add', '.')
  git('-C', local.vault, 'commit', '-qm', 'initial')
  git('clone', '--bare', local.vault, bare)
  return { env, local, pin, bare, url, git }
}

it('adds and removes a pinned remote default alongside a local vault', async () => {
  const { env, local, pin, url } = upstream()
  succeeds(await cli(['vault', 'add', 'other', url], env))
  expect((await cli(['vault', 'add', 'other', url], env)).stderr).toContain('already exists')
  expect(succeeds(await cli(['vault', 'ls'], env)).stdout).toContain(url)
  succeeds(await cli(['vault', 'rm', 'other', '--yes'], env))
  succeeds(await cli(['vault', 'rm', 'default', '--yes'], env))
  succeeds(await cli(['vault', 'add', 'default', url], env))
  expect(JSON.parse(readFileSync(join(local.vault, 'remote.json'), 'utf8'))).toEqual({ url, vault: pin })
  succeeds(await cli(['vault', 'add', 'ops'], owner))
  const mirror = requireLocal(local, env)
  succeeds(await cli(['vault', 'rm', 'default', '--yes'], env))
  expect(existsSync(mirror.ownerFile)).toBe(true)
})

it('shares one unlocked mirror across aliases while checking explicit mounts by name', async () => {
  const { env, local, url } = upstream()
  succeeds(await cli(['vault', 'rm', 'default', '--yes'], env))
  succeeds(await cli(['vault', 'add', 'default', url], env))
  const mirror = requireLocal(local, env)
  try {
    succeeds(await cli(['unlock', '--vault-password-stdin'], env, PASSWORD + '\n'))
    // A second container uses the same accepted mirror and already-running session.
    const globalEnv = { ...env, TYPEVAULT_DIR: join(base, 'global') }
    succeeds(await cli(['-g', 'vault', 'add', 'default', url], globalEnv))
    succeeds(await cli(['-g', 'vault', 'add', 'team', url], globalEnv))
    const alias = succeeds(await cli(['-g', '--vault', 'team', 'grant', '--tier', 'default'], globalEnv)).stdout.trim()
    expect(alias).toEndWith('.team')
    expect(succeeds(await cli(['-g', 'vault', 'ls'], globalEnv)).stdout).toMatch(/default\s+remote\s+unlocked/)
    // The selected alias must not report another name's mounted session; the default row uses its own mirror.
    const mounted = { ...globalEnv, TYPEVAULT_RUN_DIR: mirror.sockets, TYPEVAULT_STATE_DIR: mirror.root }
    const rows = succeeds(await cli(['--vault', 'team', 'vault', 'ls'], mounted)).stdout
    expect(rows).toMatch(/team\s+remote\s+locked/)
    expect(rows).toMatch(/default\s+remote\s+unlocked/)
    expect((await cli(['--vault', 'team', 'daemon', 'status'], mounted)).stderr).toContain(
      'mounted socket serves a different vault',
    )
    succeeds(await cli(['set', 'sample', '--stdin'], env, 'sample-value'))
    expect(succeeds(await cli(['-g', 'ls'], globalEnv)).stdout).toContain('sample')
    expect(succeeds(await cli(['-g', 'ls'], { ...globalEnv, TYPEVAULT_GRANT: alias })).stdout).toContain('sample')
  } finally {
    await cli(['lock'], env)
  }
})

it('publishes through a remote session and enforces grant restrictions offline', async () => {
  const { env, local, bare, url, git } = upstream()
  succeeds(await cli(['vault', 'rm', 'default', '--yes'], env))
  succeeds(await cli(['vault', 'add', 'default', url], env))
  const mirror = requireLocal(local, env)
  try {
    succeeds(await cli(['unlock', '--vault-password-stdin'], env, PASSWORD + '\n'))
    const token = succeeds(await cli(['grant', '--tier', 'default'], env)).stdout.trim()
    const agent = { ...env, TYPEVAULT_GRANT: token }
    succeeds(await cli(['set', 'sample', '--stdin'], agent, 'sample-value'))
    const tip = git('--git-dir', bare, 'rev-parse', 'HEAD')
    expect(git('-C', mirror.vault, 'rev-parse', 'HEAD')).toBe(tip)
    const grant = succeeds(await cli(['grant', '--sealed', '--tier', 'default'], env)).stdout.trim()
    const sealed = { ...env, TYPEVAULT_GRANT: grant }
    renameSync(bare, bare + '.offline')
    expect(succeeds(await cli(['ls'], sealed)).stdout).toContain('sample')
    expect((await cli(['rm', 'sample'], sealed)).stderr).toContain('writes to a remote vault need a live grant')
    expect((await cli(['ls'], { ...sealed, XDG_CONFIG_HOME: join(base, 'other-host') })).stderr).toContain(
      'this remote vault has no local copy here',
    )
    expect((await cli(['grant', '--tier', 'default'], env)).code).toBe(1)
    expect(succeeds(await cli(['ls'], agent)).stdout).toContain('sample')
    expect((await cli(['set', 'another', '--stdin'], agent, 'offline')).code).toBe(1)
    expect(succeeds(await cli(['ls'], agent)).stdout).not.toContain('another')
    succeeds(await cli(['grant', 'revoke', token.split('.')[1]!], env))
    expect((await cli(['ls'], agent)).stderr).toContain('revoked')
  } finally {
    await cli(['lock'], env)
  }
})

it('unlocks after a password change even when Git refuses the sealed copy update', async () => {
  succeeds(await cli(['unlock', '--vault-password-stdin'], owner, PASSWORD + '\n'))
  succeeds(await cli(['set', 'sample', '--stdin'], owner, 'cached-value'))
  succeeds(await cli(['lock'], owner))
  const { env, git, bare, url } = upstream()
  const remote = { ...env, TYPEVAULT_VAULT: 'team' }
  succeeds(await cli(['vault', 'add', 'team', url], env))
  const before = git('--git-dir', bare, 'rev-parse', 'HEAD')
  succeeds(await cli(['passwd', '--vault-password-stdin'], remote, `${PASSWORD}\nchanged password\n`))
  git('--git-dir', bare, 'config', 'receive.denyCurrentBranch', 'refuse')
  git('--git-dir', bare, 'config', 'core.bare', 'false')
  try {
    const unlocked = succeeds(await cli(['unlock', '--vault-password-stdin'], remote, 'changed password\n'))
    expect(unlocked.stderr).toMatch(
      /could not update your sealed copy on the remote: .*; run typevault unlock again with push access to publish it/,
    )
    expect(git('--git-dir', bare, 'rev-parse', 'HEAD')).toBe(before)
    renameSync(bare, bare + '.offline')
    expect(succeeds(await cli(['ls'], remote)).stdout).toContain('sample')
    renameSync(bare + '.offline', bare)
    git('--git-dir', bare, 'config', 'core.bare', 'true')
    succeeds(await cli(['unlock'], remote))
    expect(git('--git-dir', bare, 'rev-parse', 'HEAD')).not.toBe(before)
  } finally {
    await cli(['lock'], remote)
  }
})

it('does not lock default through state and sockets reused for ops', async () => {
  succeeds(await cli(['vault', 'add', 'ops'], owner))
  const layout = localLayout(join(project, '.typevault'), owner)
  succeeds(await cli(['unlock', '--vault-password-stdin'], owner, PASSWORD + '\n'))
  const wrong = {
    ...owner,
    TYPEVAULT_VAULT: 'ops',
    TYPEVAULT_STATE_DIR: layout.root,
    TYPEVAULT_RUN_DIR: layout.sockets,
  }
  expect((await cli(['lock'], wrong)).stderr).toContain('vault owner changed without a trusted handover')
  // With the correct state but the wrong socket, the daemon's name alone still refuses the lock.
  expect(
    (await cli(['lock'], { ...owner, TYPEVAULT_VAULT: 'ops', TYPEVAULT_RUN_DIR: layout.sockets })).stderr,
  ).toContain('the mounted socket serves a different vault')
  expect(await isDaemonAlive(layout.agentSocket)).toBe(true)
})
