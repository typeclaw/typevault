import { expect, it } from 'bun:test'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { localLayout } from '../../core/layout'
import { isDaemonAlive } from '../../daemon/client'
import { base, cli, owner, PASSWORD, project, succeeds } from './admin.harness'

it('creates, selects, lists and removes a named vault without changing default', async () => {
  const named = { ...owner, TYPEVAULT_VAULT: 'ops' }
  const ops = localLayout(join(project, '.typevault'), named)
  try {
    succeeds(await cli(['vault', 'add', 'ops'], owner))
    expect((await cli(['vault', 'add', 'ops'], owner)).stderr).toContain('already exists')
    expect((await cli(['vault', 'add', '../outside'], owner)).code).toBe(1)
    expect((await cli(['vault', 'add', 'remote', 'url'], owner)).stderr).toContain(
      'remote vaults are not supported yet',
    )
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

it('lists remote descriptors but never opens one, including a remote default', async () => {
  const container = join(project, '.typevault')
  const remote = join(container, 'vaults', 'other')
  mkdirSync(remote)
  writeFileSync(join(remote, 'remote.json'), '{}')
  expect(succeeds(await cli(['vault', 'ls'], owner)).stdout).toMatch(/other\s+remote\s+locked/)
  expect((await cli(['ls', '--vault', 'other'], owner)).stderr).toContain('remote vaults are not supported yet')
  succeeds(await cli(['vault', 'rm', 'default', '--yes'], owner))
  const def = join(container, 'vaults', 'default')
  mkdirSync(def)
  writeFileSync(join(def, 'remote.json'), '{}')
  succeeds(await cli(['vault', 'add', 'ops'], owner))
  expect(succeeds(await cli(['vault', 'ls'], owner)).stdout).toMatch(/default\s+remote\s+locked/)
  expect(succeeds(await cli(['tier', 'ls', '--vault', 'ops'], owner)).stdout).toContain('default')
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
