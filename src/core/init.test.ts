import { afterEach, beforeEach, expect, it, spyOn } from 'bun:test'
import * as fs from 'node:fs'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

import { createIdentity, identityPath, readIdentity, writeIdentity } from './identity'
import { type Founder, founderOf, initGlobalVault, initLocalVault } from './init'
import { globalLayout, localLayout, mirrorLayout } from './layout'
import { Vault } from './vault'

function plantOldVault(vaultDir: string): void {
  mkdirSync(vaultDir, { recursive: true })
  writeFileSync(join(vaultDir, 'operator.json'), '{}')
}

const founder = async (kind: 'human' | 'machine'): Promise<Founder> =>
  founderOf((await createIdentity('alice', kind, kind === 'human' ? 'correct horse' : undefined)).identity)

let base: string

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'typevault-init-'))
})
afterEach(() => rmSync(base, { recursive: true, force: true }))

const modeOf = (path: string): number => statSync(path).mode & 0o777

it.skipIf(process.platform === 'win32')(
  'keeps the global root, config directory and identity owner-only under a loose umask',
  async () => {
    // given a umask that leaves new directories readable by everyone
    const env = { TYPEVAULT_DIR: join(base, 'global'), XDG_CONFIG_HOME: join(base, 'config') }
    const previous = process.umask(0o022)
    try {
      // when a device creates its identity, a global vault and a project vault
      const { identity } = await createIdentity('alice', 'machine')
      writeIdentity(env, identity)
      const { layout } = await initGlobalVault(founderOf(identity), env)
      const project = await initLocalVault(join(base, 'project', '.typevault'), founderOf(identity), env)

      // then only the device's own directories are narrowed; the project keeps the checkout's modes
      expect(modeOf(layout.container)).toBe(0o700)
      expect(modeOf(join(base, 'config', 'typevault'))).toBe(0o700)
      expect(modeOf(identityPath(env))).toBe(0o600)
      expect(modeOf(project.layout.container)).toBe(0o755)
    } finally {
      process.umask(previous)
    }
  },
)

const looseDir = (dir: string, mode: number): string => {
  mkdirSync(dir, { recursive: true })
  chmodSync(dir, mode)
  return dir
}

it.skipIf(process.platform === 'win32')('narrows a loose home store and config directory when opened', () => {
  // given directories an older version left open, one of them read-only on purpose, and a checkout named by
  // TYPEVAULT_DIR
  const env = { HOME: base, XDG_CONFIG_HOME: join(base, 'config') }
  const store = looseDir(join(base, '.typevault'), 0o1755)
  const config = looseDir(join(base, 'config', 'typevault'), 0o555)
  const checkout = looseDir(join(base, 'project', '.typevault'), 0o755)
  const work = join(base, 'work')
  const named = looseDir(join(work, '.typevault'), 0o755)

  // when typevault opens them, the checkouts through TYPEVAULT_DIR (one of them the path the home store would have)
  globalLayout(env)
  globalLayout({ ...env, TYPEVAULT_DIR: checkout })
  globalLayout({ ...env, HOME: work, TYPEVAULT_DIR: named })
  readIdentity(env)

  // then group and other access is gone, nothing gained write access, and the checkout is left as it is
  expect(statSync(store).mode & 0o7777).toBe(0o1700)
  expect(modeOf(config)).toBe(0o500)
  expect(modeOf(checkout)).toBe(0o755)
  expect(modeOf(named)).toBe(0o755)
})

it.skipIf(process.platform === 'win32')('narrows a loose config directory with no identity when a mirror opens', () => {
  const env = { XDG_CONFIG_HOME: join(base, 'config') }
  const project = localLayout(join(base, 'project', '.typevault'), env)
  looseDir(join(base, 'config', 'typevault'), 0o755)

  mirrorLayout(project, 'git+https://example.com/team.git', env)

  expect(modeOf(join(base, 'config', 'typevault'))).toBe(0o700)
})

it.skipIf(process.platform === 'win32')('leaves a symlink target or a file at the config path unchanged', () => {
  // given a config path that is a symlink to an outside directory, and one that is a regular file
  const outside = join(base, 'outside')
  mkdirSync(outside)
  chmodSync(outside, 0o755)
  mkdirSync(join(base, 'linked'))
  symlinkSync(outside, join(base, 'linked', 'typevault'))
  mkdirSync(join(base, 'file'))
  writeFileSync(join(base, 'file', 'typevault'), '', { mode: 0o644 })
  chmodSync(join(base, 'file', 'typevault'), 0o644)

  // when typevault reads an identity through each
  readIdentity({ XDG_CONFIG_HOME: join(base, 'linked') })
  readIdentity({ XDG_CONFIG_HOME: join(base, 'file') })

  // then neither is changed
  expect(modeOf(outside)).toBe(0o755)
  expect(modeOf(join(base, 'file', 'typevault'))).toBe(0o644)
})

it.skipIf(process.platform === 'win32')('reads an identity when a sandbox denies the mode change', async () => {
  // given an identity in a loose config directory, and a sandbox that refuses chmod with EACCES
  const env = { XDG_CONFIG_HOME: join(base, 'config') }
  const { identity } = await createIdentity('alice', 'machine')
  writeIdentity(env, identity)
  const config = looseDir(join(base, 'config', 'typevault'), 0o755)
  const denied = spyOn(fs, 'fchmodSync').mockImplementation(() => {
    throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' })
  })
  try {
    // when typevault reads it, then it still gets the identity and leaves the directory as it was
    expect(readIdentity(env)).toEqual(identity)
    expect(denied).toHaveBeenCalled()
  } finally {
    denied.mockRestore()
  }
  expect(modeOf(config)).toBe(0o755)
})

it.skipIf(process.platform === 'win32')(
  'writes an identity under a normal umask when a sandbox denies chmod',
  async () => {
    const env = { XDG_CONFIG_HOME: join(base, 'config') }
    const { identity } = await createIdentity('alice', 'machine')
    const previous = process.umask(0o022)
    const denied = spyOn(fs, 'fchmodSync').mockImplementation(() => {
      throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' })
    })
    try {
      writeIdentity(env, identity)
    } finally {
      denied.mockRestore()
      process.umask(previous)
    }
    expect(modeOf(identityPath(env))).toBe(0o600)
    expect(readIdentity(env)).toEqual(identity)
  },
)

it.skipIf(process.platform === 'win32')(
  'writes an identity its owner can read back under a restrictive umask',
  async () => {
    const env = { XDG_CONFIG_HOME: join(base, 'config') }
    const { identity } = await createIdentity('alice', 'machine')
    mkdirSync(join(env.XDG_CONFIG_HOME, 'typevault'), { recursive: true, mode: 0o700 })
    // A umask that takes the owner's own read bit from a new file.
    const previous = process.umask(0o400)
    try {
      writeIdentity(env, identity)
    } finally {
      process.umask(previous)
    }
    expect(modeOf(identityPath(env))).toBe(0o600)
    expect(readIdentity(env)).toEqual(identity)
  },
)

it('keeps every key of a project vault inside it, sealed, with only checkout state outside', async () => {
  // when a human founds a project vault
  const env = { XDG_CONFIG_HOME: join(base, 'config') }
  const { layout } = await initLocalVault(join(base, 'project', '.typevault'), await founder('human'), env)

  // then the committable part holds the owner wrap and the founder's sealed key, and nothing else is shared
  expect(layout.vault).toBe(join(base, 'project', '.typevault', 'vaults', 'default'))
  expect(layout.root.startsWith(join(base, 'config', 'typevault', 'checkouts'))).toBe(true)
  expect(readdirSync(layout.vault).sort()).toEqual([
    'ceilings.json',
    'entries',
    'members',
    'members.json',
    'owner',
    'owner.json',
    'signers.json',
    'tiers.json',
  ])
  expect(readdirSync(join(layout.vault, 'owner'))).toEqual(['alice.age'])
  expect(readdirSync(layout.membersDir)).toEqual(['alice.key'])
  expect(existsSync(join(base, 'config', 'typevault', 'vaults'))).toBe(false)
})

it('keeps the global vault in the home directory, apart from the identity and private state', async () => {
  // when the global vault is founded
  const env = { HOME: base, XDG_CONFIG_HOME: join(base, 'config') }
  const { layout } = await initGlobalVault(await founder('machine'), env)

  // then it lives in ~/.typevault, all of it committable, and its private state lives under the config directory
  expect(layout.vault).toBe(join(base, '.typevault', 'vaults', 'default'))
  expect(readdirSync(layout.vault)).toContain('owner.json')
  expect(readdirSync(layout.vault)).not.toContain('trust.json')
  expect(layout.trustFile.startsWith(join(base, 'config', 'typevault', 'checkouts'))).toBe(true)
})

it('lists the founder as the only member, an owner', async () => {
  const { layout } = await initGlobalVault(await founder('machine'), {
    TYPEVAULT_DIR: join(base, 'global'),
    XDG_CONFIG_HOME: base,
  })

  const { members } = (await Vault.open(layout, [], {})).state

  expect(Object.keys(members)).toEqual(['alice'])
  expect(members['alice']).toMatchObject({ kind: 'machine', owner: true, tiers: [] })
})

it('refuses to init over an old-format project vault without writing anything', async () => {
  // given
  const dir = join(base, 'project', '.typevault')
  plantOldVault(dir)

  // when
  const init = initLocalVault(dir, await founder('machine'), { XDG_CONFIG_HOME: join(base, 'config') })

  // then
  await expect(init).rejects.toThrow('old-format vault')
  expect(readdirSync(dir)).toEqual(['operator.json'])
})

it('refuses to init over an old-format global vault without writing anything', async () => {
  // given
  const env = { TYPEVAULT_DIR: join(base, 'global'), XDG_CONFIG_HOME: base }
  const { ownerFile } = globalLayout(env)
  plantOldVault(dirname(ownerFile))

  // when
  const init = initGlobalVault(await founder('machine'), env)

  // then
  await expect(init).rejects.toThrow('old-format vault')
  expect(existsSync(ownerFile)).toBe(false)
})
