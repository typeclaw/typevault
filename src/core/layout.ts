import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { homedir, hostname } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'

import { z } from 'zod'

import { sha256Hex } from './crypto'
import { utf8 } from './encoding'
import { TypeVaultError } from './errors'
import { assertNoSymlinks, ownerOnly } from './fsx'
import { readJsonFile } from './json-file'
import { auditChainOf, readOwnerFile, type Owner } from './owner-trust'

export type Layout = {
  readonly remote?: Remote
  readonly name: string
  /** Directory containing vaults/. */
  readonly container: string
  readonly scope: 'global' | 'local'
  /** Private state (trust pin, audit, run): `TYPEVAULT_STATE_DIR`, else this checkout's. Never committed. */
  readonly root: string
  /** The committable part: ciphertext and signed manifests only. */
  readonly vault: string
  readonly entries: string
  readonly tiersDir: string
  readonly ownerFile: string
  readonly tiersFile: string
  readonly membersFile: string
  /** Each human member's password-sealed key, so a new device needs only the password and Secret Key. */
  readonly membersDir: string
  /** The owner key wrapped to each owner member. */
  readonly ownerWrapsDir: string
  readonly signersFile: string
  readonly ceilingsFile: string
  /** This checkout's audit anchors: one committed file per audit chain, so clones never check each other's. */
  readonly anchorsFile: string
  /** The anchors file for an audit chain already validated, so it isn't read again from owner.json. */
  readonly anchorsFileFor: (auditChain: string) => string
  /** The anchors file when its name doesn't come from owner.json; with a state directory only a validated state names it. */
  readonly fixedAnchorsFile: string | undefined
  /** Anchors from before chains had their own file; still checked against this checkout's log. */
  readonly legacyAnchorsFile: string
  readonly txnDir: string
  readonly trustFile: string
  readonly audit: string
  readonly auditLog: string
  readonly run: string
  readonly lockFile: string
  readonly auditLock: string
  readonly grantsFile: string
  /** Held by the daemon from start until its cleanup is done: whether a daemon is still here, without PIDs. */
  readonly daemonLock: string
  /** Which machine's daemon holds `daemonLock` (host id, pid, heartbeat), for openers flock can't reach. */
  readonly daemonHolder: string
  /** Where the sockets live: `TYPEVAULT_RUN_DIR`, else `run`. */
  readonly sockets: string
  /** The unlocked session's grant token, readable only by this user while the daemon runs. */
  readonly sessionFile: string
  readonly revisionsFile: string
  readonly agentSocket: string
  readonly adminSocket: (ceiling: string) => string
  /** Host-only: how `stopDaemon` stops the daemon where there is no SIGTERM (Windows). Never mounted into a sandbox. */
  readonly controlSocket: string
}

type Env = Readonly<Record<string, string | undefined>>

/** The directory a project vault lives in, next to the project's files. */
export const LOCAL_VAULT_DIR = '.typevault'

/**
 * `$XDG_CONFIG_HOME/typevault`, else `~/.config/typevault`: this device's identity and every vault's private state,
 * never any vault itself.
 */
export function configDir(env: Env = process.env): string {
  const xdg = env['XDG_CONFIG_HOME']
  return join(xdg !== undefined && xdg !== '' ? xdg : join(home(env), '.config'), 'typevault')
}

/** `TYPEVAULT_DIR`, else `~/.typevault`. */
export function globalVaultDir(env: Env = process.env): string {
  const explicit = env['TYPEVAULT_DIR']
  return explicit !== undefined && explicit !== '' ? explicit : join(home(env), LOCAL_VAULT_DIR)
}

function home(env: Env): string {
  const explicit = env['HOME']
  return explicit !== undefined && explicit !== '' ? explicit : homedir()
}

/** The global vault: laid out like a project vault, its private state kept the same way. */
export function globalLayout(env: Env = process.env): Layout {
  const layout = namedLayout('global', globalVaultDir(env), env)
  // Only the home directory's own store: `TYPEVAULT_DIR` may name a project checkout opened as the global vault.
  if (!env['TYPEVAULT_DIR']) ownerOnly(layout.container)
  return layout
}

/** A project vault at `dir`. */
export const localLayout = (dir: string, env: Env = process.env): Layout => namedLayout('local', dir, env)

export function validateVaultName(name: string): string {
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(name) || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/.test(name)) {
    throw new TypeVaultError(
      'invalid',
      'vault names must be safe lowercase names (letters, digits, underscores or hyphens)',
    )
  }
  return name
}

function namedLayout(scope: Layout['scope'], container: string, env: Env): Layout {
  const name = validateVaultName(env['TYPEVAULT_VAULT'] ?? 'default')
  assertNoSymlinks(dirname(container), join(basename(container), 'vaults', name))
  return vaultLayout(scope, join(container, 'vaults', name), env, name, container)
}

export function vaultNames(container: string): string[] {
  const dir = join(container, 'vaults')
  assertNoSymlinks(dirname(container), join(basename(container), 'vaults'))
  return existsSync(dir)
    ? readdirSync(dir, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort()
    : []
}

/** Both local vaults and remote descriptors count; an empty mount point holds neither. */
export const hasVaultFiles = (layout: Layout): boolean =>
  existsSync(layout.ownerFile) || existsSync(join(layout.vault, 'remote.json'))

const Descriptor = z.strictObject({ url: z.string(), vault: z.string().regex(/^[0-9a-f]{16}$/) })
export type Remote = z.infer<typeof Descriptor>

export function gitUrl(url: string, env: Env): string {
  const testFile = env['NODE_ENV'] === 'test' && env['TYPEVAULT_TEST_FILE_REMOTE'] === '1'
  if (!/^git\+(ssh|https):\/\//.test(url) && !(testFile && url.startsWith('git+file://')))
    throw new TypeVaultError('invalid', 'remote URL must start with git+ssh:// or git+https://')
  const raw = url.slice(4)
  const parsed = URL.parse(raw)
  if (
    !parsed ||
    /[\s\\]/.test(raw) ||
    Array.from(raw).some((char) => char.charCodeAt(0) < 32) ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    (parsed.protocol !== 'file:' && (!parsed.hostname || parsed.hostname.startsWith('-'))) ||
    (parsed.protocol === 'https:' && parsed.username)
  )
    throw new TypeVaultError('invalid', 'invalid remote URL; configure credentials on the host')
  return raw
}

export function mirrorLayout(layout: Layout, url: string, env: Env): Layout {
  gitUrl(url, env)
  ownerOnly(configDir(env))
  const dir = join(configDir(env), 'remotes', sha256Hex(utf8(url)))
  return Object.assign(vaultLayout(layout.scope, dir, env, layout.name, layout.container), {
    lockFile: dir + '.snapshot.lock',
  })
}

export function checkRemotePin(owner: Owner, pin: string): void {
  if (![owner.signPublic, ...owner.handovers.map((link) => link.from)].some((key) => vaultIdOf(key) === pin))
    throw new TypeVaultError('tampered', 'remote owner does not match the pinned vault id')
}

export function resolveRemote(layout: Layout, env: Env): Layout {
  if (layout.remote) return layout
  assertNoSymlinks(layout.vault, 'remote.json')
  const path = join(layout.vault, 'remote.json')
  if (!existsSync(path)) return layout
  if (readdirSync(layout.vault).length !== 1)
    throw new TypeVaultError('tampered', 'a remote vault directory may contain only remote.json')
  const remote = readJsonFile(path, Descriptor)
  return Object.assign(mirrorLayout(layout, remote.url, env), { remote })
}

export const NO_LOCAL_MIRROR =
  'this remote vault has no local copy here: use a live grant, or have a human run typevault unlock once'

export function requireLocal(layout: Layout, env: Env = process.env): Layout {
  layout = resolveRemote(layout, env)
  if (layout.remote) {
    if (!existsSync(layout.ownerFile)) throw new TypeVaultError('unavailable', NO_LOCAL_MIRROR)
    checkRemotePin(readOwnerFile(layout.ownerFile), layout.remote.vault)
  }
  if (!existsSync(layout.ownerFile))
    throw new TypeVaultError(
      'not_found',
      `unknown vault "${layout.name}"; existing vaults: ${vaultNames(layout.container).join(', ') || '(none)'}`,
    )
  return layout
}

const setting = (env: Env, name: string): string | undefined => {
  const value = env[name]
  return value !== undefined && value !== '' ? resolve(value) : undefined
}

let detectedHost: string | undefined

/**
 * This machine, as daemon holders and audit anchors name it: `TYPEVAULT_HOST_ID`, else a hash of its machine ID, else
 * the hostname. The hostname alone won't do where it can change under a running daemon (macOS takes it from the network).
 */
export function hostId(env: Env = process.env): string {
  const explicit = env['TYPEVAULT_HOST_ID']
  if (explicit !== undefined && explicit !== '') return explicit
  detectedHost ??= hashedMachineId() ?? hostname()
  return detectedHost
}

// Hashed because anchor file names are committed, and a machine ID is not meant to leave its machine.
function hashedMachineId(): string | undefined {
  const id = readMachineId()
  return id === undefined ? undefined : shortHash(`typevault-host\0${id}`)
}

function readMachineId(): string | undefined {
  switch (process.platform) {
    case 'darwin':
      return readDarwinPlatformUuid()
    case 'linux':
      return readLinuxMachineId()
    default:
      return undefined
  }
}

/** Undefined when the file gives no ID: missing or unreadable (a container), or not yet set up (`uninitialized`). */
export function readLinuxMachineId(path = '/etc/machine-id'): string | undefined {
  try {
    const id = readFileSync(path, 'utf8').trim()
    return id === '' || id === 'uninitialized' ? undefined : id
  } catch {
    return undefined
  }
}

function readDarwinPlatformUuid(): string | undefined {
  try {
    const output = execFileSync('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], { encoding: 'utf8' })
    return /"IOPlatformUUID" = "([^"]+)"/.exec(output)?.[1]
  } catch {
    // A sandbox can deny the lookup: fall back to the hostname rather than refuse to open any vault.
    return undefined
  }
}

/**
 * Trust, audit and run state belong to this checkout (keyed by its path), so a replaced owner.json still meets the
 * old pin and two clones never share a daemon or a transaction journal. `TYPEVAULT_STATE_DIR` names that state
 * directly instead: every opener given it acts as one checkout, whatever path or home it reaches the vault through.
 */
export function vaultLayout(
  scope: Layout['scope'],
  dir: string,
  env: Env,
  name: string,
  container = dirname(dirname(dir)),
): Layout {
  const stateDir = setting(env, 'TYPEVAULT_STATE_DIR')
  const root = stateDir ?? join(configDir(env), 'checkouts', shortHash(resolve(dir)))
  // Without a state directory, a chain is named by where its log lives. With one, it is the vault's single chain,
  // named by the vault's signed audit chain: nothing kept in the state directory can be lost or swapped to escape its
  // anchors, and the name survives owner rotations.
  const chain =
    stateDir === undefined
      ? () => shortHash(`${hostId(env)}\0${root}`)
      : (auditChain = auditChainOf(readOwnerFile(join(dir, 'owner.json')))) => `state-${vaultIdOf(auditChain)}`
  return build({ scope, name, container }, root, dir, setting(env, 'TYPEVAULT_RUN_DIR'), chain, stateDir !== undefined)
}

// A home directory reached through a symlink (macOS's /tmp, say) is still the same directory.
const canonical = (path: string): string => (existsSync(path) ? realpathSync(path) : resolve(path))

const shortHash = (value: string): string => sha256Hex(utf8(value)).slice(0, 16)

/** A vault's id, derived from its owner key. */
export const vaultIdOf = (ownerSignPublic: string): string => shortHash(ownerSignPublic)

/**
 * The nearest `.typevault/` holding an initialized vault, from `from` up to the filesystem root. The global vault is
 * one too, in the home directory, but it is never taken for a project's.
 */
export function findLocalVault(from: string, env: Env = process.env): string | undefined {
  const global = canonical(globalVaultDir(env))
  for (let dir = from; ; dir = dirname(dir)) {
    const candidate = join(dir, LOCAL_VAULT_DIR)
    if (
      existsSync(candidate) &&
      canonical(candidate) !== global &&
      (existsSync(join(candidate, 'vaults')) ||
        existsSync(join(candidate, 'owner.json')) ||
        existsSync(localLayout(candidate, env).agentSocket))
    )
      return candidate
    if (dirname(dir) === dir) return undefined
  }
}

function build(
  location: Pick<Layout, 'scope' | 'container' | 'name'>,
  root: string,
  vault: string,
  runDir: string | undefined,
  chain: (auditChain?: string) => string,
  ownerNamed: boolean,
): Layout {
  const audit = join(root, 'audit')
  const run = join(root, 'run')
  const sockets = runDir ?? run
  return {
    ...location,
    root,
    vault,
    entries: join(vault, 'entries'),
    tiersDir: join(vault, 'tiers'),
    ownerFile: join(vault, 'owner.json'),
    tiersFile: join(vault, 'tiers.json'),
    membersFile: join(vault, 'members.json'),
    membersDir: join(vault, 'members'),
    ownerWrapsDir: join(vault, 'owner'),
    signersFile: join(vault, 'signers.json'),
    ceilingsFile: join(vault, 'ceilings.json'),
    // Never named by the log itself: a log rewritten from its first record keeps its anchors.
    get anchorsFile() {
      return join(vault, 'audit-anchors', `${chain()}.jsonl`)
    },
    anchorsFileFor: (auditChain) => join(vault, 'audit-anchors', `${chain(auditChain)}.jsonl`),
    fixedAnchorsFile: ownerNamed ? undefined : join(vault, 'audit-anchors', `${chain()}.jsonl`),
    legacyAnchorsFile: join(vault, 'audit-anchors.jsonl'),
    // Staging lives in run/, which is never committed: a txn dir from git must not be able to steer deletes.
    txnDir: join(run, 'txn'),
    trustFile: join(root, 'trust.json'),
    audit,
    auditLog: join(audit, 'log.jsonl'),
    run,
    lockFile: join(run, 'lock'),
    auditLock: join(run, 'audit.lock'),
    grantsFile: join(run, 'grants.json'),
    daemonLock: join(run, 'daemon.lock'),
    daemonHolder: join(run, 'daemon.holder'),
    sockets,
    sessionFile: join(run, 'session.token'),
    revisionsFile: join(run, 'revisions.json'),
    agentSocket: join(sockets, 'agent.sock'),
    adminSocket: (ceiling: string) => join(sockets, `admin-${ceiling}.sock`),
    controlSocket: join(sockets, 'control.sock'),
  }
}
