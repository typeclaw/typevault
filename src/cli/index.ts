#!/usr/bin/env bun
import { existsSync } from 'node:fs'

import { defineCommand, runCommand, runMain } from 'citty'

import { grantVault, isSealedGrant } from '../access/grant-vault'
import { TypeVaultError } from '../core/errors'
import { hasVaultFiles, requireLocal, resolveRemote, validateVaultName } from '../core/layout'
import { PACKAGE_VERSION } from '../core/version'
import { verifyMount } from '../daemon/client'
import { lockedAfterUpgrade, LOCKED_MESSAGE } from '../daemon/spawn'
import { ceiling, doctor, tier, init, key, signer } from './commands/admin'
import { daemon } from './commands/daemon'
import { get, ls, mv, otp, rm, set, whoami } from './commands/entries'
import { audit, grant } from './commands/grant'
import { identity, joinCommand, lock, member, passwd, touchId, unlock } from './commands/members'
import { importCommand, redact, request, run, scrub } from './commands/run'
import { vault } from './commands/vault'
import { findLayout, prepareVault, wantsGlobal } from './context'
import { readPasswordsFromStdin } from './password'
import { requireCurrentProjectVersion, requireProjectVersion } from './project-version'
import { commandIs, commandPath } from './requester'

const main = defineCommand({
  meta: { name: 'typevault', version: PACKAGE_VERSION, description: 'A CLI-first secrets vault for agents' },
  args: {
    vault: { type: 'string', description: 'Use a named vault (default: default)' },
    global: { type: 'boolean', alias: 'g', description: 'Use the global vault instead of the project vault' },
    'vault-password-stdin': {
      type: 'boolean',
      description: 'Read your TypeVault password(s) from stdin, one per line (for scripts)',
    },
  },
  subCommands: {
    vault,
    init,
    join: joinCommand,
    member,
    identity,
    unlock,
    lock,
    passwd,
    'touch-id': touchId,
    tier,
    ceiling,
    signer,
    key,
    daemon,
    grant,
    audit,
    doctor,
    ls,
    get,
    set,
    rm,
    mv,
    otp,
    run,
    redact,
    scrub,
    request,
    import: importCommand,
    whoami,
  },
})

const argv = process.argv.slice(2)
const split = argv.includes('--') ? argv.indexOf('--') : argv.length
const isGlobalFlag = (arg: string): boolean => arg === '-g' || arg === '--global'
const PASSWORD_STDIN = '--vault-password-stdin'
// -g and --vault-password-stdin apply to every command, so they are taken out here; anything after `--` belongs to
// the child of `run`.
if (argv.slice(0, split).some(isGlobalFlag)) process.env['TYPEVAULT_GLOBAL'] = '1'
if (argv.slice(0, split).includes(PASSWORD_STDIN)) readPasswordsFromStdin()
const flags = argv.slice(0, split).filter((arg) => !isGlobalFlag(arg) && arg !== PASSWORD_STDIN)
const ownArgs: string[] = []
let selected: string | undefined
for (let i = 0; i < flags.length; i++) {
  const arg = flags[i] ?? ''
  // These commands already use a trailing --vault for 1Password; before the command it selects TypeVault.
  const external =
    (ownArgs[0] === 'identity' && ownArgs[1] === 'export') || (ownArgs[0] === 'import' && ownArgs[1] === '1password')
  if (!external && (arg === '--vault' || arg.startsWith('--vault='))) {
    selected = arg === '--vault' ? (flags[++i] ?? '') : arg.slice('--vault='.length)
  } else ownArgs.push(arg)
}
if (ownArgs[0] === 'request') {
  // The root parser doesn't know request's options. Keep a dash-leading ID (16 random bytes in base64url) from becoming
  // a bundle of short flags; any other dash-leading token, such as --help, stays a flag.
  for (let i = 1; i < ownArgs.length; i++) {
    const id = ownArgs[i + 1]
    if (ownArgs[i] === '--id' && id !== undefined && /^-[\w-]{21}$/.test(id)) ownArgs.splice(i, 2, `--id=${id}`)
  }
}
const rawArgs = [...ownArgs, ...argv.slice(split)]
const command = commandPath(main, rawArgs)
commandIs(command)
const wantsUsage = ownArgs.length === 0 || ownArgs.some((arg) => arg === '--help' || arg === '-h')
const wantsVersion = ownArgs.length === 1 && (ownArgs[0] === '--version' || ownArgs[0] === '-v')

function checkProjectVersion(): void {
  const [name, subcommand] = command.words
  if (name === undefined || name === 'lock' || name === 'touch-id' || (name === 'identity' && subcommand !== 'restore'))
    return
  // Stop and status never start a daemon. Run checks the vault selected by its own parsed arguments.
  if (name === 'daemon' && (subcommand === 'stop' || subcommand === 'status' || subcommand === 'run')) return
  const env = process.env
  if (wantsGlobal(env)) return
  const cwd = process.cwd()
  // The hint never prints argument values, only that the retry must keep them.
  const shown = argv.length > command.words.length ? [...command.words, '...'] : command.words
  if (name === 'init') return requireProjectVersion(cwd, shown)
  requireCurrentProjectVersion(env, cwd, shown)
}

if (wantsUsage || wantsVersion) {
  await runMain(main, { rawArgs: ownArgs })
} else {
  let lockReason: string | undefined
  try {
    checkProjectVersion()
    // no-excuse-ok: catch (top-level CLI boundary turns typed errors into a one-line message)
    // Foreground daemons guard and prepare their own target, which need not be in the caller’s project.
    const daemonRun = command.words[0] === 'daemon' && command.words[1] === 'run'
    if (selected !== undefined) process.env['TYPEVAULT_VAULT'] = validateVaultName(selected)
    const grant = process.env['TYPEVAULT_GRANT']?.trim()
    if (grant) process.env['TYPEVAULT_VAULT'] = grantVault(grant, process.env['TYPEVAULT_VAULT'])
    const bundledRead =
      isSealedGrant(grant) && ['ls', 'get', 'otp', 'whoami', 'run', 'redact', 'scrub'].includes(ownArgs[0] ?? '')
    // add/rm prepare the vault named by their positional argument.
    const namedTarget = command.words[0] === 'vault' && (command.words[1] === 'add' || command.words[1] === 'rm')
    if (!daemonRun && !bundledRead && !namedTarget) lockReason = await prepareVault(process.env)
    const deviceIdentity = ownArgs[0] === 'identity' && (ownArgs[1] === 'show' || ownArgs[1] === 'export')
    const daemonStatus = command.words[0] === 'daemon' && command.words[1] === 'status'
    if (!daemonRun && !daemonStatus && !deviceIdentity && ownArgs[0] !== 'vault' && ownArgs[0] !== 'init') {
      const layout = findLayout(process.env)
      const socketOrBundle = grant || ownArgs[0] === 'grant'
      if (layout && existsSync(layout.container) && (!socketOrBundle || hasVaultFiles(layout))) {
        const resolved = resolveRemote(layout, process.env)
        const serving = await verifyMount(resolved, process.env)
        const socketOnly = resolved.remote && grant?.startsWith('tvl1.') && !existsSync(resolved.ownerFile) && serving
        if (!socketOnly && (!resolved.remote || ownArgs[0] !== 'unlock')) requireLocal(resolved)
        if (
          resolved.remote &&
          grant &&
          !['ls', 'get', 'run', 'otp', 'redact', 'whoami', 'set', 'mv', 'rm', 'request', 'import', 'scrub'].includes(
            ownArgs[0] ?? '',
          )
        )
          throw new TypeVaultError('denied', 'use a host session for remote vault management')
      }
    }
    if (!(lockReason && command.words[0] === 'daemon' && command.words[1] === 'stop'))
      await runCommand(main, { rawArgs })
  } catch (error) {
    if (error instanceof TypeVaultError) {
      const message =
        lockReason && error.code === 'locked' && error.message === LOCKED_MESSAGE
          ? lockedAfterUpgrade(lockReason).message
          : error.message
      process.stderr.write(`typevault: ${message}\n`)
      process.exit(1)
    }
    // citty's usage errors (unknown command, missing argument): its own runner prints usage for them.
    // The same normalized arguments the prompts were built from: citty rejects them again before any command runs.
    if (error instanceof Error && error.name === 'CLIError') await runMain(main, { rawArgs })
    else {
      const message = error instanceof Error ? error.message : 'unexpected error'
      process.stderr.write(`typevault: ${message.replaceAll(/[\r\n]+/g, ' ')}\n`)
      if (process.env['TYPEVAULT_DEBUG'] === '1') console.error(error)
      process.exit(1)
    }
  }
}
