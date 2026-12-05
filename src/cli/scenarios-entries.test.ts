import { expect, it } from 'bun:test'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { z } from 'zod'

import { seal } from '../core/crypto'
import { utf8 } from '../core/encoding'
import { callDaemon } from '../daemon/client'
import { BUN_WITHOUT_KEY_STORE } from './no-key-store.harness'
import {
  actor,
  CLI,
  actors,
  base,
  fails,
  issueGrant,
  line,
  ok,
  project,
  SCENARIO_MS,
  publicKeyIn,
  runDir,
  unlockedVault,
  withPassword,
} from './scenarios.harness'

it(
  'run redacts a secret the child prints, on stdout and stderr',
  async () => {
    // given an agent holding a grant
    const alice = await unlockedVault()
    const agent = { ...alice, TYPEVAULT_GRANT: await issueGrant(alice) }

    // when its command prints the secret on both streams
    const leaky = await ok(agent, [
      'run',
      '--',
      process.execPath,
      '-e',
      'console.log("key=" + process.env.OPENAI); console.error("key=" + process.env.OPENAI)',
    ])

    // then neither stream carries the value
    expect({ stdout: leaky.stdout, stderr: leaky.stderr }).toEqual({
      stdout: 'key=[redacted]\n',
      stderr: 'key=[redacted]\n',
    })
  },
  SCENARIO_MS,
)

it(
  'redact scrubs piped output of the secrets a grant has read',
  async () => {
    // given an agent whose grant has read the secret
    const alice = await unlockedVault()
    const agent = { ...alice, TYPEVAULT_GRANT: await issueGrant(alice) }
    await ok(agent, ['run', '--', process.execPath, '-e', ''])

    // when output containing it is piped through redact
    const redacted = await ok(agent, ['redact'], 'Authorization: Bearer sk-test\n')

    // then the value is replaced
    expect(redacted.stdout).toBe('Authorization: Bearer [redacted]\n')
  },
  SCENARIO_MS,
)

it(
  'a renamed entry reads under its new name, and a removed one is gone',
  async () => {
    // given an entry
    const alice = await unlockedVault()

    // when it is renamed
    await ok(alice, ['mv', 'typevault://openai', 'typevault://openai/prod'])

    // then only the new name reads
    expect((await ok(alice, ['get', 'typevault://openai/prod', '--reveal'])).stdout).toBe('sk-test\n')
    await fails(alice, ['get', 'typevault://openai', '--reveal'])

    // and once removed, nothing is left
    await ok(alice, ['rm', 'typevault://openai/prod'])
    expect(JSON.parse((await ok(alice, ['ls', '--json'])).stdout)).toEqual([])
  },
  SCENARIO_MS,
)

it(
  '--if-rev refuses a write based on a revision someone else already replaced',
  async () => {
    // given an entry at r1
    const alice = await unlockedVault()

    // when one writer updates it from r1
    await ok(alice, ['set', 'typevault://openai', '--field', 'note=first', '--if-rev', '1'])

    // then a second writer still holding r1 is refused, and the first write stands
    await fails(alice, ['set', 'typevault://openai', '--field', 'note=second', '--if-rev', '1'])
    expect((await ok(alice, ['get', 'typevault://openai#note'])).stdout).toBe('first\n')
  },
  SCENARIO_MS,
)

it(
  "a member sees only their tiers, not the owner's other ones",
  async () => {
    // given alice's vault with a key in default and one in an ops tier
    const alice = actor('alice')
    const bob = actor('bob')
    await ok(alice, withPassword('init', '--name', 'alice'), line('a'))
    await ok(alice, withPassword('tier', 'add', 'ops'), line('a'))
    await ok(alice, withPassword('unlock'), line('a'))
    await ok(alice, ['set', 'typevault://openai', '--preset', 'api_key', '--tier', 'default', '--stdin'], 'sk-test')
    await ok(alice, ['set', 'typevault://stripe', '--preset', 'api_key', '--tier', 'ops', '--stdin'], 'sk-ops')

    // when bob joins the default tier only
    const joined = await ok(bob, withPassword('join', '--name', 'bob'), line('b'))
    await ok(alice, withPassword('member', 'add', 'bob', publicKeyIn(joined), '--tier', 'default'), line('a'))
    await ok(bob, withPassword('unlock'), line('b'))

    // then he lists and reads the default entry, and the ops one is out of reach
    expect(JSON.parse((await ok(bob, ['ls', '--json'])).stdout)).toMatchObject([{ name: 'openai' }])
    await fails(bob, ['get', 'typevault://stripe', '--reveal'])
  },
  SCENARIO_MS,
)

it(
  'an imported .env reaches a command under its own variable names',
  async () => {
    // given an unlocked vault and a dotenv file (not named .env: Bun would load that into the child itself)
    const alice = actor('alice')
    await ok(alice, withPassword('init', '--name', 'alice'), line('a'))
    await ok(alice, withPassword('unlock'), line('a'))
    writeFileSync(join(project, 'import.env'), 'STRIPE_KEY=sk-dotenv\n')

    // when it is imported
    await ok(alice, withPassword('import', 'dotenv', 'import.env', '--tier', 'default'), line('a'))

    // then an agent's command gets the value under the same name
    const agent = { ...alice, TYPEVAULT_GRANT: await issueGrant(alice) }
    const check = [
      'run',
      '--',
      process.execPath,
      '-e',
      'if (process.env.STRIPE_KEY === "sk-dotenv") console.log("match")',
    ]
    expect((await ok(agent, check)).stdout).toBe('match\n')
  },
  SCENARIO_MS,
)

it(
  'an env var set to a reference picks the name the secret arrives under',
  async () => {
    // given an agent holding a grant
    const alice = await unlockedVault()
    const agent = { ...alice, TYPEVAULT_GRANT: await issueGrant(alice), API_TOKEN: 'typevault://openai' }

    // when it runs a command with API_TOKEN pointing at the entry
    const check = ['run', '--', process.execPath, '-e', 'if (process.env.API_TOKEN === "sk-test") console.log("match")']

    // then the command sees the secret under that name
    expect((await ok(agent, check)).stdout).toBe('match\n')
  },
  SCENARIO_MS,
)

it(
  'a miss never looks in another vault, even if its session is unlocked',
  async () => {
    // given a project vault, and a global vault holding openai, both unlocked
    const alice = actor('alice', { HOME: join(base, 'home') })
    const global = { ...alice, TYPEVAULT_GLOBAL: '1' }
    actors.push(global)
    await ok(alice, withPassword('init', '--name', 'alice'), line('a'))
    await ok(global, withPassword('init', '--name', 'alice'), line('a'))
    await ok(alice, withPassword('unlock'), line('a'))
    await ok(global, withPassword('unlock'), line('a'))
    await ok(global, ['set', 'typevault://openai', '--preset', 'api_key', '--stdin'], 'sk-global')

    // when the project vault is asked for it, the miss reveals nothing about the global vault
    expect(await fails(alice, ['get', 'typevault://openai'])).not.toContain('global')
    expect((await ok(alice, ['run', '--only', 'typevault://openai', '--', 'true'])).stderr).not.toContain(
      'the global vault has openai: rerun with -g',
    )

    // then a name the global vault lacks, or a locked global vault, says nothing about it
    expect(await fails(alice, ['get', 'typevault://stripe'])).not.toContain('global')
    await ok(global, ['lock'])
    expect(await fails(alice, ['get', 'typevault://openai'])).not.toContain('global')
  },
  SCENARIO_MS,
)

/** Runs an ephemeral request whose child prints MAIL_KEY, and submits `value` on its page as the human would. */
async function ephemeralRequest(agent: Record<string, string>, value: string) {
  const printKey = 'console.log("key=" + process.env.MAIL_KEY)'
  const args = ['request', 'resend', '--ephemeral', '--env', 'MAIL_KEY', '--reason', 'send mail']
  const proc = Bun.spawn([...BUN_WITHOUT_KEY_STORE, CLI, ...args, '--', process.execPath, '-e', printKey], {
    cwd: project,
    env: agent,
    stdout: 'pipe',
    stderr: 'pipe',
  })
  const reader = proc.stdout.getReader()
  const decoder = new TextDecoder()
  let stdout = ''
  while (!stdout.includes('Match code')) {
    const chunk = await reader.read()
    if (chunk.done) break
    stdout += decoder.decode(chunk.value, { stream: true })
  }
  const posted = await submitSecret(/link to the human: (\S+)/.exec(stdout)?.[1] ?? '', 'resend', {
    $default: { type: 'secret', value },
  })
  for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) stdout += decoder.decode(chunk.value)
  const [code, stderr] = await Promise.all([proc.exited, new Response(proc.stderr).text()])
  return { posted, code, stdout, stderr }
}

/** Fills a request's page with `fields` for `name` as the human would, and returns the page's answer status. */
async function submitSecret(url: string, name: string, fields: Record<string, unknown>): Promise<number> {
  const page = await (await fetch(url)).text()
  const view = JSON.parse(/<script type="application\/json" id="tv-data">(.*?)<\/script>/s.exec(page)?.[1] ?? '{}')
  const now = new Date().toISOString()
  const payload = {
    v: 1,
    name,
    fields,
    tags: [],
    created: now,
    rotated: now,
  }
  const body = new Uint8Array(await seal(view.recipients, utf8(JSON.stringify(payload))))
  const posted = await fetch(url, { method: 'POST', body, headers: { 'content-type': 'application/octet-stream' } })
  return posted.status
}

it(
  'request --ephemeral hands a secret once to a command, redacted, and never stores it',
  async () => {
    // given an agent holding a grant
    const alice = await unlockedVault()
    const agent = { ...alice, TYPEVAULT_GRANT: await issueGrant(alice) }
    expect(await fails(agent, ['request', 'resend', '--reason', 'send mail', '--env', 'MAIL_KEY'])).toContain(
      '--ephemeral',
    )
    // a name whose variable run never sets is refused before any page opens
    expect(await fails(agent, ['request', 'path', '--ephemeral', '--reason', 'x', '--', 'true'])).toContain('--env')

    // when the human submits a value for its ephemeral request
    const run = await ephemeralRequest(agent, 're_live_once')

    // then the command got it under the chosen name, its output hid it, and the vault holds no such entry
    expect({ posted: run.posted, code: run.code, stderr: run.stderr }).toEqual({
      posted: 204,
      code: 0,
      stderr: 'set MAIL_KEY\n',
    })
    expect(run.stdout).toEndWith('key=[redacted]\n')
    expect((await ok(agent, ['ls'])).stdout).not.toContain('resend')
    // and the trail records the delivery
    const trail = (await ok(alice, ['audit'])).stdout
    expect(trail).toContain('"request.delivered"')
  },
  SCENARIO_MS,
)

it(
  'request --ephemeral refuses a secret too short to redact, and never runs the command',
  async () => {
    // given an agent holding a grant
    const alice = await unlockedVault()
    const agent = { ...alice, TYPEVAULT_GRANT: await issueGrant(alice) }

    // when a three-character value its command would echo is submitted
    const run = await ephemeralRequest(agent, 'abc')

    // then the submission is refused and the command never printed it
    expect({ posted: run.posted, code: run.code }).toEqual({ posted: 403, code: 1 })
    expect(run.stdout).not.toContain('key=')
    expect(run.stderr).toContain('at least 4 characters')
  },
  SCENARIO_MS,
)

// Windows has no catchable SIGTERM, and pgrep is POSIX.
it.skipIf(process.platform === 'win32')(
  'request --ephemeral ends with the nested request it runs once its caller is gone (#143)',
  async () => {
    // given an ephemeral request whose command is another request still waiting for a human who never answers
    const alice = await unlockedVault()
    const grant = await issueGrant(alice)
    const agent = { ...alice, TYPEVAULT_GRANT: grant }
    await ok(agent, ['whoami'])
    const pending = await openThroughDaemon(grant, '/v1/request/ephemeral', { name: 'stripe' })
    const marker = `nested-${crypto.randomUUID()}`
    const inner = [
      'request',
      'stripe',
      '--id',
      pending.id,
      '--ephemeral',
      '--env',
      'STRIPE_KEY',
      '--',
      'sh',
      '-c',
      `true ${marker}`,
    ]
    const outer = ['request', 'resend', '--ephemeral', '--env', 'MAIL_KEY', '--reason', 'send mail', '--']
    const proc = Bun.spawn([...BUN_WITHOUT_KEY_STORE, CLI, ...outer, ...BUN_WITHOUT_KEY_STORE, CLI, ...inner], {
      cwd: project,
      env: agent,
      stdout: 'pipe',
      stderr: 'pipe',
    })
    const read = async (stream: ReadableStream<Uint8Array>, text: string): Promise<string> => {
      const reader = stream.getReader()
      const decoder = new TextDecoder()
      let seen = ''
      while (!seen.includes(text)) {
        const chunk = await reader.read()
        if (chunk.done) throw new Error(`request ended before printing ${text}: ${seen}`)
        seen += decoder.decode(chunk.value, { stream: true })
      }
      reader.releaseLock()
      return seen
    }
    const anyRunning = async (): Promise<boolean> => (await Bun.spawn(['pgrep', '-f', marker]).exited) === 0
    try {
      const link = /link to the human: (\S+)/.exec(await read(proc.stdout, 'Match code'))?.[1] ?? ''
      expect(await submitSecret(link, 'resend', { $default: { type: 'secret', value: 're_live_once' } })).toBe(204)
      await read(proc.stderr, 'waiting for request')

      // when its caller signals it
      proc.kill('SIGTERM')

      // then both requests end
      await Promise.race([
        proc.exited,
        new Promise<never>((_, reject) => {
          const deadline = AbortSignal.timeout(10_000)
          deadline.addEventListener('abort', () => reject(new Error('request outlived its caller')), { once: true })
        }),
      ])
      expect(await anyRunning()).toBe(false)
    } finally {
      if (proc.exitCode === null) proc.kill('SIGKILL')
      await proc.exited
      await Bun.spawn(['pkill', '-f', marker]).exited
    }
  },
  SCENARIO_MS,
)

const Opened = z.object({ id: z.string(), url: z.string() })

/** Opens a request straight through the daemon with the agent's grant, as an app serving the page from its own tunnel does. */
const openThroughDaemon = (grant: string, route: string, body: Record<string, string>) =>
  callDaemon(join(runDir('alice'), 'agent.sock'), route, { reason: 'send mail', ...body }, Opened, { token: grant })

it(
  'request --id waits for a pending request another client opened and hands its value to the command',
  async () => {
    // given an ephemeral request the agent's grant opened through the daemon, not yet submitted
    const alice = await unlockedVault()
    const grant = await issueGrant(alice)
    const agent = { ...alice, TYPEVAULT_GRANT: grant }
    await ok(agent, ['whoami'])
    const opened = await openThroughDaemon(grant, '/v1/request/ephemeral', { name: 'resend' })
    const printKey = 'console.log("key=" + process.env.MAIL_KEY)'
    const take = ['request', 'resend', '--id', opened.id, '--ephemeral', '--env', 'MAIL_KEY', '--']
    const proc = Bun.spawn([...BUN_WITHOUT_KEY_STORE, CLI, ...take, process.execPath, '-e', printKey], {
      cwd: project,
      env: agent,
      stdout: 'pipe',
      stderr: 'pipe',
    })
    const reader = proc.stderr.getReader()
    const decoder = new TextDecoder()
    let stderr = ''
    while (!stderr.includes('waiting for request')) {
      const chunk = await reader.read()
      if (chunk.done) break
      stderr += decoder.decode(chunk.value, { stream: true })
    }

    // when the human submits the page while the agent waits
    expect(await submitSecret(opened.url, 'resend', { $default: { type: 'secret', value: 're_live_by_id' } })).toBe(204)

    // then the command got the value, redacted, and nobody can take it again
    const [code, stdout] = await Promise.all([proc.exited, new Response(proc.stdout).text()])
    expect({ code, stdout }).toEqual({ code: 0, stdout: 'key=[redacted]\n' })
    expect(await fails(agent, [...take, 'true'])).toContain('already taken')
    expect(await fails(agent, ['request', 'resend'])).toContain('--reason')
  },
  SCENARIO_MS,
)

it(
  'passes a dash-leading request ID intact to the daemon',
  async () => {
    const alice = await unlockedVault()
    const agent = { ...alice, TYPEVAULT_GRANT: await issueGrant(alice) }
    const id = '-_AAAAAAAAAAAAAAAAAAAA'
    const error = await fails(agent, ['request', 'gitlab', '--id', id])
    expect(error).toContain(`waiting for request ${id}`)
    expect(error).toContain('no such request')
  },
  SCENARIO_MS,
)

it('still prints request help for --help after --id, without a vault or grant', async () => {
  const nobody = actor('nobody')
  expect((await ok(nobody, ['request', 'gitlab', '--id', '--help'])).stdout).toContain('--id')
})

it(
  "request --id checks the name and the opener's preset before it takes a value",
  async () => {
    // given an ephemeral password request for git, whose GIT_* variables run never sets, already submitted
    const alice = await unlockedVault()
    const grant = await issueGrant(alice)
    const agent = { ...alice, TYPEVAULT_GRANT: grant }
    await ok(agent, ['whoami'])
    const opened = await openThroughDaemon(grant, '/v1/request/ephemeral', { name: 'git', preset: 'password' })
    const password = { password: { type: 'secret', value: 'hunter2-by-id' } }
    expect(await submitSecret(opened.url, 'git', password)).toBe(204)

    // when the agent joins it with the wrong name, without --ephemeral, or for variables run never sets
    const join_ = ['request', 'git', '--id', opened.id]
    expect(await fails(agent, ['request', 'gitlab', '--id', opened.id, '--ephemeral', '--', 'true'])).toContain(
      'not gitlab',
    )
    expect(await fails(agent, join_)).toContain('--ephemeral')
    expect(await fails(agent, [...join_, '--ephemeral', '--', 'true'])).toContain('run never sets')

    // then the value is still held for its grant
    const held = await callDaemon(
      join(runDir('alice'), 'agent.sock'),
      '/v1/request/take',
      { id: opened.id },
      z.unknown(),
      {
        token: grant,
      },
    )
    expect(JSON.stringify(held)).toContain('hunter2-by-id')

    // and a stored request joined with the wrong name is refused, with the right one reported
    const stored = await openThroughDaemon(grant, '/v1/request', { name: 'resend' })
    expect(await submitSecret(stored.url, 'resend', { $default: { type: 'secret', value: 're_stored_by_id' } })).toBe(
      204,
    )
    expect(await fails(agent, ['request', 'gitlab', '--id', stored.id])).toContain('not gitlab')
    expect((await ok(agent, ['request', 'resend', '--id', stored.id])).stdout).toBe('stored as resend\n')
  },
  SCENARIO_MS,
)
