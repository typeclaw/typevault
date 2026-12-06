import {
  EyeOff,
  FileDown,
  GitBranch,
  KeyRound,
  Layers,
  type LucideIcon,
  MessageSquareLock,
  ScrollText,
  Ticket,
} from 'lucide-react'

import { TYPEVAULT_VERSION } from '@/generated/version'

export const VERSION = `v${TYPEVAULT_VERSION}`

export const INSTALL_COMMAND = 'bun add -g typevault'

export const GITHUB_URL = 'https://github.com/typeclaw/typevault'

export const REASONS: readonly { icon: LucideIcon; title: string; summary: string }[] = [
  {
    icon: Ticket,
    title: 'Grants, not keys',
    summary:
      'Agents get a short-lived grant scoped to tiers, names and a TTL. Revoking a live grant takes effect at once.',
  },
  {
    icon: Layers,
    title: 'Tiers are keys',
    summary: 'Each tier has its own keypair, so access comes from holding a key, not from a permission check.',
  },
  {
    icon: KeyRound,
    title: 'Your own key',
    summary: 'Every person and machine has its own key. Nobody passes a shared key or password around.',
  },
  {
    icon: GitBranch,
    title: 'Commit it to git',
    summary: '.typevault/ holds only ciphertext, wrapped keys and signed files. Rollbacks are refused.',
  },
  {
    icon: EyeOff,
    title: 'Out of transcripts',
    summary: 'run passes secrets as env vars and redacts the output on a best-effort basis.',
  },
  {
    icon: MessageSquareLock,
    title: 'Ask a human',
    summary: 'A one-time link where the browser encrypts the value before it is sent.',
  },
  {
    icon: ScrollText,
    title: 'Audited',
    summary: 'Every read a live grant allows is logged with its label and reason, in a verifiable hash chain.',
  },
  {
    icon: FileDown,
    title: 'Imports',
    summary: '1Password straight from the app, plus .env, Bitwarden, LastPass, KeePass and CSV.',
  },
]

export const QUICKSTART = `typevault init        # your password and Secret Key, the first time
typevault unlock      # once per session; your agents read through it

printf '%s' "$OPENAI_KEY" | typevault set typevault://openai --preset api_key --stdin

export TYPEVAULT_GRANT=$(typevault grant --tier default --label session:abc)
typevault run -- ./deploy.sh   # OPENAI arrives as an env var; output is redacted`

export const SDK_CODE = `import { createClient, parseEntryName } from 'typevault'
import { createAdmin } from 'typevault/admin'

// An issuer issues a grant within its socket's ceiling...
const grant = await createAdmin({ ceiling: 'bot' })
  .grant({ tiers: ['member'], ttl: '30m', label: 'session:abc' })

// ...and the agent side reads through it.
const vault = await createClient({ grant })
const { fields } = await vault.get(
  parseEntryName('typevault://openai'),
  'send the weekly digest',
)`
