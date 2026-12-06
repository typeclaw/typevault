import { highlight } from 'fumadocs-core/highlight'
import { ArrowRight, BookOpen, Check, Github, Star, Terminal, Ticket, X } from 'lucide-react'
import Image, { type StaticImageData } from 'next/image'
import Link from 'next/link'

import keysDark from '../../diagrams/keys-dark.png'
import keysLight from '../../diagrams/keys-light.png'
import promptDark from '../../diagrams/prompt-dark.png'
import promptLight from '../../diagrams/prompt-light.png'
import { CopyButton } from './_components/copy-button'
import { GITHUB_URL, INSTALL_COMMAND, QUICKSTART, REASONS, SDK_CODE, VERSION } from './_components/data'
import { HeroSpotlight } from './_components/hero-spotlight'
import { Logo } from './_components/logo'
import { OverviewDiagram } from './_components/overview-diagram'
import { Reveal } from './_components/reveal'
import { ThemeToggle } from './_components/theme-toggle'

export default function Home() {
  return (
    <div className="min-h-screen overflow-x-clip bg-white text-zinc-900 dark:bg-zinc-950 dark:text-zinc-100">
      <nav className="sticky top-0 z-50 border-b border-zinc-100 bg-white/85 backdrop-blur-md dark:border-white/[0.06] dark:bg-zinc-950/85">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-5 sm:px-8">
          <Link href="/" className="flex items-center gap-2 text-sm font-semibold tracking-tight">
            <Logo />
            typevault
            <span className="ml-1 rounded-md bg-zinc-100 px-1.5 py-0.5 font-mono text-[10px] text-zinc-500 dark:bg-white/[0.06] dark:text-zinc-400">
              {VERSION}
            </span>
          </Link>
          <div className="flex items-center gap-1 sm:gap-2">
            <Link
              href="/docs"
              className="rounded-md px-2.5 py-1.5 text-sm text-zinc-600 transition-colors hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
            >
              Docs
            </Link>
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-md px-2.5 py-1.5 text-sm text-zinc-600 transition-colors hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
            >
              GitHub
            </a>
            <ThemeToggle />
          </div>
        </div>
      </nav>

      <main>
        <section className="relative overflow-hidden">
          <DotGrid />
          <HeroSpotlight>
            <div className="relative z-10 mx-auto max-w-4xl px-5 pt-16 pb-20 text-center sm:px-6 sm:pt-24 sm:pb-24">
              <div className="inline-flex items-center gap-2 rounded-full border border-zinc-200 bg-white/60 px-3 py-1 text-xs font-medium text-zinc-600 backdrop-blur dark:border-white/[0.08] dark:bg-white/[0.04] dark:text-zinc-400">
                <span className="size-1.5 rounded-full bg-emerald-500" aria-hidden />
                {VERSION} is out
              </div>
              <h1 className="mt-8 text-balance text-5xl font-semibold tracking-tight min-[380px]:text-6xl sm:text-7xl">
                File-based vault
                <br />
                <span className="hero-lit-text">for your agents.</span>
              </h1>
              <p className="mx-auto mt-7 max-w-xl text-balance text-lg leading-relaxed text-zinc-600 dark:text-zinc-400">
                Each agent session gets only the secrets its grant allows. Programs get the values as env vars with
                their output redacted (best effort), and every read a live grant allows is logged.
              </p>
              <div className="mt-10">
                <HeroInstall />
              </div>
              <div className="mt-6 flex flex-col items-stretch justify-center gap-3 sm:flex-row sm:items-center">
                <Link
                  href="/docs"
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-zinc-900 px-5 py-3 text-sm font-medium text-white shadow-sm transition-all hover:translate-y-[-1px] hover:bg-zinc-800 hover:shadow-md dark:bg-brand-300 dark:text-zinc-950 dark:hover:bg-brand-200"
                >
                  Read the docs
                  <ArrowRight className="size-4" strokeWidth={2.4} aria-hidden />
                </Link>
                <a
                  href={GITHUB_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-center gap-2 rounded-xl border border-zinc-300 bg-white px-5 py-3 text-sm font-medium text-zinc-800 transition-all hover:border-zinc-400 hover:shadow-sm dark:border-white/[0.12] dark:bg-white/[0.02] dark:text-zinc-200 dark:hover:border-white/[0.2]"
                >
                  <Star className="size-4" strokeWidth={2.4} aria-hidden />
                  Star on GitHub
                </a>
              </div>
            </div>
          </HeroSpotlight>
        </section>

        <section className="mx-auto max-w-5xl px-5 pb-24 sm:px-6 sm:pb-32">
          <Reveal>
            <OverviewDiagram />
          </Reveal>
        </section>

        <section className="border-y border-zinc-100 bg-zinc-50/50 py-24 sm:py-32 dark:border-white/[0.04] dark:bg-white/[0.01]">
          <div className="mx-auto max-w-6xl px-5 sm:px-6">
            <Reveal className="mb-12 text-center">
              <Eyebrow>why typevault</Eyebrow>
              <h2 className="mt-3 text-balance text-4xl font-semibold tracking-tight sm:text-5xl">
                Access you can scope, revoke and read back.
              </h2>
            </Reveal>
            <Reveal delay={120}>
              <ReasonGrid />
            </Reveal>
          </div>
        </section>

        <section className="mx-auto max-w-6xl space-y-24 px-5 py-24 sm:space-y-36 sm:px-6 sm:py-36">
          <Reveal>
            <FeatureRow
              eyebrow="Grants"
              title="Hand an agent a grant, not your keys."
              blurb="An issuer (you, TypeClaw or CI) mints a live grant scoped to tiers, names and a TTL, and the agent reads through it. The daemon checks every read against the grant, refuses it once the grant is revoked (along with every grant derived from it), and logs each read it allows with the agent's reason."
              visual={<GrantVisual />}
            />
          </Reveal>
          <Reveal>
            <FeatureRow
              eyebrow="Out of transcripts"
              title="Values go to the program. Output comes back redacted."
              blurb="typevault run loads what the grant reaches as env vars and redacts the child's output, so a secret printed by accident shows up as [redacted] in the agent's transcript. Redaction is best effort: short values and encoded forms can slip through (see Reference). Loader variables like PATH and NODE_OPTIONS are never set from the vault."
              reverse
              visual={<RunVisual />}
            />
          </Reveal>
          <Reveal>
            <FeatureRow
              eyebrow="Tiers are keys"
              title="Access comes from holding a key."
              blurb="A secret is encrypted to its tier. Tier keys are wrapped to members, and a person's member key is sealed by their password and a Secret Key that stays on their device. Adding or removing a member rotates every tier they reach, and .typevault/ is safe to commit as is."
              visual={
                <Diagram
                  light={keysLight}
                  dark={keysDark}
                  alt="A person's password and Secret Key unseal their member key, which unwraps tier keys; a tier key unwraps the tiers it includes and decrypts its entries"
                />
              }
            />
          </Reveal>
          <Reveal>
            <FeatureRow
              eyebrow="Ask a human"
              title="When the agent needs a secret, it asks."
              blurb="typevault request gives the agent a one-time URL and a match code to pass on. The browser encrypts the value to the tier before sending it, so tunnels and proxies carry only ciphertext. With --ephemeral, the value goes once to a command and is never stored."
              reverse
              visual={
                <div className="mx-auto max-w-sm">
                  <Diagram
                    light={promptLight}
                    dark={promptDark}
                    alt="The secret request page: the entry name, the agent's reason, who asked and which tier can read it, the match code, a secret field and an Encrypt and submit button"
                  />
                </div>
              }
            />
          </Reveal>
        </section>

        <section className="mx-auto max-w-6xl px-5 pb-24 sm:px-6 sm:pb-36">
          <Reveal className="mb-10 text-center">
            <Eyebrow>get started</Eyebrow>
            <h2 className="mt-3 text-balance text-4xl font-semibold tracking-tight sm:text-5xl">
              From the CLI, or in-process.
            </h2>
          </Reveal>
          <Reveal delay={120}>
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <CodeCard title="Quickstart" icon={<Terminal className="size-3.5" strokeWidth={2.2} aria-hidden />}>
                <Highlighted code={QUICKSTART} lang="bash" />
              </CodeCard>
              <CodeCard title="SDK" icon={<BookOpen className="size-3.5" strokeWidth={2.2} aria-hidden />}>
                <Highlighted code={SDK_CODE} lang="typescript" />
              </CodeCard>
            </div>
          </Reveal>
        </section>

        <section className="relative overflow-hidden border-y border-brand-100 bg-gradient-to-br from-brand-50 via-white to-brand-50 py-28 dark:border-brand-900/40 dark:from-brand-950/40 dark:via-zinc-950 dark:to-brand-950/40">
          <Reveal className="relative mx-auto max-w-3xl px-5 text-center sm:px-6">
            <Eyebrow>general-purpose</Eyebrow>
            <h2 className="mt-3 text-balance text-4xl font-semibold tracking-tight sm:text-5xl">
              Any agent runtime can use it.
            </h2>
            <p className="mx-auto mt-4 max-w-xl text-balance text-base leading-relaxed text-zinc-600 dark:text-zinc-400">
              <a
                href="https://typeclaw.dev"
                target="_blank"
                rel="noopener noreferrer"
                className="font-medium text-brand-accent underline-offset-2 hover:underline dark:text-brand-300"
              >
                TypeClaw
              </a>{' '}
              is its first consumer, sandboxing each session and mounting only the agent socket. Bring your own runtime
              through the CLI or the SDK.
            </p>
            <div className="mt-8 flex flex-col items-stretch justify-center gap-3 sm:flex-row sm:items-center">
              <Link
                href="/docs"
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-zinc-900 px-6 py-3 text-sm font-medium text-white shadow-sm transition-all hover:translate-y-[-1px] hover:bg-zinc-800 hover:shadow-md dark:bg-brand-300 dark:text-zinc-950 dark:hover:bg-brand-200"
              >
                <BookOpen className="size-4" strokeWidth={2.4} aria-hidden />
                Read the docs
              </Link>
              <a
                href={GITHUB_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-zinc-300 bg-white px-6 py-3 text-sm font-medium text-zinc-800 transition-all hover:border-zinc-400 hover:shadow-sm dark:border-white/[0.12] dark:bg-white/[0.02] dark:text-zinc-200 dark:hover:border-white/[0.2]"
              >
                <Github className="size-4" strokeWidth={2.4} aria-hidden />
                Star on GitHub
              </a>
            </div>
          </Reveal>
        </section>
      </main>

      <Footer />
    </div>
  )
}

function HeroInstall() {
  return (
    <div className="group relative mx-auto w-full max-w-md">
      <div
        aria-hidden
        className="absolute -inset-px rounded-2xl bg-gradient-to-r from-brand-300/40 via-brand-100/50 to-brand-300/40 opacity-70 blur-md transition-opacity group-hover:opacity-100 dark:from-brand-700/40 dark:via-brand-500/20 dark:to-brand-700/40"
      />
      <div className="relative flex items-center justify-between gap-2 rounded-2xl border border-zinc-200 bg-white py-3 pr-2 pl-4 font-mono text-xs text-zinc-800 shadow-lg sm:pl-5 sm:text-sm dark:border-white/[0.1] dark:bg-zinc-950 dark:text-zinc-100">
        <span className="text-zinc-400 dark:text-zinc-600" aria-hidden>
          $
        </span>
        <span className="min-w-0 flex-1 truncate text-left">{INSTALL_COMMAND}</span>
        <CopyButton text={INSTALL_COMMAND} />
      </div>
    </div>
  )
}

function DotGrid() {
  return (
    <div
      aria-hidden
      className="pointer-events-none absolute inset-0 -z-10 opacity-[0.45] dark:opacity-[0.25]"
      style={{
        backgroundImage: 'radial-gradient(circle at center, currentColor 1px, transparent 1px)',
        backgroundSize: '24px 24px',
        color: 'rgba(125, 82, 0, 0.16)',
        maskImage: 'radial-gradient(ellipse 80% 60% at 50% 0%, black 30%, transparent 75%)',
        WebkitMaskImage: 'radial-gradient(ellipse 80% 60% at 50% 0%, black 30%, transparent 75%)',
      }}
    />
  )
}

function Eyebrow({ children }: { children: React.ReactNode }) {
  return (
    <p className="font-mono text-xs tracking-[0.2em] text-brand-accent uppercase dark:text-brand-300">{children}</p>
  )
}

function Diagram({ light, dark, alt }: { light: StaticImageData; dark: StaticImageData; alt: string }) {
  return (
    <div className="overflow-hidden rounded-2xl border border-zinc-200 shadow-sm dark:border-white/[0.08]">
      <Image src={light} alt={alt} className="block h-auto w-full dark:hidden" />
      <Image src={dark} alt={alt} className="hidden h-auto w-full dark:block" />
    </div>
  )
}

function ReasonGrid() {
  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
      {REASONS.map(({ icon: Icon, title, summary }) => (
        <div
          key={title}
          className="group rounded-2xl border border-zinc-200 bg-white p-5 shadow-sm transition-all hover:translate-y-[-2px] hover:border-brand-200 hover:shadow-md dark:border-white/[0.08] dark:bg-white/[0.02] dark:hover:border-brand-800/60"
        >
          <div className="inline-flex size-10 items-center justify-center rounded-xl bg-brand-50 text-brand-accent transition-colors group-hover:bg-brand-100 dark:bg-brand-950/60 dark:text-brand-300 dark:group-hover:bg-brand-900/60">
            <Icon className="size-5" strokeWidth={2.2} aria-hidden />
          </div>
          <h3 className="mt-4 text-base font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">{title}</h3>
          <p className="mt-2 text-sm leading-relaxed text-zinc-600 dark:text-zinc-400">{summary}</p>
        </div>
      ))}
    </div>
  )
}

interface FeatureRowProps {
  eyebrow: string
  title: string
  blurb: string
  reverse?: boolean
  visual: React.ReactNode
}

function FeatureRow({ eyebrow, title, blurb, reverse, visual }: FeatureRowProps) {
  return (
    <div className="grid grid-cols-1 items-center gap-10 lg:grid-cols-2 lg:gap-16">
      <div className={reverse ? 'min-w-0 lg:order-2' : 'min-w-0'}>
        <Eyebrow>{eyebrow}</Eyebrow>
        <h3 className="mt-3 text-balance text-4xl font-semibold tracking-tight sm:text-5xl">{title}</h3>
        <p className="mt-4 max-w-md text-base leading-relaxed text-zinc-600 dark:text-zinc-400">{blurb}</p>
      </div>
      <div className={reverse ? 'min-w-0 lg:order-1' : 'min-w-0'}>{visual}</div>
    </div>
  )
}

function GrantVisual() {
  const scope = [
    ['tier', 'member'],
    ['only', 'typevault://github/*'],
    ['ttl', '30m'],
    ['label', 'ci:deploy'],
  ]
  return (
    <div className="overflow-hidden rounded-2xl border border-zinc-200 bg-white shadow-lg dark:border-white/[0.08] dark:bg-zinc-950">
      <div className="flex items-center justify-between border-b border-zinc-100 bg-zinc-50 px-4 py-2.5 dark:border-white/[0.04] dark:bg-white/[0.02]">
        <div className="flex items-center gap-2">
          <Ticket className="size-3.5 text-brand-accent dark:text-brand-300" strokeWidth={2.2} aria-hidden />
          <span className="font-mono text-xs text-zinc-500 dark:text-zinc-400">live grant · tvl1.…</span>
        </div>
        <span className="inline-flex items-center gap-1 font-mono text-[10px] tracking-wider text-emerald-600 uppercase dark:text-emerald-400">
          <span className="size-1.5 rounded-full bg-emerald-500" aria-hidden />
          live
        </span>
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 px-5 py-4 font-mono text-xs sm:text-[13px]">
        {scope.map(([key, value]) => (
          <div key={key} className="contents">
            <dt className="text-zinc-400 dark:text-zinc-600">{key}</dt>
            <dd className="truncate text-zinc-800 dark:text-zinc-200">{value}</dd>
          </div>
        ))}
      </dl>
      <div className="border-t border-zinc-100 px-5 py-3 dark:border-white/[0.04]">
        <p className="flex items-center gap-1.5 font-mono text-[10px] tracking-wider text-zinc-400 uppercase dark:text-zinc-600">
          <Terminal className="size-3" strokeWidth={2.2} aria-hidden />
          reads through this grant
        </p>
        <ul className="mt-2 space-y-2 font-mono text-xs">
          <ReadRow ok entry="read typevault://github/bot" detail="logged, with its reason" />
          <ReadRow ok={false} entry="read typevault://stripe" detail="refused: outside --only" />
          <li className="flex items-center gap-2 text-zinc-500 dark:text-zinc-400">
            <span className="text-zinc-400 dark:text-zinc-600">$</span> typevault grant revoke --label ci:deploy
          </li>
          <ReadRow ok={false} entry="read typevault://github/bot" detail="refused: revoked" />
        </ul>
      </div>
    </div>
  )
}

function ReadRow({ ok, entry, detail }: { ok: boolean; entry: string; detail: string }) {
  return (
    <li className="flex items-center gap-2">
      {ok ? (
        <Check className="size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" strokeWidth={2.6} aria-hidden />
      ) : (
        <X className="size-3.5 shrink-0 text-rose-600 dark:text-rose-400" strokeWidth={2.6} aria-hidden />
      )}
      <span className="min-w-0 truncate text-zinc-700 dark:text-zinc-300">{entry}</span>
      <span className="ml-auto shrink-0 text-zinc-400 dark:text-zinc-600">{detail}</span>
    </li>
  )
}

function RunVisual() {
  return (
    <div className="overflow-hidden rounded-2xl border border-zinc-800 bg-zinc-950 shadow-lg">
      <div className="flex items-center gap-1.5 border-b border-white/[0.06] px-4 py-3">
        <span className="size-2.5 rounded-full bg-zinc-700" aria-hidden />
        <span className="size-2.5 rounded-full bg-zinc-700" aria-hidden />
        <span className="size-2.5 rounded-full bg-zinc-700" aria-hidden />
        <span className="ml-3 font-mono text-[11px] text-zinc-500">agent session</span>
      </div>
      <pre className="overflow-x-auto p-5 font-mono text-xs leading-relaxed text-zinc-300 sm:text-[13px]">
        <span className="text-zinc-500">$ </span>
        typevault run -- ./deploy.sh
        {'\n'}
        deploying with key <Redacted />
        {'\n'}auth: Bearer <Redacted />
        {'\n'}
        <span className="text-emerald-400">✓ deployed</span>
      </pre>
    </div>
  )
}

function Redacted() {
  return <span className="rounded bg-brand-300/15 px-1 text-brand-300">[redacted]</span>
}

function CodeCard({ title, icon, children }: { title: string; icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="min-w-0 overflow-hidden rounded-2xl border border-zinc-200 bg-white shadow-sm dark:border-white/[0.08] dark:bg-zinc-950">
      <div className="flex items-center gap-2 border-b border-zinc-100 bg-zinc-50 px-4 py-2.5 font-mono text-xs text-zinc-500 dark:border-white/[0.04] dark:bg-white/[0.02] dark:text-zinc-400">
        <span className="text-brand-accent dark:text-brand-300">{icon}</span>
        {title}
      </div>
      {children}
    </div>
  )
}

async function Highlighted({ code, lang }: { code: string; lang: string }) {
  return highlight(code, {
    lang,
    themes: { light: 'github-light', dark: 'github-dark' },
    defaultColor: false,
    components: {
      pre: ({ children, ...props }) => (
        <pre
          {...props}
          className="shiki-card overflow-x-auto p-4 font-mono text-xs leading-relaxed sm:p-5 sm:text-[13px]"
        >
          {children}
        </pre>
      ),
    },
  })
}

function Footer() {
  const links = [
    { label: 'Docs', href: '/docs' },
    { label: 'Grants', href: '/docs/grants' },
    { label: 'Reference', href: '/docs/reference' },
    { label: 'GitHub', href: GITHUB_URL },
    { label: 'npm', href: 'https://www.npmjs.com/package/typevault' },
    { label: 'MIT License', href: `${GITHUB_URL}/blob/main/LICENSE` },
  ]
  return (
    <footer className="border-t border-zinc-100 bg-white dark:border-white/[0.04] dark:bg-zinc-950">
      <div className="mx-auto flex max-w-6xl flex-col gap-8 px-5 py-12 sm:flex-row sm:items-start sm:justify-between sm:px-6">
        <div>
          <div className="flex items-center gap-2">
            <Logo size={24} />
            <span className="text-sm font-semibold tracking-tight">TypeVault</span>
          </div>
          <p className="mt-3 max-w-xs text-sm leading-relaxed text-zinc-500">File-based vault for your agents.</p>
          <p className="mt-6 text-xs text-zinc-400 dark:text-zinc-600">
            © {new Date().getFullYear()} TypeVault · Made with{' '}
            <span className="text-rose-500 dark:text-rose-400">❤</span> from Seoul
          </p>
        </div>
        <ul className="grid grid-cols-2 gap-x-10 gap-y-2 text-sm sm:grid-cols-3">
          {links.map(({ label, href }) => (
            <li key={label}>
              <Link
                href={href}
                className="text-zinc-600 hover:text-brand-accent dark:text-zinc-400 dark:hover:text-brand-300"
              >
                {label}
              </Link>
            </li>
          ))}
        </ul>
      </div>
    </footer>
  )
}
