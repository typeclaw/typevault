import { Check, X } from 'lucide-react'

interface Line {
  text: string
  value?: string
  note?: boolean
}

const WITHOUT = {
  title: 'Without TypeVault',
  intro: 'Your keys sit in a file your agent can read.',
  label: '.env',
  lines: [
    { text: 'OPENAI_API_KEY=', value: 'sk-live-4f9a2c…' },
    { text: 'STRIPE_KEY=', value: 'sk_live_51Hq8…' },
    { text: 'GITHUB_TOKEN=', value: 'ghp_8kQx2…' },
  ],
  rows: [
    ['The file holds', 'your keys'],
    ['Safe to commit', 'no'],
    ['Agent can read', 'every key'],
    ['Command output', 'not redacted'],
  ],
}

const WITH = {
  title: 'With TypeVault',
  intro: 'Same file, no keys in it. TypeVault fills them in when your agent runs a command.',
  label: '.env',
  lines: [
    { text: 'OPENAI_API_KEY=', value: 'typevault://openai' },
    { text: 'STRIPE_KEY=', value: 'typevault://stripe' },
    { text: 'GITHUB_TOKEN=', value: 'typevault://github/bot' },
  ],
  rows: [
    ['The file holds', 'names only'],
    ['Safe to commit', 'yes'],
    ['Agent can read', 'only what you grant'],
    ['Command output', 'redacted, best effort'],
  ],
}

export function OverviewDiagram() {
  return (
    <figure className="grid grid-cols-1 gap-4 md:grid-cols-2 md:gap-6">
      <Side {...WITHOUT} good={false} />
      <Side {...WITH} good />
    </figure>
  )
}

interface SideProps {
  title: string
  intro: string
  label: string
  lines: Line[]
  rows: string[][]
  good: boolean
}

function Side({ title, intro, label, lines, rows, good }: SideProps) {
  const Mark = good ? Check : X
  const tone = good ? 'text-emerald-700 dark:text-emerald-300' : 'text-rose-600 dark:text-rose-400'
  return (
    <div
      className={`rounded-2xl border p-4 shadow-sm sm:p-6 ${
        good
          ? 'border-emerald-300 bg-emerald-50/40 dark:border-emerald-800/70 dark:bg-emerald-950/20'
          : 'border-zinc-200 bg-zinc-50/60 dark:border-white/[0.08] dark:bg-white/[0.02]'
      }`}
    >
      <p className={`text-lg font-semibold tracking-tight ${tone}`}>{title}</p>
      <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">{intro}</p>
      <div className="mt-4 overflow-hidden rounded-xl border border-zinc-200 bg-white font-mono text-[11px] sm:text-[13px] dark:border-white/[0.08] dark:bg-zinc-950">
        <p className="border-b border-zinc-100 px-4 py-1.5 text-[11px] text-zinc-500 dark:border-white/[0.06] dark:text-zinc-500">
          {label}
        </p>
        <div className="overflow-x-auto px-3 py-2.5 sm:px-4 leading-relaxed whitespace-pre">
          {lines.map(({ text, value, note }) => (
            <p key={text}>
              <span className={note ? 'text-zinc-400 dark:text-zinc-500' : 'text-zinc-800 dark:text-zinc-200'}>
                {text}
              </span>
              {value && <span className={tone}>{value}</span>}
            </p>
          ))}
        </div>
      </div>
      <ul className="mt-3 divide-y divide-zinc-200 text-sm dark:divide-white/[0.08]">
        {rows.map(([what, detail]) => (
          <li key={what} className="grid grid-cols-[1.25rem_7.5rem_1fr] items-baseline gap-x-1 py-2.5">
            <Mark
              className={`mt-0.5 size-4 self-start ${good ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'}`}
              strokeWidth={2.6}
              aria-hidden
            />
            <span className="text-zinc-500 dark:text-zinc-500">{what}</span>
            <span className="text-zinc-800 dark:text-zinc-200">{detail}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
