import { Vault } from 'lucide-react'

export function Logo({ size = 22 }: { size?: number }) {
  return (
    <span
      className="inline-flex shrink-0 items-center justify-center rounded-md bg-zinc-900 text-brand-300 dark:bg-brand-300 dark:text-zinc-950"
      style={{ width: size, height: size }}
    >
      <Vault style={{ width: size * 0.68, height: size * 0.68 }} strokeWidth={2.4} aria-hidden />
    </span>
  )
}
