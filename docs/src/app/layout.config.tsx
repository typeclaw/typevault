import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared'

import { Logo } from './_components/logo'

export const baseOptions: BaseLayoutProps = {
  nav: {
    title: (
      <span className="flex items-center gap-2 text-sm font-semibold tracking-tight">
        <Logo size={24} />
        TypeVault
      </span>
    ),
  },
  githubUrl: 'https://github.com/typeclaw/typevault',
}
