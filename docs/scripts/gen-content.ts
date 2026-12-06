import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'

// The Markdown guides beside this folder stay the single source: GitHub renders them from the README, and this
// prebuild step turns each into a Fumadocs page (title and description from its heading and first paragraph,
// links to sibling guides pointed at their /docs route). It also copies the root package.json version into a
// module the landing page reads, since turbopack.root is pinned to docs/.
const docsDir = path.resolve(import.meta.dirname, '..')
const outDir = path.join(docsDir, 'content/docs')

const GUIDES: Record<string, string> = {
  'vaults-and-members': 'Users',
  entries: 'KeyRound',
  grants: 'Ticket',
  'owner-tasks': 'ShieldCheck',
  reference: 'BookOpen',
}

for (const [slug, icon] of Object.entries(GUIDES)) {
  const source = readFileSync(path.join(docsDir, `${slug}.md`), 'utf8')
  const match = /^# (.+)\n\n(.+)\n\n/.exec(source)
  if (!match) throw new Error(`${slug}.md must open with a heading and a one-line summary`)
  const [head, title, description] = match as unknown as [string, string, string]
  const body = source
    .slice(head.length)
    .replace(/\n---\n\nBack to the \[README\]\(\.\.\/README\.md\)\.\n$/, '\n')
    .replace(/\]\(([a-z-]+)\.md(#[^)]*)?\)/g, (_, page: string, hash = '') => `](/docs/${page}${hash})`)
  const frontmatter = [
    `title: ${JSON.stringify(title.replaceAll('`', ''))}`,
    `description: ${JSON.stringify(description)}`,
    `icon: ${icon}`,
  ]
  writeFileSync(path.join(outDir, `${slug}.md`), `---\n${frontmatter.join('\n')}\n---\n\n${body}`)
}

const { version } = JSON.parse(readFileSync(path.resolve(docsDir, '../package.json'), 'utf8')) as { version: string }
const generatedDir = path.join(docsDir, 'src/generated')
mkdirSync(generatedDir, { recursive: true })
writeFileSync(path.join(generatedDir, 'version.ts'), `export const TYPEVAULT_VERSION = '${version}'\n`)
