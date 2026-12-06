# TypeVault site

The TypeVault landing page and documentation, built with [Next.js 16](https://nextjs.org/),
[Fumadocs](https://fumadocs.dev/) and [Tailwind CSS v4](https://tailwindcss.com/).

The Markdown guides beside this file stay the source of the docs: the root README links to them on GitHub, and
`scripts/gen-content.ts` turns each into a page under `/docs` before `dev` and `build` (title and description from its
heading and first paragraph). It also copies the root `package.json` version for the landing page. Its output in
`content/docs/*.md` and `src/generated/` is gitignored. `content/docs/index.mdx` and `meta.json` are written by hand.
The landing page shows the PNGs from `diagrams/`.

To add a guide, write `<slug>.md` here (a `# Title` line, then a one-line summary), add it to `GUIDES` in
`scripts/gen-content.ts` with a [Lucide](https://lucide.dev/) icon, and to `content/docs/meta.json`.

## Development

```sh
bun install
bun run dev
```

## Build

```sh
bun run build
bun run start
```

## Deploy

Create a Vercel project with `docs` as its root directory.
