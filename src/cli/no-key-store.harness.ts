import { join } from 'node:path'

/** Starts bun the way every test that runs the CLI must: with the OS key store stubbed out (see the preload). */
export const BUN_WITHOUT_KEY_STORE = [
  process.execPath,
  '--preload',
  join(import.meta.dir, 'no-key-store.preload.harness.ts'),
] as const
