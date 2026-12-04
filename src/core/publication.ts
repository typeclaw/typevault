import { AsyncLocalStorage } from 'node:async_hooks'

// Both the agent RPC and a browser submission must outlast Git's budget and fit inside the client's 30s deadline.
export const PUBLISH_BUDGET_MS = 20_000
export const PUBLISH_IDLE_SECONDS = PUBLISH_BUDGET_MS / 1000 + 5

export const publication = new AsyncLocalStorage<{ vault: string; confirmed: boolean }>()

/** Cleanup never changes the outcome; other follow-up failures propagate until publication is confirmed. */
export async function postPublish(step: string, fn: () => void | Promise<void>, kind?: 'cleanup'): Promise<boolean> {
  try {
    await fn()
    return true
  } catch (error) {
    const confirmed = publication.getStore()?.confirmed
    if (!confirmed && kind !== 'cleanup') throw error
    console.error(
      `typevault: ${confirmed ? 'the write is committed, but ' : ''}${step} failed: ${error instanceof Error ? error.message : String(error)}`,
    )
    return false
  }
}
