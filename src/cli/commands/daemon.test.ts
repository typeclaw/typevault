import { expect, it, mock, setSystemTime, spyOn } from 'bun:test'

import { expireAfter } from './daemon'

it('expires a 30-day unlock once, at day 30, after one capped wait and the remainder', () => {
  let now = 0
  const waits: [() => void, number][] = []
  const clock = spyOn(performance, 'now').mockImplementation(() => now)
  const timers = spyOn(globalThis, 'setTimeout').mockImplementation(((run: () => void, ms: number) => {
    waits.push([run, ms])
    return 0
  }) as unknown as typeof setTimeout)
  const elapse = (): number => {
    const next = waits.shift()
    if (next === undefined) throw new Error('no timer armed')
    now += next[1]
    next[0]()
    return next[1]
  }
  const onExpire = mock(() => {})
  try {
    expireAfter(30 * 86_400_000, onExpire)

    expect(elapse()).toBe(2 ** 31 - 1)
    expect(onExpire).not.toHaveBeenCalled()
    expect(elapse()).toBe(444_516_353)
    expect(onExpire).toHaveBeenCalledTimes(1)
    expect(waits).toEqual([])
  } finally {
    clock.mockRestore()
    timers.mockRestore()
  }
})

it('keeps to its deadline when the wall clock moves back', async () => {
  // given a short expiry
  const start = performance.now()
  const { promise, resolve } = Promise.withResolvers<void>()
  expireAfter(50, resolve)

  // when the wall clock jumps an hour back
  setSystemTime(new Date(Date.now() - 3_600_000))
  try {
    await promise
  } finally {
    setSystemTime()
  }

  // then it still expires on time, not an hour later
  expect(performance.now() - start).toBeGreaterThanOrEqual(50)
})
