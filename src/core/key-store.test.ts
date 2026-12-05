import { expect, it } from 'bun:test'

import { storesLocally } from './key-store'

it.each([
  ['win32', '1.3.0', false],
  ['win32', '1.4.2', false],
  ['win32', '1.4.3', true],
  ['win32', '1.5.0', true],
  ['darwin', '1.3.0', true],
  ['linux', '1.3.0', true],
])('on %s with Bun %s, keeps a machine key in the store: %p', (platform, version, expected) => {
  expect(storesLocally(platform, version)).toBe(expected)
})
