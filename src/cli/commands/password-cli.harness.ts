import { mock } from 'bun:test'

mock.module('../../core/secure-enclave', () => ({
  hasTouchId: () => false,
  createEnclaveKey: () => {
    throw new Error('unexpected Secure Enclave use in a password test')
  },
  exchangeWithEnclave: () => {
    throw new Error('unexpected Secure Enclave use in a password test')
  },
}))

await import('../index')
