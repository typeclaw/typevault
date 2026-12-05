// Preloaded into every CLI process a test starts: stands in for core/key-store.ts, so no test reaches a real OS key
// store (Keychain, Credential Manager, Secret Service). Machine identities created there keep their key in the file.
Bun.plugin({
  name: 'no OS key store',
  setup(build) {
    build.onLoad({ filter: /[\\/]core[\\/]key-store\.ts$/ }, () => ({
      loader: 'ts',
      contents: [
        'export const storeSecret = async () => false',
        'export const loadSecret = async () => undefined',
        'export const storesLocally = () => false',
      ].join('\n'),
    }))
  },
})
