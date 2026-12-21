import { describe, expect, it, vi } from 'vitest'
import {
  MemoryAuthorizationStateStore,
  MemoryTokenStore,
  SessionStorageAuthorizationStateStore,
  type AuthorizationTransaction,
  type TokenSet,
} from '../src/index.js'

const transaction: AuthorizationTransaction = {
  state: 'state-123',
  nonce: 'nonce-123',
  codeVerifier: 'v'.repeat(43),
  redirectUri: 'https://app.example.test/callback',
  createdAt: 1_000,
  returnTo: '/dashboard',
}

const tokens: TokenSet = {
  accessToken: 'access-token',
  tokenType: 'Bearer',
  expiresIn: 900,
  expiresAt: 901_000,
  refreshToken: 'refresh-token',
  scope: ['openid', 'profile'],
}

describe('authorization state stores', () => {
  it('consumes memory state exactly once', async () => {
    const store = new MemoryAuthorizationStateStore()
    await store.save(transaction)
    expect(await store.consume(transaction.state)).toEqual(transaction)
    expect(await store.consume(transaction.state)).toBeUndefined()
  })

  it('stores only expiring transaction data in session storage and removes it on consumption', async () => {
    const storage = new Map<string, string>()
    const sessionStorage = {
      getItem: vi.fn((key: string) => storage.get(key) ?? null),
      setItem: vi.fn((key: string, value: string) => { storage.set(key, value) }),
      removeItem: vi.fn((key: string) => { storage.delete(key) }),
    }
    const store = new SessionStorageAuthorizationStateStore(sessionStorage)
    await store.save(transaction)
    const serialized = [...storage.values()][0]
    expect(serialized).toContain(transaction.codeVerifier)
    expect(serialized).not.toContain('access-token')
    expect(await store.consume(transaction.state)).toEqual(transaction)
    expect(storage.size).toBe(0)
    expect(sessionStorage.removeItem).toHaveBeenCalledOnce()
  })

  it('rejects malformed session state instead of trusting it', async () => {
    const sessionStorage = {
      getItem: () => '{"state":123}',
      setItem: () => undefined,
      removeItem: vi.fn(),
    }
    const store = new SessionStorageAuthorizationStateStore(sessionStorage)
    expect(await store.consume('state-123')).toBeUndefined()
    expect(sessionStorage.removeItem).toHaveBeenCalledOnce()
  })
})

describe('memory token store', () => {
  it('returns defensive snapshots and clears all credentials', async () => {
    const store = new MemoryTokenStore()
    await store.set(tokens)
    const first = await store.get()
    expect(first).toEqual(tokens)
    expect(first).not.toBe(tokens)
    if (first !== undefined) first.scope = []
    expect(await store.get()).toEqual(tokens)
    await store.clear()
    expect(await store.get()).toBeUndefined()
  })
})
