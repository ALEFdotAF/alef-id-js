import type {
  AuthorizationStateStore,
  AuthorizationTransaction,
  TokenSet,
  TokenStore,
} from './types.js'

function copyTransaction(transaction: AuthorizationTransaction): AuthorizationTransaction {
  return { ...transaction }
}

function copyTokens(tokens: TokenSet): TokenSet {
  return {
    ...tokens,
    scope: [...tokens.scope],
    ...(tokens.idTokenClaims === undefined ? {} : { idTokenClaims: { ...tokens.idTokenClaims } }),
  }
}

export class MemoryAuthorizationStateStore implements AuthorizationStateStore {
  private readonly transactions = new Map<string, AuthorizationTransaction>()

  save(transaction: AuthorizationTransaction): void {
    this.transactions.set(transaction.state, copyTransaction(transaction))
  }

  consume(state: string): AuthorizationTransaction | undefined {
    const transaction = this.transactions.get(state)
    this.transactions.delete(state)
    return transaction === undefined ? undefined : copyTransaction(transaction)
  }
}

export interface SessionStorageLike {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
  removeItem(key: string): void
}

function isTransaction(value: unknown, state: string): value is AuthorizationTransaction {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Record<string, unknown>
  return record['state'] === state
    && typeof record['nonce'] === 'string' && record['nonce'].length > 0
    && typeof record['codeVerifier'] === 'string' && record['codeVerifier'].length >= 43
    && typeof record['redirectUri'] === 'string' && record['redirectUri'].length > 0
    && typeof record['createdAt'] === 'number' && Number.isFinite(record['createdAt'])
    && (record['returnTo'] === undefined || typeof record['returnTo'] === 'string')
}

export class SessionStorageAuthorizationStateStore implements AuthorizationStateStore {
  private readonly prefix: string

  constructor(private readonly storage: SessionStorageLike, prefix = '@alefdotaf/id-js:transaction:') {
    this.prefix = prefix
  }

  save(transaction: AuthorizationTransaction): void {
    this.storage.setItem(this.key(transaction.state), JSON.stringify(copyTransaction(transaction)))
  }

  consume(state: string): AuthorizationTransaction | undefined {
    const key = this.key(state)
    const serialized = this.storage.getItem(key)
    this.storage.removeItem(key)
    if (serialized === null) return undefined
    try {
      const value: unknown = JSON.parse(serialized)
      return isTransaction(value, state) ? copyTransaction(value) : undefined
    } catch {
      return undefined
    }
  }

  private key(state: string): string {
    return `${this.prefix}${encodeURIComponent(state)}`
  }
}

export class MemoryTokenStore implements TokenStore {
  private tokens: TokenSet | undefined

  get(): TokenSet | undefined {
    return this.tokens === undefined ? undefined : copyTokens(this.tokens)
  }

  set(tokens: TokenSet): void {
    this.tokens = copyTokens(tokens)
  }

  clear(): void {
    this.tokens = undefined
  }
}

export function defaultAuthorizationStateStore(): AuthorizationStateStore {
  if (typeof window !== 'undefined') {
    return new SessionStorageAuthorizationStateStore(window.sessionStorage)
  }
  return new MemoryAuthorizationStateStore()
}
