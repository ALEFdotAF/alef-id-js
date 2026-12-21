import type { RemoteJWKSet } from 'jose'
import { createCodeChallenge, createCodeVerifier, createRandomValue } from './crypto.js'
import { discoveryUrl, normalizeIssuer, parseDiscoveryMetadata, secureUrl } from './discovery.js'
import { AlefIdError } from './errors.js'
import { requestJson } from './http.js'
import { remoteKeySet, validateIdToken } from './id-token.js'
import { defaultAuthorizationStateStore, MemoryTokenStore } from './stores.js'
import type {
  AlefIdConfig,
  AlefProfile,
  AlefScope,
  AuthorizationStateStore,
  AuthorizationTransaction,
  CallbackResult,
  DiscoveryMetadata,
  LoginOptions,
  LogoutOptions,
  RequestOptions,
  RevocableTokenType,
  TokenSet,
  TokenStore,
} from './types.js'

interface NormalizedConfig {
  issuer: string
  clientId: string
  redirectUri: string
  scopes: readonly AlefScope[]
  clientType: 'public' | 'confidential'
  clientSecret?: string
  tokenEndpointAuthMethod: 'none' | 'client_secret_basic' | 'client_secret_post'
  fetch: typeof globalThis.fetch
  navigate?: (url: string) => void
  requestTimeoutMs: number
  stateTtlMs: number
  clockToleranceSeconds: number
  maxIdTokenAgeSeconds: number
}

interface TokenRequestAuthentication {
  body: URLSearchParams
  headers: Record<string, string>
}

function positiveNumber(value: number | undefined, fallback: number, field: string): number {
  const resolved = value ?? fallback
  if (!Number.isFinite(resolved) || resolved <= 0) {
    throw new AlefIdError('configuration_error', `${field} must be a positive number.`)
  }
  return resolved
}

function normalizeConfig(config: AlefIdConfig): NormalizedConfig {
  if (typeof config.clientId !== 'string' || config.clientId.trim() === '') {
    throw new AlefIdError('configuration_error', 'clientId is required.')
  }
  const clientType = config.clientType ?? 'public'
  if (clientType === 'public' && config.clientSecret !== undefined) {
    throw new AlefIdError('configuration_error', 'Public clients must not be configured with a client secret.')
  }
  if (clientType === 'confidential' && (typeof config.clientSecret !== 'string' || config.clientSecret === '')) {
    throw new AlefIdError('configuration_error', 'Confidential clients require a server-provided client secret.')
  }
  const scopes = config.scopes === undefined ? ['openid', 'profile', 'email'] as const : [...config.scopes]
  if (!scopes.includes('openid') || new Set(scopes).size !== scopes.length) {
    throw new AlefIdError('configuration_error', 'scopes must contain openid exactly once and no duplicates.')
  }
  const redirectUri = secureUrl(config.redirectUri, 'redirectUri').href
  const fetchImplementation = config.fetch ?? globalThis.fetch?.bind(globalThis)
  if (typeof fetchImplementation !== 'function') {
    throw new AlefIdError('configuration_error', 'A Fetch API implementation is required.')
  }
  return {
    issuer: normalizeIssuer(config.issuer),
    clientId: config.clientId,
    redirectUri,
    scopes,
    clientType,
    ...(config.clientSecret === undefined ? {} : { clientSecret: config.clientSecret }),
    tokenEndpointAuthMethod: config.tokenEndpointAuthMethod ?? (clientType === 'public' ? 'none' : 'client_secret_post'),
    fetch: fetchImplementation,
    ...(config.navigate === undefined ? {} : { navigate: config.navigate }),
    requestTimeoutMs: positiveNumber(config.requestTimeoutMs, 10_000, 'requestTimeoutMs'),
    stateTtlMs: positiveNumber(config.stateTtlMs, 600_000, 'stateTtlMs'),
    clockToleranceSeconds: positiveNumber(config.clockToleranceSeconds, 30, 'clockToleranceSeconds'),
    maxIdTokenAgeSeconds: positiveNumber(config.maxIdTokenAgeSeconds, 900, 'maxIdTokenAgeSeconds'),
  }
}

function singleParameter(url: URL, name: string): string | undefined {
  const values = url.searchParams.getAll(name)
  if (values.length > 1) {
    throw new AlefIdError('invalid_callback', `Callback contains duplicate ${name} parameters.`)
  }
  return values[0]
}

function safeProviderError(value: string): string {
  return /^[A-Za-z0-9_-]{1,128}$/.test(value) ? value : 'invalid_request'
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function requiredString(record: Record<string, unknown>, key: string): string {
  const value = record[key]
  if (typeof value !== 'string' || value === '') {
    throw new AlefIdError('invalid_token_response', `Token response has an invalid ${key}.`)
  }
  return value
}

function basicCredentials(clientId: string, clientSecret: string): string {
  const formEncode = (value: string): string => new URLSearchParams({ value }).toString().slice('value='.length)
  const credentials = `${formEncode(clientId)}:${formEncode(clientSecret)}`
  const bytes = new TextEncoder().encode(credentials)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

export class AlefIdClient {
  private readonly config: NormalizedConfig
  private readonly stateStore: AuthorizationStateStore
  private readonly tokenStore: TokenStore
  private discoveryPromise: Promise<DiscoveryMetadata> | undefined
  private keys: RemoteJWKSet | undefined
  private keysUri: string | undefined
  private refreshPromise: Promise<TokenSet> | undefined

  constructor(config: AlefIdConfig) {
    this.config = normalizeConfig(config)
    this.stateStore = config.stateStore ?? defaultAuthorizationStateStore()
    this.tokenStore = config.tokenStore ?? new MemoryTokenStore()
  }

  async discover(options: RequestOptions = {}): Promise<DiscoveryMetadata> {
    if (this.discoveryPromise === undefined) {
      const pending = this.loadMetadata(options)
      this.discoveryPromise = pending
      try {
        return await pending
      } catch (error: unknown) {
        if (this.discoveryPromise === pending) this.discoveryPromise = undefined
        throw error
      }
    }
    return this.discoveryPromise
  }

  async createAuthorizationUrl(options: LoginOptions = {}): Promise<URL> {
    const metadata = await this.discover(options)
    const state = createRandomValue()
    const nonce = createRandomValue()
    const codeVerifier = createCodeVerifier()
    const transaction: AuthorizationTransaction = {
      state,
      nonce,
      codeVerifier,
      redirectUri: this.config.redirectUri,
      createdAt: Date.now(),
      ...(options.returnTo === undefined ? {} : { returnTo: options.returnTo }),
    }
    const url = new URL(metadata.authorization_endpoint)
    url.search = ''
    url.searchParams.set('client_id', this.config.clientId)
    url.searchParams.set('redirect_uri', this.config.redirectUri)
    url.searchParams.set('response_type', 'code')
    url.searchParams.set('scope', this.config.scopes.join(' '))
    url.searchParams.set('state', state)
    url.searchParams.set('nonce', nonce)
    url.searchParams.set('code_challenge', await createCodeChallenge(codeVerifier))
    url.searchParams.set('code_challenge_method', 'S256')
    if (options.prompt !== undefined) url.searchParams.set('prompt', options.prompt)
    if (options.loginHint !== undefined) url.searchParams.set('login_hint', options.loginHint)
    await this.stateStore.save(transaction)
    return url
  }

  async login(options: LoginOptions = {}): Promise<void> {
    const navigate = this.config.navigate ?? ((url: string): void => {
      if (typeof window === 'undefined') {
        throw new AlefIdError('configuration_error', 'login() requires a browser or an injected navigate function; use createAuthorizationUrl() in Node.js.')
      }
      window.location.assign(url)
    })
    const url = await this.createAuthorizationUrl(options)
    navigate(url.href)
  }

  async handleCallback(callbackUrl?: string | URL, options: RequestOptions = {}): Promise<CallbackResult> {
    const currentUrl = callbackUrl ?? (typeof window === 'undefined' ? undefined : window.location.href)
    if (currentUrl === undefined) {
      throw new AlefIdError('invalid_callback', 'A callback URL is required outside a browser.')
    }
    let callback: URL
    try {
      callback = new URL(currentUrl)
    } catch (error: unknown) {
      throw new AlefIdError('invalid_callback', 'The callback URL is invalid.', { cause: error })
    }
    this.validateCallbackRedirect(callback)
    const state = singleParameter(callback, 'state')
    if (state === undefined || state === '') {
      throw new AlefIdError('invalid_state', 'The callback is missing state.')
    }
    const transaction = await this.stateStore.consume(state)
    if (transaction === undefined
      || transaction.redirectUri !== this.config.redirectUri
      || Date.now() - transaction.createdAt > this.config.stateTtlMs
      || transaction.createdAt > Date.now() + this.config.clockToleranceSeconds * 1000) {
      throw new AlefIdError('invalid_state', 'The authorization transaction is unknown, expired, or already consumed.')
    }
    const providerError = singleParameter(callback, 'error')
    if (providerError !== undefined) {
      throw new AlefIdError('authorization_denied', 'ALEF ID authorization was denied or failed.', {
        providerError: safeProviderError(providerError),
      })
    }
    const code = singleParameter(callback, 'code')
    if (code === undefined || code === '') {
      throw new AlefIdError('invalid_callback', 'The callback is missing its authorization code.')
    }
    const metadata = await this.discover(options)
    const authentication = this.authentication(new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.config.redirectUri,
      code_verifier: transaction.codeVerifier,
    }))
    const response = await requestJson({
      fetch: this.config.fetch,
      url: metadata.token_endpoint,
      init: {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...authentication.headers },
        body: authentication.body.toString(),
      },
      timeoutMs: this.config.requestTimeoutMs,
      failureCode: 'token_exchange_failed',
      failureMessage: 'Authorization code exchange failed.',
    }, options)
    const tokens = await this.parseTokenSet(response, metadata, transaction.nonce)
    await this.tokenStore.set(tokens)
    const idTokenClaims = tokens.idTokenClaims
    if (idTokenClaims === undefined) {
      throw new AlefIdError('invalid_token_response', 'The token response did not contain verified ID token claims.')
    }
    return {
      tokens,
      idTokenClaims,
      ...(transaction.returnTo === undefined ? {} : { returnTo: transaction.returnTo }),
    }
  }

  async getTokens(): Promise<TokenSet | undefined> {
    return this.tokenStore.get()
  }

  async clearTokens(): Promise<void> {
    await this.tokenStore.clear()
  }

  async getUserInfo(options: RequestOptions = {}): Promise<AlefProfile> {
    const tokens = await this.tokenStore.get()
    if (tokens === undefined) throw new AlefIdError('missing_token', 'An access token is required for UserInfo.')
    const metadata = await this.discover(options)
    const response = await requestJson({
      fetch: this.config.fetch,
      url: metadata.userinfo_endpoint,
      init: { headers: { Authorization: `Bearer ${tokens.accessToken}` } },
      timeoutMs: this.config.requestTimeoutMs,
      failureCode: 'userinfo_failed',
      failureMessage: 'UserInfo request failed.',
    }, options)
    if (!isRecord(response) || typeof response['sub'] !== 'string' || response['sub'] === ''
      || (tokens.idTokenClaims !== undefined && response['sub'] !== tokens.idTokenClaims.sub)) {
      throw new AlefIdError('userinfo_failed', 'UserInfo returned an invalid or mismatched subject.')
    }
    return response as AlefProfile
  }

  refresh(options: RequestOptions = {}): Promise<TokenSet> {
    this.refreshPromise ??= this.performRefresh(options).finally(() => {
      this.refreshPromise = undefined
    })
    return this.refreshPromise
  }

  async revoke(tokenType: RevocableTokenType = 'access_token', options: RequestOptions = {}): Promise<void> {
    const tokens = await this.tokenStore.get()
    const token = tokenType === 'refresh_token' ? tokens?.refreshToken : tokens?.accessToken
    if (token === undefined) return
    const metadata = await this.discover(options)
    if (metadata.revocation_endpoint === undefined) {
      throw new AlefIdError('revocation_failed', 'Discovery metadata does not provide a revocation endpoint.')
    }
    const authentication = this.authentication(new URLSearchParams({ token, token_type_hint: tokenType }))
    await requestJson({
      fetch: this.config.fetch,
      url: metadata.revocation_endpoint,
      init: {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...authentication.headers },
        body: authentication.body.toString(),
      },
      timeoutMs: this.config.requestTimeoutMs,
      failureCode: 'revocation_failed',
      failureMessage: 'Token revocation failed.',
    }, options)
    await this.tokenStore.clear()
  }

  async logout(options: LogoutOptions = {}): Promise<void> {
    try {
      if (options.revoke !== false) {
        const tokens = await this.tokenStore.get()
        if (tokens !== undefined) {
          await this.revoke(tokens.refreshToken === undefined ? 'access_token' : 'refresh_token', options)
        }
      }
    } catch (error: unknown) {
      throw new AlefIdError('logout_failed', 'Local logout completed, but remote token revocation failed.', { cause: error })
    } finally {
      await this.tokenStore.clear()
    }
  }

  private async loadMetadata(options: RequestOptions): Promise<DiscoveryMetadata> {
    const response = await requestJson({
      fetch: this.config.fetch,
      url: discoveryUrl(this.config.issuer),
      timeoutMs: this.config.requestTimeoutMs,
      failureCode: 'discovery_error',
      failureMessage: 'ALEF ID discovery failed.',
    }, options)
    return parseDiscoveryMetadata(response, this.config.issuer)
  }

  private validateCallbackRedirect(callback: URL): void {
    const expected = new URL(this.config.redirectUri)
    if (callback.hash !== '' || callback.origin !== expected.origin || callback.pathname !== expected.pathname) {
      throw new AlefIdError('invalid_callback', 'The callback does not match the registered redirect URI.')
    }
    for (const key of new Set([...expected.searchParams.keys()])) {
      const expectedValues = expected.searchParams.getAll(key)
      const actualValues = callback.searchParams.getAll(key)
      if (expectedValues.length !== actualValues.length || expectedValues.some((value, index) => value !== actualValues[index])) {
        throw new AlefIdError('invalid_callback', 'The callback fixed query parameters do not match the registered redirect URI.')
      }
    }
  }

  private authentication(body: URLSearchParams): TokenRequestAuthentication {
    const headers: Record<string, string> = {}
    if (this.config.tokenEndpointAuthMethod !== 'client_secret_basic') {
      body.set('client_id', this.config.clientId)
    }
    if (this.config.clientType === 'confidential') {
      const secret = this.config.clientSecret
      if (secret === undefined) throw new AlefIdError('configuration_error', 'A confidential client secret is unavailable.')
      if (this.config.tokenEndpointAuthMethod === 'client_secret_basic') {
        headers['Authorization'] = `Basic ${basicCredentials(this.config.clientId, secret)}`
      } else {
        body.set('client_secret', secret)
      }
    }
    return { body, headers }
  }

  private keySet(metadata: DiscoveryMetadata): RemoteJWKSet {
    if (this.keys === undefined || this.keysUri !== metadata.jwks_uri) {
      this.keys = remoteKeySet(metadata, this.config.fetch, this.config.requestTimeoutMs)
      this.keysUri = metadata.jwks_uri
    }
    return this.keys
  }

  private async parseTokenSet(
    value: unknown,
    metadata: DiscoveryMetadata,
    expectedNonce: string,
    previous?: TokenSet,
  ): Promise<TokenSet> {
    if (!isRecord(value)) throw new AlefIdError('invalid_token_response', 'Token response must be a JSON object.')
    const accessToken = requiredString(value, 'access_token')
    if (requiredString(value, 'token_type').toLowerCase() !== 'bearer') {
      throw new AlefIdError('invalid_token_response', 'Token response must use the Bearer token type.')
    }
    const expiresIn = value['expires_in']
    if (typeof expiresIn !== 'number' || !Number.isFinite(expiresIn) || expiresIn <= 0) {
      throw new AlefIdError('invalid_token_response', 'Token response has an invalid expires_in.')
    }
    const idTokenValue = value['id_token']
    if (idTokenValue !== undefined && typeof idTokenValue !== 'string') {
      throw new AlefIdError('invalid_token_response', 'Token response has an invalid id_token.')
    }
    if (previous === undefined && idTokenValue === undefined) {
      throw new AlefIdError('invalid_token_response', 'Authorization code response is missing id_token.')
    }
    const refreshTokenValue = value['refresh_token']
    if (refreshTokenValue !== undefined && (typeof refreshTokenValue !== 'string' || refreshTokenValue === '')) {
      throw new AlefIdError('invalid_token_response', 'Token response has an invalid refresh_token.')
    }
    const scopeValue = value['scope']
    if (scopeValue !== undefined && typeof scopeValue !== 'string') {
      throw new AlefIdError('invalid_token_response', 'Token response has an invalid scope.')
    }
    const scope = scopeValue?.split(' ').filter((entry) => entry !== '') ?? previous?.scope ?? [...this.config.scopes]
    const allowedScopes = previous?.scope ?? this.config.scopes
    if (scope.some((entry) => !allowedScopes.includes(entry))) {
      throw new AlefIdError('invalid_token_response', 'Token response expanded the granted scopes.')
    }
    const idToken = idTokenValue ?? previous?.idToken
    const idTokenClaims = idTokenValue === undefined
      ? previous?.idTokenClaims
      : await validateIdToken(idTokenValue, this.keySet(metadata), {
        issuer: this.config.issuer,
        audience: this.config.clientId,
        nonce: expectedNonce,
        clockToleranceSeconds: this.config.clockToleranceSeconds,
        maxAgeSeconds: this.config.maxIdTokenAgeSeconds,
      })
    const refreshToken = refreshTokenValue ?? previous?.refreshToken
    return {
      accessToken,
      tokenType: 'Bearer',
      expiresIn,
      expiresAt: Date.now() + expiresIn * 1000,
      ...(refreshToken === undefined ? {} : { refreshToken }),
      ...(idToken === undefined ? {} : { idToken }),
      scope,
      ...(idTokenClaims === undefined ? {} : { idTokenClaims }),
    }
  }

  private async performRefresh(options: RequestOptions): Promise<TokenSet> {
    const previous = await this.tokenStore.get()
    if (previous?.refreshToken === undefined) {
      throw new AlefIdError('missing_token', 'A refresh token is required for explicit refresh.')
    }
    const nonce = previous.idTokenClaims?.nonce
    if (nonce === undefined) {
      throw new AlefIdError('missing_token', 'Verified ID token claims are required for refresh.')
    }
    try {
      const metadata = await this.discover(options)
      const authentication = this.authentication(new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: previous.refreshToken,
      }))
      const response = await requestJson({
        fetch: this.config.fetch,
        url: metadata.token_endpoint,
        init: {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...authentication.headers },
          body: authentication.body.toString(),
        },
        timeoutMs: this.config.requestTimeoutMs,
        failureCode: 'refresh_failed',
        failureMessage: 'Token refresh failed.',
      }, options)
      const tokens = await this.parseTokenSet(response, metadata, nonce, previous)
      await this.tokenStore.set(tokens)
      return tokens
    } catch (error: unknown) {
      if (error instanceof AlefIdError && error.providerError === 'invalid_grant') {
        await this.tokenStore.clear()
      }
      throw error
    }
  }
}
