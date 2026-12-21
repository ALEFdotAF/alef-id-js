import type { JWTPayload } from 'jose'

export type AlefScope = 'openid' | 'profile' | 'email' | 'phone' | 'picture' | 'offline_access'

export interface AlefProfile {
  sub: string
  name?: string
  preferred_username?: string
  picture?: string
  email?: string
  email_verified?: boolean
  phone_number?: string
  phone_number_verified?: boolean
  locale?: string
  updated_at?: number
  [claim: string]: unknown
}

export interface AlefIdTokenClaims extends JWTPayload {
  iss: string
  sub: string
  aud: string | string[]
  exp: number
  iat: number
  nonce: string
}

export interface TokenSet {
  accessToken: string
  tokenType: 'Bearer'
  expiresIn: number
  expiresAt: number
  refreshToken?: string
  idToken?: string
  scope: readonly string[]
  idTokenClaims?: AlefIdTokenClaims
}

export interface AuthorizationTransaction {
  state: string
  nonce: string
  codeVerifier: string
  redirectUri: string
  createdAt: number
  returnTo?: string
}

export type MaybePromise<T> = T | Promise<T>

export interface AuthorizationStateStore {
  save(transaction: AuthorizationTransaction): MaybePromise<void>
  consume(state: string): MaybePromise<AuthorizationTransaction | undefined>
}

export interface TokenStore {
  get(): MaybePromise<TokenSet | undefined>
  set(tokens: TokenSet): MaybePromise<void>
  clear(): MaybePromise<void>
}

export interface DiscoveryMetadata {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  userinfo_endpoint: string
  jwks_uri: string
  revocation_endpoint?: string
  end_session_endpoint?: string
  response_types_supported: readonly string[]
  grant_types_supported: readonly string[]
  code_challenge_methods_supported: readonly string[]
  id_token_signing_alg_values_supported: readonly string[]
  token_endpoint_auth_methods_supported: readonly string[]
  scopes_supported?: readonly string[]
}

export interface RequestOptions {
  signal?: AbortSignal
}

export interface LoginOptions extends RequestOptions {
  prompt?: 'none' | 'login' | 'consent' | 'select_account'
  loginHint?: string
  returnTo?: string
}

export interface CallbackResult {
  tokens: TokenSet
  idTokenClaims: AlefIdTokenClaims
  returnTo?: string
}

export type RevocableTokenType = 'access_token' | 'refresh_token'

export interface LogoutOptions extends RequestOptions {
  revoke?: boolean
}

interface BaseAlefIdConfig {
  issuer: string
  clientId: string
  redirectUri: string
  scopes?: readonly AlefScope[]
  stateStore?: AuthorizationStateStore
  tokenStore?: TokenStore
  fetch?: typeof globalThis.fetch
  navigate?: (url: string) => void
  requestTimeoutMs?: number
  stateTtlMs?: number
  clockToleranceSeconds?: number
  maxIdTokenAgeSeconds?: number
}

export interface PublicAlefIdConfig extends BaseAlefIdConfig {
  clientType?: 'public'
  clientSecret?: never
  tokenEndpointAuthMethod?: 'none'
}

export interface ConfidentialAlefIdConfig extends BaseAlefIdConfig {
  clientType: 'confidential'
  clientSecret: string
  tokenEndpointAuthMethod?: 'client_secret_basic' | 'client_secret_post'
}

export type AlefIdConfig = PublicAlefIdConfig | ConfidentialAlefIdConfig
