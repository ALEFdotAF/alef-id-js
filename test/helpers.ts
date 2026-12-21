import { exportJWK, generateKeyPair, SignJWT, type JWTPayload } from 'jose'
import { vi, type Mock } from 'vitest'
import {
  AlefIdClient,
  MemoryAuthorizationStateStore,
  MemoryTokenStore,
  type AlefIdConfig,
  type CallbackResult,
  type DiscoveryMetadata,
  type PublicAlefIdConfig,
  type AuthorizationStateStore,
  type TokenStore,
} from '../src/index.js'

export const issuer = 'https://identity.alef.test'
export const clientId = 'client-public-123'
export const redirectUri = 'https://app.example.test/oauth/callback'

export interface TestKeys {
  privateKey: CryptoKey
  publicJwk: Record<string, unknown>
}

export async function createTestKeys(kid = 'key-1', algorithm: 'RS256' | 'RS384' = 'RS256'): Promise<TestKeys> {
  const { privateKey, publicKey } = await generateKeyPair(algorithm, { extractable: true })
  const publicJwk = await exportJWK(publicKey)
  return {
    privateKey,
    publicJwk: { ...publicJwk, kid, alg: algorithm, use: 'sig' },
  }
}

export function metadata(overrides: Partial<DiscoveryMetadata> = {}): DiscoveryMetadata {
  return {
    issuer,
    authorization_endpoint: `${issuer}/v1/oauth/authorize`,
    token_endpoint: `${issuer}/v1/oauth/token`,
    userinfo_endpoint: `${issuer}/v1/oauth/userinfo`,
    jwks_uri: `${issuer}/v1/oauth/jwks`,
    revocation_endpoint: `${issuer}/v1/oauth/revoke`,
    end_session_endpoint: `${issuer}/v1/oauth/logout`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    scopes_supported: ['openid', 'profile', 'email', 'phone', 'picture', 'offline_access'],
    ...overrides,
  }
}

export async function signIdToken(
  keys: TestKeys,
  nonce: string,
  claims: JWTPayload = {},
  header: Record<string, unknown> = {},
): Promise<string> {
  let jwt = new SignJWT({ nonce, ...claims })
    .setProtectedHeader({ alg: 'RS256', kid: 'key-1', ...header })
  if (claims['iss'] === undefined) jwt = jwt.setIssuer(issuer)
  if (claims['aud'] === undefined) jwt = jwt.setAudience(clientId)
  if (claims['sub'] === undefined) jwt = jwt.setSubject('user-public-uuid')
  if (claims['iat'] === undefined) jwt = jwt.setIssuedAt()
  if (claims['exp'] === undefined) jwt = jwt.setExpirationTime('10m')
  return jwt.sign(keys.privateKey)
}

export function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

export type FetchMock = Mock<(input: string | URL | Request, init?: RequestInit) => Promise<Response>>
export type TokenHandler = (body: URLSearchParams, url: string) => Promise<Response>

export interface Harness {
  client: AlefIdClient
  stateStore: MemoryAuthorizationStateStore
  tokenStore: MemoryTokenStore
  keys: TestKeys
  fetch: FetchMock
  setTokenHandler: (handler: TokenHandler) => void
  setMetadata: (value: DiscoveryMetadata) => void
  requests: Array<{ url: string; init?: RequestInit }>
}

type HarnessConfigOverrides = Partial<Omit<PublicAlefIdConfig,
  'clientType' | 'clientSecret' | 'tokenEndpointAuthMethod' | 'stateStore' | 'tokenStore'
>> & {
  clientType?: 'public' | 'confidential'
  clientSecret?: string
  tokenEndpointAuthMethod?: 'none' | 'client_secret_basic' | 'client_secret_post'
  stateStore?: AuthorizationStateStore | undefined
  tokenStore?: TokenStore | undefined
}

export async function createHarness(configOverrides: HarnessConfigOverrides = {}): Promise<Harness> {
  const keys = await createTestKeys()
  const stateStore = new MemoryAuthorizationStateStore()
  const tokenStore = new MemoryTokenStore()
  const requests: Array<{ url: string; init?: RequestInit }> = []
  let currentMetadata = metadata()
  let tokenHandler: TokenHandler = async () => jsonResponse({ error: 'unexpected_token_request' }, 500)

  const fetchMock: FetchMock = vi.fn(async (input, init) => {
    const url = input instanceof Request ? input.url : String(input)
    requests.push(init === undefined ? { url } : { url, init })
    if (url === `${issuer}/.well-known/openid-configuration`) {
      return jsonResponse(currentMetadata)
    }
    if (url === `${issuer}/v1/oauth/jwks`) {
      return jsonResponse({ keys: [keys.publicJwk] })
    }
    if (url === `${issuer}/v1/oauth/token`) {
      const body = new URLSearchParams(typeof init?.body === 'string' ? init.body : '')
      return tokenHandler(body, url)
    }
    if (url === `${issuer}/v1/oauth/userinfo`) {
      return jsonResponse({ sub: 'user-public-uuid', name: 'Alef User' })
    }
    if (url === `${issuer}/v1/oauth/revoke`) {
      return jsonResponse({})
    }
    return jsonResponse({ error: 'not_found' }, 404)
  })

  const config = {
    issuer,
    clientId,
    redirectUri,
    clientType: 'public',
    scopes: ['openid', 'profile', 'email', 'offline_access'],
    stateStore,
    tokenStore,
    fetch: fetchMock as typeof fetch,
    ...configOverrides,
  } as AlefIdConfig

  return {
    client: new AlefIdClient(config),
    stateStore,
    tokenStore,
    keys,
    fetch: fetchMock,
    setTokenHandler: (handler) => { tokenHandler = handler },
    setMetadata: (value) => { currentMetadata = value },
    requests,
  }
}

export async function beginLogin(harness: Harness): Promise<{ authorizationUrl: URL; state: string; nonce: string }> {
  const authorizationUrl = await harness.client.createAuthorizationUrl()
  const state = authorizationUrl.searchParams.get('state')
  const nonce = authorizationUrl.searchParams.get('nonce')
  if (state === null || nonce === null) throw new Error('Missing test state or nonce')
  return { authorizationUrl, state, nonce }
}

export async function completeLogin(
  harness: Harness,
  claims: JWTPayload = {},
  header: Record<string, unknown> = {},
): Promise<CallbackResult> {
  const { state, nonce } = await beginLogin(harness)
  harness.setTokenHandler(async () => jsonResponse({
    access_token: 'access-token-one',
    token_type: 'Bearer',
    expires_in: 900,
    refresh_token: 'refresh-token-one',
    scope: 'openid profile email offline_access',
    id_token: await signIdToken(harness.keys, nonce, claims, header),
  }))
  return harness.client.handleCallback(`${redirectUri}?code=authorization-code&state=${encodeURIComponent(state)}`)
}
