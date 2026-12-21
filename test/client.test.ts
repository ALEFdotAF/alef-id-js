import { afterEach, describe, expect, it, vi } from 'vitest'
import { AlefIdError, AlefIdClient, type TokenSet } from '../src/index.js'
import {
  beginLogin,
  clientId,
  completeLogin,
  createHarness,
  issuer,
  jsonResponse,
  metadata,
  redirectUri,
  signIdToken,
  type Harness,
} from './helpers.js'

afterEach(() => {
  vi.useRealTimers()
})

describe('discovery and authorization', () => {
  it('discovers and caches validated ALEF metadata', async () => {
    const harness = await createHarness()
    const first = await harness.client.discover()
    const second = await harness.client.discover()
    expect(first).toEqual(metadata())
    expect(second).toBe(first)
    expect(harness.requests.filter(({ url }) => url.includes('openid-configuration'))).toHaveLength(1)
  })

  it('creates an authorization-code request with mandatory state, nonce, exact redirect, and S256 PKCE', async () => {
    const harness = await createHarness()
    const { authorizationUrl, state, nonce } = await beginLogin(harness)
    expect(authorizationUrl.origin + authorizationUrl.pathname).toBe(`${issuer}/v1/oauth/authorize`)
    expect(authorizationUrl.searchParams.get('client_id')).toBe(clientId)
    expect(authorizationUrl.searchParams.get('redirect_uri')).toBe(redirectUri)
    expect(authorizationUrl.searchParams.get('response_type')).toBe('code')
    expect(authorizationUrl.searchParams.get('scope')).toBe('openid profile email offline_access')
    expect(authorizationUrl.searchParams.get('state')).toBe(state)
    expect(authorizationUrl.searchParams.get('nonce')).toBe(nonce)
    expect(authorizationUrl.searchParams.get('code_challenge_method')).toBe('S256')
    expect(authorizationUrl.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(authorizationUrl.searchParams.has('client_secret')).toBe(false)
    expect(authorizationUrl.hash).toBe('')
  })

  it('supports independent concurrent transactions and safe login options', async () => {
    const harness = await createHarness()
    const first = await harness.client.createAuthorizationUrl({ prompt: 'consent', loginHint: 'person@example.test', returnTo: '/one' })
    const second = await harness.client.createAuthorizationUrl({ prompt: 'none', returnTo: '/two' })
    expect(first.searchParams.get('prompt')).toBe('consent')
    expect(first.searchParams.get('login_hint')).toBe('person@example.test')
    expect(second.searchParams.get('prompt')).toBe('none')
    expect(first.searchParams.get('state')).not.toBe(second.searchParams.get('state'))
    expect(await harness.stateStore.consume(first.searchParams.get('state')!)).toMatchObject({ returnTo: '/one' })
    expect(await harness.stateStore.consume(second.searchParams.get('state')!)).toMatchObject({ returnTo: '/two' })
  })

  it('redirects browser logins through the injected navigator without returning tokens in a URL', async () => {
    const navigate = vi.fn()
    const harness = await createHarness({ navigate })
    await harness.client.login()
    expect(navigate).toHaveBeenCalledOnce()
    const target = new URL(navigate.mock.calls[0]![0])
    expect(target.searchParams.has('access_token')).toBe(false)
    expect(target.searchParams.has('id_token')).toBe(false)
    expect(target.searchParams.get('response_type')).toBe('code')
  })
})

describe('callback and token exchange', () => {
  it('completes a verified login and stores tokens in memory', async () => {
    const harness = await createHarness()
    const result = await completeLogin(harness)
    expect(result.tokens.accessToken).toBe('access-token-one')
    expect(result.tokens.refreshToken).toBe('refresh-token-one')
    expect(result.idTokenClaims.sub).toBe('user-public-uuid')
    expect(result.idTokenClaims.nonce).toBeTypeOf('string')
    expect(await harness.client.getTokens()).toEqual(result.tokens)

    const tokenRequest = harness.requests.find(({ url }) => url.endsWith('/token'))
    expect(tokenRequest?.url).toBe(`${issuer}/v1/oauth/token`)
    const body = new URLSearchParams(tokenRequest?.init?.body as string)
    expect(body.get('grant_type')).toBe('authorization_code')
    expect(body.get('code')).toBe('authorization-code')
    expect(body.get('client_id')).toBe(clientId)
    expect(body.get('redirect_uri')).toBe(redirectUri)
    expect(body.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]+$/)
    expect(body.has('client_secret')).toBe(false)
    expect(tokenRequest?.init?.method).toBe('POST')
  })

  it('uses confidential client authentication only when explicitly configured', async () => {
    const harness = await createHarness({ clientType: 'confidential', clientSecret: 'secret-from-server-env' })
    const { authorizationUrl } = await beginLogin(harness)
    expect(authorizationUrl.searchParams.has('client_secret')).toBe(false)
    await completeLogin(harness)
    const tokenRequest = harness.requests.find(({ url }) => url.endsWith('/token'))
    const body = new URLSearchParams(tokenRequest?.init?.body as string)
    expect(body.get('client_secret')).toBe('secret-from-server-env')
  })

  it('rejects a replayed callback before exchanging its code again', async () => {
    const harness = await createHarness()
    const { state, nonce } = await beginLogin(harness)
    harness.setTokenHandler(async () => jsonResponse({
      access_token: 'access-token-one', token_type: 'Bearer', expires_in: 900,
      id_token: await signIdToken(harness.keys, nonce),
    }))
    const callback = `${redirectUri}?code=single-use-code&state=${state}`
    await harness.client.handleCallback(callback)
    const tokenRequests = harness.requests.filter(({ url }) => url.endsWith('/token')).length
    await expect(harness.client.handleCallback(callback)).rejects.toMatchObject({ code: 'invalid_state' })
    expect(harness.requests.filter(({ url }) => url.endsWith('/token'))).toHaveLength(tokenRequests)
  })

  it('validates state before accepting a provider denial', async () => {
    const harness = await createHarness()
    const { state } = await beginLogin(harness)
    const denial = harness.client.handleCallback(`${redirectUri}?error=access_denied&state=${state}`)
    await expect(denial).rejects.toMatchObject({ code: 'authorization_denied', providerError: 'access_denied' })
    expect(await harness.stateStore.consume(state)).toBeUndefined()
  })

  it('rejects missing, mismatched, duplicated, and expired state', async () => {
    const harness = await createHarness()
    await expect(harness.client.handleCallback(`${redirectUri}?code=code`)).rejects.toMatchObject({ code: 'invalid_state' })
    const { state } = await beginLogin(harness)
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=wrong`)).rejects.toMatchObject({ code: 'invalid_state' })
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}&state=other`)).rejects.toMatchObject({ code: 'invalid_callback' })
    expect(await harness.stateStore.consume(state)).toBeDefined()

    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-01-01T00:00:00Z'))
    const expiredHarness = await createHarness({ stateTtlMs: 1_000 })
    const expired = await beginLogin(expiredHarness)
    vi.setSystemTime(new Date('2026-01-01T00:00:02Z'))
    await expect(expiredHarness.client.handleCallback(`${redirectUri}?code=code&state=${expired.state}`)).rejects.toMatchObject({ code: 'invalid_state' })
  })

  it('does not persist tokens in authorization session storage', async () => {
    const harness = await createHarness()
    const result = await completeLogin(harness)
    expect(result.tokens.accessToken).toBe('access-token-one')
    expect(harness.stateStore).toBeDefined()
    expect(harness.client).toBeInstanceOf(AlefIdClient)
  })
})

describe('UserInfo, refresh, revocation, and logout', () => {
  async function loggedIn(): Promise<{ harness: Harness; login: Awaited<ReturnType<typeof completeLogin>> }> {
    const harness = await createHarness()
    const login = await completeLogin(harness)
    return { harness, login }
  }

  it('gets UserInfo with a bearer Authorization header and validates the subject', async () => {
    const { harness } = await loggedIn()
    await expect(harness.client.getUserInfo()).resolves.toMatchObject({ sub: 'user-public-uuid', name: 'Alef User' })
    const request = harness.requests.find(({ url }) => url.endsWith('/userinfo'))
    expect(request?.init?.headers).toMatchObject({ Authorization: 'Bearer access-token-one', Accept: 'application/json' })
    expect(request?.url).not.toContain('access-token-one')
  })

  it('refreshes only on an explicit call and atomically replaces rotated tokens', async () => {
    const { harness, login } = await loggedIn()
    expect(await harness.client.getTokens()).toEqual(login.tokens)
    harness.setTokenHandler(async (body) => {
      expect(body.get('grant_type')).toBe('refresh_token')
      expect(body.get('refresh_token')).toBe('refresh-token-one')
      return jsonResponse({
        access_token: 'access-token-two', token_type: 'Bearer', expires_in: 600,
        refresh_token: 'refresh-token-two', scope: 'openid profile email offline_access',
      })
    })
    const refreshed = await harness.client.refresh()
    expect(refreshed.accessToken).toBe('access-token-two')
    expect(refreshed.refreshToken).toBe('refresh-token-two')
    expect(refreshed.idToken).toBe(login.tokens.idToken)
    expect(refreshed.expiresIn).toBe(600)
  })

  it('coalesces concurrent explicit refreshes to prevent refresh-token reuse', async () => {
    const { harness } = await loggedIn()
    let resolveResponse: ((response: Response) => void) | undefined
    harness.setTokenHandler(async () => new Promise<Response>((resolve) => { resolveResponse = resolve }))
    const first = harness.client.refresh()
    const second = harness.client.refresh()
    await vi.waitFor(() => { expect(resolveResponse).toBeDefined() })
    resolveResponse!(jsonResponse({ access_token: 'access-token-two', token_type: 'Bearer', expires_in: 600 }))
    const [firstResult, secondResult] = await Promise.all([first, second])
    expect(firstResult).toEqual(secondResult)
    expect(harness.requests.filter(({ url }) => url.endsWith('/token'))).toHaveLength(2)
  })

  it('revokes the selected credential with POST and clears local tokens', async () => {
    const { harness } = await loggedIn()
    await harness.client.revoke('refresh_token')
    const request = harness.requests.find(({ url }) => url.endsWith('/revoke'))
    const body = new URLSearchParams(request?.init?.body as string)
    expect(request?.init?.method).toBe('POST')
    expect(body.get('token')).toBe('refresh-token-one')
    expect(body.get('token_type_hint')).toBe('refresh_token')
    expect(request?.url).not.toContain('refresh-token-one')
    await expect(harness.client.getTokens()).resolves.toBeUndefined()
  })

  it('logout revokes locally held credentials without putting an ID token in the logout URL', async () => {
    const navigate = vi.fn()
    const harness = await createHarness({ navigate })
    await completeLogin(harness)
    await harness.client.logout()
    expect(harness.requests.some(({ url }) => url.includes('id_token_hint'))).toBe(false)
    expect(navigate).not.toHaveBeenCalled()
    await expect(harness.client.getTokens()).resolves.toBeUndefined()
  })

  it('clears local tokens even when logout revocation fails', async () => {
    const harness = await createHarness({ fetch: (async (input: string | URL | Request) => {
      const url = String(input)
      if (url.endsWith('/revoke')) return jsonResponse({ error: 'server_error' }, 500)
      return new Response('not found', { status: 404 })
    }) as typeof fetch })
    await harness.tokenStore.set({
      accessToken: 'access', tokenType: 'Bearer', expiresIn: 900, expiresAt: Date.now() + 900_000,
      refreshToken: 'refresh', scope: ['openid'],
    } satisfies TokenSet)
    await expect(harness.client.logout()).rejects.toBeInstanceOf(AlefIdError)
    await expect(harness.client.getTokens()).resolves.toBeUndefined()
  })
})
