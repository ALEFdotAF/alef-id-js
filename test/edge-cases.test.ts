import { afterEach, describe, expect, it, vi } from 'vitest'
import { AlefIdClient } from '../src/index.js'
import {
  beginLogin,
  clientId,
  completeLogin,
  createHarness,
  issuer,
  jsonResponse,
  redirectUri,
  signIdToken,
} from './helpers.js'

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('token response and client authentication boundaries', () => {
  it.each([
    ['missing access token', {}],
    ['wrong token type', { access_token: 'access', token_type: 'MAC', expires_in: 900 }],
    ['invalid expiry', { access_token: 'access', token_type: 'Bearer', expires_in: 0 }],
    ['missing ID token', { access_token: 'access', token_type: 'Bearer', expires_in: 900 }],
  ])('rejects %s', async (_name, response) => {
    const harness = await createHarness()
    const { state } = await beginLogin(harness)
    harness.setTokenHandler(async () => jsonResponse(response))
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}`))
      .rejects.toMatchObject({ code: 'invalid_token_response' })
  })

  it('uses correctly form-encoded client_secret_basic credentials without putting the secret in a URL or form', async () => {
    const harness = await createHarness({
      clientType: 'confidential',
      clientSecret: 'server secret:+/',
      tokenEndpointAuthMethod: 'client_secret_basic',
    })
    const { authorizationUrl } = await beginLogin(harness)
    expect(authorizationUrl.href).not.toContain('server')
    await completeLogin(harness)
    const request = harness.requests.filter(({ url }) => url.endsWith('/token')).at(-1)
    const headers = request?.init?.headers as Record<string, string>
    const formEncode = (value: string): string => new URLSearchParams({ value }).toString().slice('value='.length)
    const encoded = Buffer.from(`${formEncode(clientId)}:${formEncode('server secret:+/')}`).toString('base64')
    expect(headers['Authorization']).toBe(`Basic ${encoded}`)
    expect(request?.url).not.toContain('server')
    expect(String(request?.init?.body)).not.toContain('client_secret')
  })

  it('supports local-only logout without network traffic', async () => {
    const harness = await createHarness()
    await completeLogin(harness)
    const requestCount = harness.requests.length
    await harness.client.logout({ revoke: false })
    expect(harness.requests).toHaveLength(requestCount)
    await expect(harness.client.getTokens()).resolves.toBeUndefined()
  })
})

describe('default browser storage', () => {
  it('uses session storage only for transactions and never touches persistent token storage', async () => {
    const values = new Map<string, string>()
    const sessionStorage = {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => { values.set(key, value) },
      removeItem: (key: string) => { values.delete(key) },
    }
    const localStorage = {
      getItem: vi.fn(() => { throw new Error('persistent storage must not be read') }),
      setItem: vi.fn(),
      removeItem: vi.fn(),
    }
    vi.stubGlobal('window', { sessionStorage, localStorage, location: { assign: vi.fn() } })
    const harness = await createHarness({ stateStore: undefined, tokenStore: undefined })
    await completeLogin(harness)
    expect(localStorage.getItem).not.toHaveBeenCalled()
    expect(localStorage.setItem).not.toHaveBeenCalled()
    expect(values.size).toBe(0)
    await expect(harness.client.getTokens()).resolves.toMatchObject({ accessToken: 'access-token-one' })
  })
})

describe('additional OIDC audience restrictions', () => {
  it('rejects a mismatched authorized party', async () => {
    const harness = await createHarness()
    const { state, nonce } = await beginLogin(harness)
    const idToken = await signIdToken(harness.keys, nonce, { azp: 'another-client' })
    harness.setTokenHandler(async () => jsonResponse({
      access_token: 'access', token_type: 'Bearer', expires_in: 900, id_token: idToken,
    }))
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}`))
      .rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })

  it('requires the client as authorized party when multiple audiences are present', async () => {
    const harness = await createHarness()
    const { state, nonce } = await beginLogin(harness)
    const idToken = await signIdToken(harness.keys, nonce, { aud: [clientId, 'another-audience'] })
    harness.setTokenHandler(async () => jsonResponse({
      access_token: 'access', token_type: 'Bearer', expires_in: 900, id_token: idToken,
    }))
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}`))
      .rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })

  it('accepts a matching authorized party for multiple audiences', async () => {
    const harness = await createHarness()
    const result = await completeLogin(harness, { aud: [clientId, 'another-audience'], azp: clientId })
    expect(result.idTokenClaims['azp']).toBe(clientId)
  })
})

describe('scope containment', () => {
  it('rejects callback scopes broader than requested', async () => {
    const harness = await createHarness()
    const { state, nonce } = await beginLogin(harness)
    const idToken = await signIdToken(harness.keys, nonce)
    harness.setTokenHandler(async () => jsonResponse({
      access_token: 'access', token_type: 'Bearer', expires_in: 900, id_token: idToken,
      scope: 'openid profile email offline_access admin',
    }))
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}`))
      .rejects.toMatchObject({ code: 'invalid_token_response' })
  })

  it('rejects refresh responses that expand the granted scopes', async () => {
    const harness = await createHarness()
    await completeLogin(harness)
    harness.setTokenHandler(async () => jsonResponse({
      access_token: 'access-two', token_type: 'Bearer', expires_in: 600,
      scope: 'openid profile email offline_access admin',
    }))
    await expect(harness.client.refresh()).rejects.toMatchObject({ code: 'invalid_token_response' })
  })
})

describe('Node.js public-client construction', () => {
  it('requires no secret or browser global', () => {
    expect(() => new AlefIdClient({ issuer, clientId, redirectUri })).not.toThrow()
  })
})
