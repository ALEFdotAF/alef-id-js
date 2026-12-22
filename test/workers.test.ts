import { describe, expect, it, vi } from 'vitest'
import { AlefIdError } from '../src/index.js'
import { requestJson } from '../src/http.js'
import {
  beginLogin,
  completeLogin,
  createHarness,
  jsonResponse,
  redirectUri,
  signIdToken,
  type FetchMock,
} from './helpers.js'

function createWorkersFetch() {
  let inner: FetchMock | undefined
  const calls: RequestInit[] = []
  const fetchImplementation = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    if (init?.redirect === 'error') throw new TypeError('Unsupported redirect mode: error')
    if (init !== undefined && 'cache' in init) throw new TypeError('Unsupported cache mode')
    calls.push(init ?? {})
    if (inner === undefined) throw new Error('Inner fetch mock is not ready')
    return inner(input, init)
  })
  return {
    fetch: fetchImplementation as unknown as typeof globalThis.fetch,
    setInner: (mock: FetchMock) => { inner = mock },
    calls,
  }
}

const baseRequest = {
  url: 'https://identity.alef.test/.well-known/openid-configuration',
  timeoutMs: 1000,
  failureCode: 'discovery_error' as const,
  failureMessage: 'ALEF ID discovery failed.',
}

describe('Cloudflare Workers fetch compatibility', () => {
  it('succeeds with a Workers-like fetch that rejects redirect: error and cache', async () => {
    const fetchImplementation = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      if (init?.redirect === 'error') throw new TypeError('Unsupported redirect mode: error')
      if (init !== undefined && 'cache' in init) throw new TypeError('Unsupported cache mode')
      return jsonResponse({ ok: true })
    })
    const result = await requestJson({
      ...baseRequest,
      fetch: fetchImplementation as unknown as typeof globalThis.fetch,
      init: { cache: 'no-store' },
    })
    expect(result).toEqual({ ok: true })
    expect(fetchImplementation).toHaveBeenCalledOnce()
    const init = fetchImplementation.mock.calls[0]?.[1]
    expect(init?.redirect).toBe('manual')
    expect(init !== undefined && 'cache' in init).toBe(false)
  })

  it('rejects a 3xx redirect response without following it', async () => {
    const fetchImplementation = vi.fn(async () => new Response(null, {
      status: 302,
      headers: { Location: 'https://attacker.example/next' },
    }))
    const failure = await requestJson({
      ...baseRequest,
      fetch: fetchImplementation as unknown as typeof globalThis.fetch,
    }).catch((error: unknown) => error)
    expect(failure).toBeInstanceOf(AlefIdError)
    expect(failure).toMatchObject({ code: 'discovery_error' })
    expect(fetchImplementation).toHaveBeenCalledOnce()
  })

  it('rejects an opaque redirect response', async () => {
    const opaque = { type: 'opaqueredirect', status: 0, ok: false } as Response
    const fetchImplementation = vi.fn(async () => opaque)
    await expect(requestJson({
      ...baseRequest,
      fetch: fetchImplementation as unknown as typeof globalThis.fetch,
    })).rejects.toMatchObject({ code: 'discovery_error' })
    expect(fetchImplementation).toHaveBeenCalledOnce()
  })

  it('completes discovery, token, JWKS, userinfo, refresh, and revoke with a Workers-like fetch', async () => {
    const workers = createWorkersFetch()
    const harness = await createHarness({ fetch: workers.fetch })
    workers.setInner(harness.fetch)

    const login = await completeLogin(harness)
    expect(login.tokens.accessToken).toBe('access-token-one')
    await expect(harness.client.getUserInfo()).resolves.toMatchObject({ sub: 'user-public-uuid' })

    harness.setTokenHandler(async (body) => {
      expect(body.get('grant_type')).toBe('refresh_token')
      return jsonResponse({
        access_token: 'access-token-two',
        token_type: 'Bearer',
        expires_in: 600,
        refresh_token: 'refresh-token-two',
        scope: 'openid profile email offline_access',
      })
    })
    const refreshed = await harness.client.refresh()
    expect(refreshed.accessToken).toBe('access-token-two')
    await harness.client.revoke('refresh_token')

    const urls = harness.requests.map(({ url }) => url)
    expect(urls.some((url) => url.includes('openid-configuration'))).toBe(true)
    expect(urls.some((url) => url.endsWith('/token'))).toBe(true)
    expect(urls.some((url) => url.endsWith('/jwks'))).toBe(true)
    expect(urls.some((url) => url.endsWith('/userinfo'))).toBe(true)
    expect(urls.some((url) => url.endsWith('/revoke'))).toBe(true)
    expect(workers.calls.length).toBeGreaterThanOrEqual(6)
    for (const init of workers.calls) {
      expect(init.redirect).toBe('manual')
      expect('cache' in init).toBe(false)
    }
  })

  it('rejects a redirected JWKS response during ID-token validation', async () => {
    const harness = await createHarness()
    const inner = harness.fetch.getMockImplementation()
    if (inner === undefined) throw new Error('Missing fetch mock implementation')
    harness.fetch.mockImplementation(async (input, init) => {
      const url = input instanceof Request ? input.url : String(input)
      if (url.endsWith('/jwks')) {
        expect(init?.redirect).toBe('manual')
        return new Response(null, { status: 302, headers: { Location: 'https://attacker.example/jwks' } })
      }
      return inner(input, init)
    })

    const { state, nonce } = await beginLogin(harness)
    harness.setTokenHandler(async () => jsonResponse({
      access_token: 'access-token-one',
      token_type: 'Bearer',
      expires_in: 900,
      id_token: await signIdToken(harness.keys, nonce),
    }))
    await expect(harness.client.handleCallback(
      `${redirectUri}?code=authorization-code&state=${encodeURIComponent(state)}`,
    )).rejects.toMatchObject({ code: 'id_token_validation_failed' })
    expect(harness.requests.some(({ url }) => url.includes('attacker.example'))).toBe(false)
  })
})
