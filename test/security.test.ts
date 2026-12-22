import { describe, expect, it } from 'vitest'
import { AlefIdClient, type AlefIdConfig } from '../src/index.js'
import {
  beginLogin,
  clientId,
  completeLogin,
  createHarness,
  createTestKeys,
  issuer,
  jsonResponse,
  metadata,
  redirectUri,
  signIdToken,
  type Harness,
} from './helpers.js'

function expectLoginError(harness: Harness, claims = {}, header = {}): Promise<unknown> {
  return beginLogin(harness).then(({ state, nonce }) => {
    harness.setTokenHandler(async () => jsonResponse({
      access_token: 'sensitive-access-token', token_type: 'Bearer', expires_in: 900,
      id_token: await signIdToken(harness.keys, nonce, claims, header),
    }))
    return harness.client.handleCallback(`${redirectUri}?code=sensitive-code&state=${state}`)
  })
}

describe('JWT and JWKS validation', () => {
  it.each([
    ['issuer', { iss: 'https://attacker.test' }, {}],
    ['audience', { aud: 'another-client' }, {}],
    ['nonce', { nonce: 'attacker-selected-nonce' }, {}],
    ['missing kid', {}, { kid: undefined }],
    ['empty subject', { sub: '' }, {}],
    ['non-string subject', { sub: 123 }, {}],
  ])('rejects an invalid %s', async (_name, claims, header) => {
    const harness = await createHarness()
    await expect(expectLoginError(harness, claims, header))
      .rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })

  it('rejects a non-RS256 algorithm', async () => {
    const harness = await createHarness()
    const rs384Keys = await createTestKeys('key-1', 'RS384')
    const { state, nonce } = await beginLogin(harness)
    const forged = await signIdToken(rs384Keys, nonce, {}, { alg: 'RS384' })
    harness.setTokenHandler(async () => jsonResponse({
      access_token: 'access', token_type: 'Bearer', expires_in: 900, id_token: forged,
    }))
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}`))
      .rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })

  it('rejects an expired token', async () => {
    const harness = await createHarness()
    await expect(expectLoginError(harness, { exp: Math.floor(Date.now() / 1000) - 120 }))
      .rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })

  it('rejects a future iat beyond clock tolerance', async () => {
    const harness = await createHarness()
    await expect(expectLoginError(harness, { iat: Math.floor(Date.now() / 1000) + 300 }))
      .rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })

  it('rejects a missing subject', async () => {
    const harness = await createHarness()
    const { state, nonce } = await beginLogin(harness)
    const token = await signIdToken(harness.keys, nonce)
    const [, payload] = token.split('.')
    const claims = JSON.parse(Buffer.from(payload!, 'base64url').toString('utf8')) as Record<string, unknown>
    delete claims['sub']
    const { SignJWT } = await import('jose')
    const withoutSub = await new SignJWT(claims).setProtectedHeader({ alg: 'RS256', kid: 'key-1' }).sign(harness.keys.privateKey)
    harness.setTokenHandler(async () => jsonResponse({ access_token: 'access', token_type: 'Bearer', expires_in: 900, id_token: withoutSub }))
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}`)).rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })

  it('rejects a missing iat', async () => {
    const harness = await createHarness()
    const { state, nonce } = await beginLogin(harness)
    const token = await signIdToken(harness.keys, nonce)
    const [head, payload] = token.split('.')
    const claims = JSON.parse(Buffer.from(payload!, 'base64url').toString('utf8')) as Record<string, unknown>
    delete claims['iat']
    const { SignJWT } = await import('jose')
    const withoutIat = await new SignJWT(claims).setProtectedHeader({ alg: 'RS256', kid: 'key-1' }).sign(harness.keys.privateKey)
    harness.setTokenHandler(async () => jsonResponse({ access_token: 'access', token_type: 'Bearer', expires_in: 900, id_token: withoutIat }))
    expect(head).toBeTypeOf('string')
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}`)).rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })

  it('rejects an unknown kid without accepting a different key', async () => {
    const harness = await createHarness()
    await expect(expectLoginError(harness, {}, { kid: 'unknown-key' }))
      .rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })

  it('rejects a token signed by an untrusted key', async () => {
    const harness = await createHarness()
    const attacker = await createTestKeys()
    const { state, nonce } = await beginLogin(harness)
    const forged = await signIdToken(attacker, nonce)
    harness.setTokenHandler(async () => jsonResponse({ access_token: 'access', token_type: 'Bearer', expires_in: 900, id_token: forged }))
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}`)).rejects.toMatchObject({ code: 'id_token_validation_failed' })
  })
})

describe('metadata, callback, and configuration hardening', () => {
  it.each([
    ['issuer', { issuer: 'https://attacker.test' }],
    ['S256 support', { code_challenge_methods_supported: ['plain'] }],
    ['response type', { response_types_supported: ['token'] }],
    ['signing algorithm', { id_token_signing_alg_values_supported: ['none'] }],
  ])('fails closed on untrusted discovery %s', async (_name, override) => {
    const harness = await createHarness()
    harness.setMetadata(metadata(override))
    await expect(harness.client.discover()).rejects.toMatchObject({ code: 'invalid_metadata' })
  })

  it.each([
    ['host', `https://attacker.test/oauth/callback?code=code&state=`],
    ['path', `https://app.example.test/other?code=code&state=`],
    ['scheme', `http://app.example.test/oauth/callback?code=code&state=`],
  ])('rejects a callback with a different redirect %s', async (_name, prefix) => {
    const harness = await createHarness()
    const { state } = await beginLogin(harness)
    await expect(harness.client.handleCallback(`${prefix}${state}`)).rejects.toMatchObject({ code: 'invalid_callback' })
  })

  it('rejects fragments, duplicate codes, and unexpected fixed-query changes', async () => {
    const harness = await createHarness()
    const { state } = await beginLogin(harness)
    await expect(harness.client.handleCallback(`${redirectUri}?code=one&code=two&state=${state}`)).rejects.toMatchObject({ code: 'invalid_callback' })
    await expect(harness.client.handleCallback(`${redirectUri}?code=code&state=${state}#access_token=leak`)).rejects.toMatchObject({ code: 'invalid_callback' })
  })

  it('rejects insecure issuer and redirect URLs outside loopback development', () => {
    const base = { issuer, clientId, redirectUri, clientType: 'public' } as const
    expect(() => new AlefIdClient({ ...base, issuer: 'http://identity.alef.test' })).toThrowError(expect.objectContaining({ code: 'configuration_error' }))
    expect(() => new AlefIdClient({ ...base, redirectUri: 'http://app.example.test/callback' })).toThrowError(expect.objectContaining({ code: 'configuration_error' }))
    expect(() => new AlefIdClient({ ...base, issuer: 'http://localhost:8080', redirectUri: 'http://127.0.0.1:3000/callback' })).not.toThrow()
  })

  it('requires openid and forbids a client secret on public clients at runtime', () => {
    const base = { issuer, clientId, redirectUri }
    expect(() => new AlefIdClient({ ...base, clientType: 'public', scopes: ['profile'] })).toThrowError(expect.objectContaining({ code: 'configuration_error' }))
    const unsafe = { ...base, clientType: 'public', clientSecret: 'must-not-be-here' } as unknown as AlefIdConfig
    expect(() => new AlefIdClient(unsafe)).toThrowError(expect.objectContaining({ code: 'configuration_error' }))
  })

  it('does not include token endpoint response contents or credentials in thrown errors', async () => {
    const harness = await createHarness()
    const { state } = await beginLogin(harness)
    harness.setTokenHandler(async () => jsonResponse({ error: 'invalid_grant', error_description: 'do-not-echo-sensitive-access-token' }, 400))
    let thrown: unknown
    try {
      await harness.client.handleCallback(`${redirectUri}?code=sensitive-code&state=${state}`)
    } catch (error: unknown) {
      thrown = error
    }
    expect(thrown).toMatchObject({ code: 'token_exchange_failed', providerError: 'invalid_grant', status: 400 })
    expect(JSON.stringify(thrown)).not.toContain('sensitive-code')
    expect(JSON.stringify(thrown)).not.toContain('do-not-echo-sensitive-access-token')
  })
})

describe('resource and credential failure handling', () => {
  it('rejects UserInfo whose subject differs from the verified ID token', async () => {
    const harness = await createHarness()
    await completeLogin(harness)
    const originalFetch = harness.fetch.getMockImplementation()
    harness.fetch.mockImplementation(async (input, init) => {
      if (String(input).endsWith('/userinfo')) return jsonResponse({ sub: 'different-user' })
      return originalFetch!(input, init)
    })
    await expect(harness.client.getUserInfo()).rejects.toMatchObject({ code: 'userinfo_failed' })
  })

  it('requires an access token for UserInfo and a refresh token for refresh', async () => {
    const harness = await createHarness()
    await expect(harness.client.getUserInfo()).rejects.toMatchObject({ code: 'missing_token' })
    await expect(harness.client.refresh()).rejects.toMatchObject({ code: 'missing_token' })
  })

  it('does not silently retry an aborted HTTP request', async () => {
    const abort = new AbortController()
    abort.abort()
    const harness = await createHarness()
    await expect(harness.client.discover({ signal: abort.signal })).rejects.toMatchObject({ code: 'discovery_error' })
    expect(harness.fetch).not.toHaveBeenCalled()
  })

  it('validates a refreshed ID token against the original nonce', async () => {
    const harness = await createHarness()
    const login = await completeLogin(harness)
    harness.setTokenHandler(async () => jsonResponse({
      access_token: 'access-token-two', token_type: 'Bearer', expires_in: 600,
      id_token: await signIdToken(harness.keys, 'different-nonce'),
    }))
    await expect(harness.client.refresh()).rejects.toMatchObject({ code: 'id_token_validation_failed' })
    expect(login.tokens.idToken).toBeTypeOf('string')
  })
})
