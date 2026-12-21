import { describe, expect, it } from 'vitest'
import { createCodeChallenge, createCodeVerifier, createRandomValue } from '../src/crypto.js'

describe('WebCrypto authorization material', () => {
  it('generates high-entropy, URL-safe independent values', () => {
    const state = createRandomValue()
    const otherState = createRandomValue()
    expect(state).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(otherState).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(state).not.toBe(otherState)
  })

  it('creates RFC 7636 verifiers and S256 challenges', async () => {
    const verifier = createCodeVerifier()
    expect(verifier.length).toBeGreaterThanOrEqual(43)
    expect(verifier.length).toBeLessThanOrEqual(128)
    expect(verifier).toMatch(/^[A-Za-z0-9_-]+$/)
    await expect(createCodeChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'))
      .resolves.toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
    await expect(createCodeChallenge(verifier)).resolves.not.toBe(verifier)
  })
})
