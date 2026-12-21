import { base64url } from 'jose'
import { AlefIdError } from './errors.js'

function cryptoApi(): Crypto {
  if (globalThis.crypto === undefined) {
    throw new AlefIdError('crypto_unavailable', 'WebCrypto is required for ALEF ID authorization.')
  }
  return globalThis.crypto
}

export function createRandomValue(): string {
  const bytes = new Uint8Array(32)
  cryptoApi().getRandomValues(bytes)
  return base64url.encode(bytes)
}

export function createCodeVerifier(): string {
  const bytes = new Uint8Array(64)
  cryptoApi().getRandomValues(bytes)
  return base64url.encode(bytes)
}

export async function createCodeChallenge(verifier: string): Promise<string> {
  const digest = await cryptoApi().subtle.digest('SHA-256', new TextEncoder().encode(verifier))
  return base64url.encode(new Uint8Array(digest))
}
