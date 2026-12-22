import {
  createRemoteJWKSet,
  customFetch,
  decodeProtectedHeader,
  jwtVerify,
  type RemoteJWKSet,
} from 'jose'
import { AlefIdError } from './errors.js'
import { fetchWithManualRedirect } from './http.js'
import type { AlefIdTokenClaims, DiscoveryMetadata } from './types.js'

export interface IdTokenValidationSettings {
  issuer: string
  audience: string
  nonce: string
  clockToleranceSeconds: number
  maxAgeSeconds: number
}

export function remoteKeySet(
  metadata: DiscoveryMetadata,
  fetchImplementation: typeof globalThis.fetch,
  timeoutMs: number,
): RemoteJWKSet {
  return createRemoteJWKSet(new URL(metadata.jwks_uri), {
    [customFetch]: (url, init) => fetchWithManualRedirect(fetchImplementation, url, init),
    timeoutDuration: timeoutMs,
    cooldownDuration: 30_000,
    cacheMaxAge: 300_000,
    headers: { Accept: 'application/json' },
  })
}

export async function validateIdToken(
  token: string,
  keys: RemoteJWKSet,
  settings: IdTokenValidationSettings,
): Promise<AlefIdTokenClaims> {
  try {
    const header = decodeProtectedHeader(token)
    if (header.alg !== 'RS256' || typeof header.kid !== 'string' || header.kid === '') {
      throw new Error('Unexpected ID token header')
    }
    const { payload } = await jwtVerify(token, keys, {
      issuer: settings.issuer,
      audience: settings.audience,
      algorithms: ['RS256'],
      clockTolerance: settings.clockToleranceSeconds,
      maxTokenAge: settings.maxAgeSeconds,
      requiredClaims: ['exp', 'iat', 'nonce', 'sub'],
    })
    const now = Math.floor(Date.now() / 1000)
    const authorizedParty = payload['azp']
    const invalidAuthorizedParty = (authorizedParty !== undefined && authorizedParty !== settings.audience)
      || (Array.isArray(payload.aud) && payload.aud.length > 1 && authorizedParty !== settings.audience)
    if (payload['nonce'] !== settings.nonce
      || invalidAuthorizedParty
      || typeof payload.sub !== 'string'
      || payload.sub === ''
      || typeof payload.iat !== 'number'
      || typeof payload.exp !== 'number'
      || payload.iat > now + settings.clockToleranceSeconds
      || payload.exp <= payload.iat) {
      throw new Error('Invalid ID token claims')
    }
    return payload as AlefIdTokenClaims
  } catch (error: unknown) {
    throw new AlefIdError(
      'id_token_validation_failed',
      'The ID token failed signature or claims validation.',
      { cause: error },
    )
  }
}
