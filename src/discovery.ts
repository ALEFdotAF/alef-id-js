import { AlefIdError } from './errors.js'
import type { DiscoveryMetadata } from './types.js'

function isLoopback(hostname: string): boolean {
  return ['localhost', '127.0.0.1', '::1', '[::1]'].includes(hostname.toLowerCase())
}

export function secureUrl(value: string, field: string): URL {
  let url: URL
  try {
    url = new URL(value)
  } catch (error: unknown) {
    throw new AlefIdError('configuration_error', `${field} must be an absolute URL.`, { cause: error })
  }
  const secure = url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(url.hostname))
  if (!secure || url.username !== '' || url.password !== '' || url.hash !== '') {
    throw new AlefIdError('configuration_error', `${field} must be HTTPS without credentials or a fragment; HTTP is allowed only on loopback.`)
  }
  return url
}

export function normalizeIssuer(value: string): string {
  const url = secureUrl(value, 'issuer')
  if (url.search !== '') {
    throw new AlefIdError('configuration_error', 'issuer must not contain a query string.')
  }
  return url.href.replace(/\/$/, '')
}

export function discoveryUrl(issuer: string): string {
  const url = new URL(issuer)
  url.pathname = `${url.pathname.replace(/\/$/, '')}/.well-known/openid-configuration`
  url.search = ''
  url.hash = ''
  return url.href
}

function stringValue(record: Record<string, unknown>, key: string): string {
  const value = record[key]
  if (typeof value !== 'string' || value === '') {
    throw new AlefIdError('invalid_metadata', `Discovery metadata has an invalid ${key}.`)
  }
  return value
}

function stringArray(record: Record<string, unknown>, key: string): readonly string[] {
  const value = record[key]
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string')) {
    throw new AlefIdError('invalid_metadata', `Discovery metadata has an invalid ${key}.`)
  }
  return [...value] as string[]
}

function endpoint(record: Record<string, unknown>, key: string): string {
  const value = stringValue(record, key)
  try {
    return secureUrl(value, key).href
  } catch (error: unknown) {
    throw new AlefIdError('invalid_metadata', `Discovery metadata has an invalid ${key}.`, { cause: error })
  }
}

function optionalEndpoint(record: Record<string, unknown>, key: string): string | undefined {
  return record[key] === undefined ? undefined : endpoint(record, key)
}

function supports(values: readonly string[], expected: string, key: string): void {
  if (!values.includes(expected)) {
    throw new AlefIdError('invalid_metadata', `Discovery metadata does not support required ${key} value ${expected}.`)
  }
}

export function parseDiscoveryMetadata(value: unknown, expectedIssuer: string): DiscoveryMetadata {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new AlefIdError('invalid_metadata', 'Discovery metadata must be a JSON object.')
  }
  const record = value as Record<string, unknown>
  if (record['issuer'] !== expectedIssuer) {
    throw new AlefIdError('invalid_metadata', 'Discovery issuer does not exactly match the configured issuer.')
  }
  const responseTypes = stringArray(record, 'response_types_supported')
  const grantTypes = stringArray(record, 'grant_types_supported')
  const challengeMethods = stringArray(record, 'code_challenge_methods_supported')
  const signingAlgorithms = stringArray(record, 'id_token_signing_alg_values_supported')
  supports(responseTypes, 'code', 'response_types_supported')
  supports(grantTypes, 'authorization_code', 'grant_types_supported')
  supports(challengeMethods, 'S256', 'code_challenge_methods_supported')
  supports(signingAlgorithms, 'RS256', 'id_token_signing_alg_values_supported')
  const scopes = record['scopes_supported'] === undefined ? undefined : stringArray(record, 'scopes_supported')
  const revocationEndpoint = optionalEndpoint(record, 'revocation_endpoint')
  const endSessionEndpoint = optionalEndpoint(record, 'end_session_endpoint')
  return {
    issuer: expectedIssuer,
    authorization_endpoint: endpoint(record, 'authorization_endpoint'),
    token_endpoint: endpoint(record, 'token_endpoint'),
    userinfo_endpoint: endpoint(record, 'userinfo_endpoint'),
    jwks_uri: endpoint(record, 'jwks_uri'),
    ...(revocationEndpoint === undefined ? {} : { revocation_endpoint: revocationEndpoint }),
    ...(endSessionEndpoint === undefined ? {} : { end_session_endpoint: endSessionEndpoint }),
    response_types_supported: responseTypes,
    grant_types_supported: grantTypes,
    code_challenge_methods_supported: challengeMethods,
    id_token_signing_alg_values_supported: signingAlgorithms,
    token_endpoint_auth_methods_supported: stringArray(record, 'token_endpoint_auth_methods_supported'),
    ...(scopes === undefined ? {} : { scopes_supported: scopes }),
  }
}
