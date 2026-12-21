import { AlefIdClient } from '@alefdotaf/id-js'

const clientSecret = process.env['ALEF_CLIENT_SECRET']
const issuer = process.env['ALEF_ID_ISSUER']
const clientId = process.env['ALEF_ID_CLIENT_ID']
if (clientSecret === undefined || issuer === undefined || clientId === undefined) {
  throw new Error('Server-provided ALEF_ID_ISSUER, ALEF_ID_CLIENT_ID, and ALEF_CLIENT_SECRET are required')
}

const alefId = new AlefIdClient({
  issuer,
  clientId,
  clientSecret,
  clientType: 'confidential',
  tokenEndpointAuthMethod: 'client_secret_basic',
  redirectUri: 'https://api.alef.af/oauth/callback',
})

export async function authorizationRedirect(): Promise<string> {
  return (await alefId.createAuthorizationUrl()).href
}

export async function exchangeCallback(absoluteCallbackUrl: string): Promise<string> {
  const result = await alefId.handleCallback(absoluteCallbackUrl)
  return result.idTokenClaims.sub
}
