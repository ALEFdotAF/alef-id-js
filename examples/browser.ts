import { AlefIdClient } from '@alefdotaf/id-js'

const alefId = new AlefIdClient({
  issuer: 'https://id.api.alef.af',
  clientId: 'your-public-client-id',
  redirectUri: 'https://alef.af/oauth/callback',
  scopes: ['openid', 'profile', 'email'],
})

export async function signIn(): Promise<void> {
  await alefId.login({ returnTo: '/dashboard' })
}

export async function completeSignIn(): Promise<string> {
  const result = await alefId.handleCallback()
  window.history.replaceState(null, '', '/oauth/callback')
  return result.idTokenClaims.sub
}
