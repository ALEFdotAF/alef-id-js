import { AlefIdClient } from '@alefdotaf/id-js'

const metadata = {
  issuer: 'https://identity.alef.test',
  authorization_endpoint: 'https://identity.alef.test/v1/oauth/authorize',
  token_endpoint: 'https://identity.alef.test/v1/oauth/token',
  userinfo_endpoint: 'https://identity.alef.test/v1/oauth/userinfo',
  jwks_uri: 'https://identity.alef.test/v1/oauth/jwks',
  response_types_supported: ['code'],
  grant_types_supported: ['authorization_code', 'refresh_token'],
  code_challenge_methods_supported: ['S256'],
  id_token_signing_alg_values_supported: ['RS256'],
  token_endpoint_auth_methods_supported: ['none'],
}

const client = new AlefIdClient({
  issuer: metadata.issuer,
  clientId: 'clean-js-fixture',
  redirectUri: 'https://app.example.test/callback',
  fetch: async () => new Response(JSON.stringify(metadata), {
    headers: { 'Content-Type': 'application/json' },
  }),
})

const authorizationUrl = await client.createAuthorizationUrl()
if (authorizationUrl.searchParams.get('code_challenge_method') !== 'S256') {
  throw new Error('S256 PKCE was not used')
}
if (await client.getTokens() !== undefined) {
  throw new Error('A clean client unexpectedly contains tokens')
}
console.log('JavaScript packed-artifact fixture passed')
