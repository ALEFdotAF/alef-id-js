import {
  AlefIdClient,
  MemoryTokenStore,
  type AlefIdConfig,
  type AlefProfile,
  type AlefScope,
  type TokenSet,
} from '@alefdotaf/id-js'

const scopes = ['openid', 'profile'] as const satisfies readonly AlefScope[]
const config = {
  issuer: 'https://identity.alef.test',
  clientId: 'clean-ts-fixture',
  redirectUri: 'https://app.example.test/callback',
  scopes,
  tokenStore: new MemoryTokenStore(),
} satisfies AlefIdConfig

const client = new AlefIdClient(config)
const emptyTokens: TokenSet | undefined = await client.getTokens()
if (emptyTokens !== undefined) throw new Error('Unexpected tokens')

const profile: AlefProfile = { sub: 'public-user-uuid', name: 'Fixture User' }
if (profile.sub !== 'public-user-uuid') throw new Error('Profile contract failed')
console.log('TypeScript packed-artifact fixture passed')
