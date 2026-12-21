import { describe, expectTypeOf, it } from 'vitest'
import type {
  AlefIdConfig,
  AlefIdErrorCode,
  AlefProfile,
  AlefScope,
  AuthorizationTransaction,
  CallbackResult,
  DiscoveryMetadata,
  LoginOptions,
  RequestOptions,
  TokenSet,
} from '../src/index.js'

describe('public TypeScript contracts', () => {
  it('exposes complete config, profile, token, callback, state, scope, and error types', () => {
    expectTypeOf<AlefScope>().toEqualTypeOf<'openid' | 'profile' | 'email' | 'phone' | 'picture' | 'offline_access'>()
    expectTypeOf<AlefProfile['sub']>().toEqualTypeOf<string>()
    expectTypeOf<TokenSet['accessToken']>().toEqualTypeOf<string>()
    expectTypeOf<TokenSet['scope']>().toEqualTypeOf<readonly string[]>()
    expectTypeOf<AuthorizationTransaction['codeVerifier']>().toEqualTypeOf<string>()
    expectTypeOf<CallbackResult['tokens']>().toEqualTypeOf<TokenSet>()
    expectTypeOf<DiscoveryMetadata['jwks_uri']>().toEqualTypeOf<string>()
    expectTypeOf<LoginOptions['prompt']>().toEqualTypeOf<'none' | 'login' | 'consent' | 'select_account' | undefined>()
    expectTypeOf<RequestOptions['signal']>().toEqualTypeOf<AbortSignal | undefined>()
    expectTypeOf<AlefIdErrorCode>().toMatchTypeOf<string>()
    expectTypeOf<AlefIdConfig>().toMatchTypeOf<{ issuer: string; clientId: string; redirectUri: string }>()
  })
})
