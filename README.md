# ALEF ID JavaScript SDK — `@alefdotaf/id-js` (0.1.0)

**Package:** `@alefdotaf/id-js` · **Version:** `0.1.0` · **Runtime:** Browser and Node.js 20.19+ · **License:** MIT

> **Status:** Local source and unit-test deliverable. Live ALEF ID interoperability, OIDC certification, and public package-registry publication are not claimed; see the verification and live-integration sections below.

## Package details

| Field | Value |
| --- | --- |
| Package | `@alefdotaf/id-js` |
| Version | `0.1.0` |
| Runtime | Browser and Node.js 20.19+ |
| Product | ALEF ID OAuth 2.0 / OpenID Connect |
| Repository | `https://github.com/ALEFdotAF/alef-id-js` |
| Brand and login elements | [`BRAND.md`](https://github.com/ALEFdotAF/alef-id-js/blob/main/BRAND.md) |
| License | MIT |

## Contents

- [Install](#install)
- [Browser public client](#browser-public-client)
  - [Browser storage defaults](#browser-storage-defaults)
- [UserInfo and explicit token lifecycle](#userinfo-and-explicit-token-lifecycle)
- [Node.js and confidential server clients](#nodejs-and-confidential-server-clients)
- [Scopes](#scopes)
- [Configuration](#configuration)
- [Errors](#errors)
- [Public types](#public-types)
- [Verification](#verification)
- [Live integration status](#live-integration-status)

## Install

```sh
npm install @alefdotaf/id-js
```

The package includes JavaScript, source maps, and complete TypeScript declarations. CommonJS is not supported in this release.

## Browser public client

Register the exact callback with ALEF ID before starting a login. Public clients use PKCE and never have a client secret.

```ts
import { AlefIdClient } from '@alefdotaf/id-js'

const alefId = new AlefIdClient({
  issuer: 'https://id.api.alef.af',
  clientId: 'your-public-client-id',
  redirectUri: 'https://alef.af/oauth/callback',
  scopes: ['openid', 'profile', 'email', 'offline_access'],
})

// Sign-in button:
await alefId.login({ returnTo: '/dashboard' })

// Exact registered callback route:
const result = await alefId.handleCallback()
window.history.replaceState(null, '', '/oauth/callback')

// Allowlist this application value before navigating; do not treat it as an authorization decision.
if (result.returnTo === '/dashboard') window.location.assign('/dashboard')
```

`handleCallback()` consumes the transaction before exchanging the code, making callback replay fail closed. It validates exact redirect matching, state, S256 PKCE, and the ID token's RS256 signature, `kid`, issuer, audience, authorized party, expiry, `iat`, and nonce. Returned scopes may not exceed the requested or previously granted set. Authorization codes and tokens must never be logged.

### Browser storage defaults

- Tokens are held in `MemoryTokenStore`; they are not written to `localStorage`, `sessionStorage`, IndexedDB, or cookies.
- Authorization transactions use `sessionStorage` in a browser so a full-page redirect can complete. A record contains only state, nonce, PKCE verifier, exact redirect, creation time, and optional application return path. It is deleted when consumed.
- Node.js defaults to in-memory authorization state. Supply an appropriate server-side `AuthorizationStateStore` when requests are handled by different processes.
- Tokens disappear on browser reload by design. Do not replace the default with persistent browser storage unless the application has a separately reviewed threat model.

## UserInfo and explicit token lifecycle

```ts
const profile = await alefId.getUserInfo()

const refreshed = await alefId.refresh() // Requires a refresh token; never runs automatically.
await alefId.revoke('access_token')       // Clears this client's local token set after success.

await alefId.logout()                     // Revokes refresh token when present, then clears local state.
await alefId.logout({ revoke: false })    // Local-only logout.
```

Concurrent `refresh()` calls on one client share a single request to avoid refresh-token reuse. ALEF rotates refresh tokens; applications must persist a server-side session only through their own reviewed backend design.

`logout()` deliberately does not redirect to ALEF's interactive end-session endpoint. The current central endpoint requires an `id_token_hint` query parameter, while this SDK does not place ID tokens in URLs. Consequently, this method does **not** clear the user's central ALEF SSO cookie.

## Node.js and confidential server clients

Use `createAuthorizationUrl()` and pass an absolute callback URL to `handleCallback()` in a server route. `login()` is browser-only unless a `navigate` adapter is explicitly supplied.

A confidential client secret must come from the server's secret manager or environment and must never be shipped to a browser or committed to source control:

```ts
import { AlefIdClient } from '@alefdotaf/id-js'

const clientSecret = process.env.ALEF_CLIENT_SECRET
if (clientSecret === undefined) throw new Error('ALEF_CLIENT_SECRET is not configured')

const alefId = new AlefIdClient({
  issuer: process.env.ALEF_ID_ISSUER ?? 'https://id.api.alef.af',
  clientId: process.env.ALEF_ID_CLIENT_ID ?? 'your-server-client-id',
  clientSecret,
  clientType: 'confidential',
  tokenEndpointAuthMethod: 'client_secret_basic',
  redirectUri: 'https://api.alef.af/oauth/callback',
})

const authorizationUrl = await alefId.createAuthorizationUrl()
// Redirect the user to authorizationUrl.href from an HTTP response.

const result = await alefId.handleCallback('https://api.alef.af/oauth/callback?code=...&state=...')
console.log(result.idTokenClaims.sub) // Do not log result.tokens, authorization codes, or client secrets.
```

Public Node.js clients omit `clientType` and `clientSecret`. The type system rejects `clientSecret` on a correctly typed public config, and the constructor also enforces this at runtime.

## Scopes

`AlefScope` covers the ALEF M3 scope set:

- `openid` (required)
- `profile`
- `email`
- `phone`
- `picture`
- `offline_access` (required for new refresh-token issuance)

The default is `openid profile email`.

## Configuration

| Option | Default | Purpose |
| --- | --- | --- |
| `issuer` | required | Exact expected issuer; HTTPS except loopback HTTP development. |
| `clientId` | required | Registered ALEF OAuth client ID. |
| `redirectUri` | required | Exact registered callback; HTTPS except loopback HTTP development. |
| `clientType` | `public` | `public` or server-only `confidential`. |
| `scopes` | `openid profile email` | Unique ALEF scopes, including mandatory `openid`. |
| `stateStore` | browser session / Node memory | Single-use authorization transaction adapter. |
| `tokenStore` | `MemoryTokenStore` | Token adapter; no persistent default. |
| `requestTimeoutMs` | `10000` | Discovery, token, resource, revocation, and JWKS timeout. |
| `stateTtlMs` | `600000` | Maximum authorization transaction age. |
| `clockToleranceSeconds` | `30` | Allowed JWT clock skew. |
| `maxIdTokenAgeSeconds` | `900` | Maximum age since `iat`. |
| `fetch` | platform `fetch` | Optional compatible Fetch API adapter. |
| `navigate` | `window.location.assign` | Optional browser/native navigation adapter. |

Every outbound API accepts an `AbortSignal` where applicable. Discovery metadata and remote JWKS are cached; `jose` handles key selection and cache cooldown. Unknown keys fail validation.

All outbound requests (discovery, token, UserInfo, JWKS, and revocation) use `redirect: 'manual'`, omit `cache`, and reject 3xx or opaque-redirect responses. Redirects are never followed, and the SDK works on Cloudflare Workers without an application-level fetch wrapper.

## Errors

All expected SDK failures use `AlefIdError` with a stable `code`, optional HTTP `status`, and optional sanitized OAuth `providerError`. Server response descriptions, callback codes, tokens, and secrets are not copied into SDK error messages. The `cause` is available for controlled server diagnostics, but applications must not log untrusted callback or token data.

```ts
import { AlefIdError } from '@alefdotaf/id-js'

try {
  await alefId.refresh()
} catch (error: unknown) {
  if (error instanceof AlefIdError) {
    console.error('ALEF ID operation failed:', error.code)
  }
}
```

## Public types

The root export includes `AlefIdConfig`, public/confidential config variants, `AlefProfile`, `AlefScope`, `TokenSet`, `AlefIdTokenClaims`, `AuthorizationTransaction`, `AuthorizationStateStore`, `TokenStore`, `DiscoveryMetadata`, `LoginOptions`, `CallbackResult`, request/logout options, revocation types, and `AlefIdErrorCode`.

## Verification

```sh
npm run build:id-js
npm run typecheck --workspace @alefdotaf/id-js
npm run test:id-js
npm run test:id-js:coverage
npm pack --workspace @alefdotaf/id-js
```

`fixtures/js-consumer` and `fixtures/ts-consumer` are clean-install consumer fixtures. Copy either fixture to a directory outside the repository, install the generated tarball with `npm install /absolute/path/to/alef-id-js-0.1.0.tgz`, then run `node index.mjs` for JavaScript or `npm install && npm run build && node dist/index.js` for TypeScript.

## Live integration status

**Live integration: NOT RUN.** No live success is claimed. Unit tests use real RSA signatures and local mocked HTTP/JWKS responses; they are not a substitute for an end-to-end live run or OIDC certification.
