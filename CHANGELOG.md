# Changelog

All notable changes to `@alefdotaf/id-js` are documented here. This project follows Semantic Versioning.

## Unreleased

### Fixed

- Reject ID tokens whose `sub` claim is missing, empty, or not a string.
- Resolve `@alefdotaf/id-js` during `npm run typecheck` so the example sources typecheck in this repository.

## 0.1.0 - 2026-11-29

### Added

- Independently installable ESM JavaScript and TypeScript package for browser and Node.js ALEF ID clients.
- OIDC discovery validation, Authorization Code browser redirects and callbacks, cryptographically random state and nonce, and mandatory S256 PKCE.
- RS256 ID-token signature and JWKS validation through `jose`, including `kid`, issuer, audience, authorized party, expiry, `iat`, and nonce checks.
- Single-use memory and browser-session authorization state stores, plus a memory-only default token store.
- Scope-containment checks that reject unexpected grant expansion during login or refresh.
- UserInfo subject validation, explicit single-flight refresh, token revocation, and local logout with optional revocation.
- Public-client secret prohibition and server-only confidential client authentication using POST or correctly encoded HTTP Basic credentials.
- Unit and adversarial security tests, strict TypeScript declarations, and clean JavaScript/TypeScript consumer fixtures.

### Verification boundary

- Live integration was not run. No live interoperability or OIDC certification claim is made.
