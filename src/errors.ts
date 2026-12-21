export type AlefIdErrorCode =
  | 'configuration_error'
  | 'crypto_unavailable'
  | 'discovery_error'
  | 'invalid_metadata'
  | 'invalid_callback'
  | 'invalid_state'
  | 'authorization_denied'
  | 'token_exchange_failed'
  | 'invalid_token_response'
  | 'id_token_validation_failed'
  | 'missing_token'
  | 'userinfo_failed'
  | 'refresh_failed'
  | 'revocation_failed'
  | 'logout_failed'

export interface AlefIdErrorOptions {
  cause?: unknown
  status?: number
  providerError?: string
}

export class AlefIdError extends Error {
  readonly code: AlefIdErrorCode
  readonly status: number | undefined
  readonly providerError: string | undefined

  constructor(code: AlefIdErrorCode, message: string, options: AlefIdErrorOptions = {}) {
    super(message, { cause: options.cause })
    this.name = 'AlefIdError'
    this.code = code
    this.status = options.status
    this.providerError = options.providerError
  }
}
