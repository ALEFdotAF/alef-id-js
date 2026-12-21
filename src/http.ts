import { AlefIdError, type AlefIdErrorCode } from './errors.js'
import type { RequestOptions } from './types.js'

export interface JsonRequest {
  fetch: typeof globalThis.fetch
  url: string
  init?: RequestInit
  timeoutMs: number
  failureCode: AlefIdErrorCode
  failureMessage: string
}

function providerError(value: unknown): string | undefined {
  if (typeof value !== 'object' || value === null) return undefined
  const error = (value as Record<string, unknown>)['error']
  return typeof error === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(error) ? error : undefined
}

export async function requestJson(request: JsonRequest, options: RequestOptions = {}): Promise<unknown> {
  if (options.signal?.aborted === true) {
    throw new AlefIdError(request.failureCode, request.failureMessage, { cause: options.signal.reason })
  }
  const controller = new AbortController()
  const abort = (): void => { controller.abort(options.signal?.reason) }
  options.signal?.addEventListener('abort', abort, { once: true })
  const timeout = setTimeout(() => { controller.abort(new Error('Request timeout')) }, request.timeoutMs)
  try {
    const response = await request.fetch(request.url, {
      ...request.init,
      headers: { Accept: 'application/json', ...request.init?.headers },
      redirect: 'error',
      signal: controller.signal,
    })
    const value: unknown = await response.json().catch(() => undefined)
    if (!response.ok) {
      const oauthError = providerError(value)
      throw new AlefIdError(request.failureCode, `${request.failureMessage} (HTTP ${response.status}).`, {
        status: response.status,
        ...(oauthError === undefined ? {} : { providerError: oauthError }),
      })
    }
    return value
  } catch (error: unknown) {
    if (error instanceof AlefIdError) throw error
    throw new AlefIdError(request.failureCode, request.failureMessage, { cause: error })
  } finally {
    clearTimeout(timeout)
    options.signal?.removeEventListener('abort', abort)
  }
}
