/**
 * sealtok/middleware — verify a request's token in Express, Fastify, Hono or any
 * Fetch-API handler (Next.js route handlers, Bun, Deno). No framework dependency:
 * each adapter only relies on the shape of the request it receives.
 *
 * The token is read from `Authorization: Bearer <token>`, then from a cookie if
 * `cookie` is set. Failures answer 401 with an RFC 6750 `WWW-Authenticate` header.
 */
import { verify, SealtokError, type VerifyingKey, type VerifyOptions } from 'sealtok'

export interface AuthOptions extends Omit<VerifyOptions, 'complete'> {
  /** Also read the token from this cookie when there is no Authorization header */
  cookie?: string
  /** Custom token source; replaces the header and cookie lookup */
  getToken?: (headers: HeaderReader) => string | undefined
  /** Let requests without a token through (the property stays undefined). A bad token still fails. */
  optional?: boolean
  /** Where the payload is stored: req[property] (Express, Fastify) or c.get(property) (Hono). Default 'auth'. */
  property?: string
}

/** Minimal header access shared by every adapter */
export type HeaderReader = (name: string) => string | undefined

/** Error thrown by authenticate(); `status` is always 401 */
export class AuthError extends Error {
  readonly status = 401
  /** RFC 6750 error code; undefined when no token was sent */
  constructor(message: string, readonly code?: 'invalid_token') { super(message) }
  /** Value for the WWW-Authenticate response header */
  get challenge(): string {
    return this.code ? `Bearer error="${this.code}", error_description="${this.message.replace(/"/g, "'")}"` : 'Bearer'
  }
  get body(): { error: string; message: string } {
    return { error: this.code ?? 'unauthorized', message: this.message }
  }
}

function cookieValue(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined
  for (const part of header.split(';')) {
    const i = part.indexOf('=')
    if (i > 0 && part.slice(0, i).trim() === name) {
      const v = part.slice(i + 1).trim()
      try { return decodeURIComponent(v) } catch { return v }
    }
  }
  return undefined
}

/** Find the raw token in a request: Bearer header first, then the configured cookie */
export function tokenFrom(headers: HeaderReader, options: Pick<AuthOptions, 'cookie' | 'getToken'> = {}): string | undefined {
  if (options.getToken) return options.getToken(headers) || undefined
  const auth = headers('authorization')
  if (auth) {
    const m = /^Bearer[ ]+(\S+)\s*$/i.exec(auth)
    if (m) return m[1]
  }
  return options.cookie ? cookieValue(headers('cookie'), options.cookie) : undefined
}

function verifyOptions(options: AuthOptions): VerifyOptions & { complete?: false } {
  const { cookie, getToken, optional, property, ...rest } = options
  return { ...rest, complete: false }
}

/**
 * Framework-free core: returns the payload, undefined (optional and no token),
 * or throws AuthError. Configuration mistakes (wrong key type) are rethrown as is.
 */
export async function authenticate<T = Record<string, unknown>>(headers: HeaderReader, key: VerifyingKey, options: AuthOptions = {}): Promise<T | undefined> {
  const token = tokenFrom(headers, options)
  if (!token) {
    if (options.optional) return undefined
    throw new AuthError('Missing token')
  }
  try {
    return await verify<T>(token, key, verifyOptions(options))
  } catch (e) {
    if (e instanceof SealtokError) throw new AuthError(e.message, 'invalid_token')
    throw e
  }
}

// --- Express (and Connect-style servers) ---------------------------------------

interface ExpressLikeReq { headers: Record<string, string | string[] | undefined>; [k: string]: any }
interface ExpressLikeRes { status(code: number): ExpressLikeRes; set?(name: string, value: string): unknown; setHeader?(name: string, value: string): unknown; json?(body: unknown): unknown; end(body?: string): unknown }

function nodeHeaders(h: Record<string, string | string[] | undefined>): HeaderReader {
  return (name) => { const v = h[name]; return Array.isArray(v) ? v[0] : v }
}

/** Express middleware: `app.use(expressAuth(key))`; the payload is at `req.auth` */
export function expressAuth(key: VerifyingKey, options: AuthOptions = {}) {
  const prop = options.property ?? 'auth'
  return (req: ExpressLikeReq, res: ExpressLikeRes, next: (err?: unknown) => void): void => {
    authenticate(nodeHeaders(req.headers), key, options).then(
      (payload) => { req[prop] = payload; next() },
      (e) => {
        if (!(e instanceof AuthError)) return next(e)
        res.status(401)
        if (res.set) res.set('WWW-Authenticate', e.challenge); else res.setHeader?.('WWW-Authenticate', e.challenge)
        if (res.json) res.json(e.body); else res.end(JSON.stringify(e.body))
      },
    )
  }
}

// --- Fastify -------------------------------------------------------------------

interface FastifyLikeReply { code(status: number): FastifyLikeReply; header(name: string, value: string): FastifyLikeReply; send(body: unknown): unknown }

/** Fastify hook: `app.addHook('preHandler', fastifyAuth(key))` or a route's `preHandler`; payload at `request.auth` */
export function fastifyAuth(key: VerifyingKey, options: AuthOptions = {}) {
  const prop = options.property ?? 'auth'
  return async (request: ExpressLikeReq, reply: FastifyLikeReply): Promise<void> => {
    try {
      request[prop] = await authenticate(nodeHeaders(request.headers), key, options)
    } catch (e) {
      if (!(e instanceof AuthError)) throw e
      // Returning the reply ends the request in an async hook
      return reply.code(401).header('WWW-Authenticate', e.challenge).send(e.body) as any
    }
  }
}

// --- Fetch API: Hono, Next.js route handlers, Bun, Deno -------------------------

interface FetchLikeRequest { headers: { get(name: string): string | null } }

function fetchHeaders(req: FetchLikeRequest): HeaderReader {
  return (name) => req.headers.get(name) ?? undefined
}

function unauthorized(e: AuthError): Response {
  return new Response(JSON.stringify(e.body), {
    status: 401,
    headers: { 'content-type': 'application/json', 'www-authenticate': e.challenge },
  })
}

interface HonoLikeContext { req: { raw: FetchLikeRequest }; set(key: string, value: unknown): void }

/** Hono middleware: `app.use('/api/*', honoAuth(key))`; the payload is `c.get('auth')` */
export function honoAuth(key: VerifyingKey, options: AuthOptions = {}) {
  const prop = options.property ?? 'auth'
  return async (c: HonoLikeContext, next: () => Promise<void>): Promise<Response | void> => {
    try {
      c.set(prop, await authenticate(fetchHeaders(c.req.raw), key, options))
    } catch (e) {
      if (e instanceof AuthError) return unauthorized(e)
      throw e
    }
    await next()
  }
}

/**
 * Wrap a Fetch-API handler (Next.js App Router route, Bun.serve, Deno.serve):
 * `export const GET = withAuth(key, async (req, auth) => Response.json(auth))`
 */
export function withAuth<T = Record<string, unknown>, Req extends FetchLikeRequest = Request, Rest extends unknown[] = unknown[]>(
  key: VerifyingKey,
  handler: (req: Req, auth: T | undefined, ...rest: Rest) => Response | Promise<Response>,
  options: AuthOptions = {},
) {
  return async (req: Req, ...rest: Rest): Promise<Response> => {
    let auth: T | undefined
    try {
      auth = await authenticate<T>(fetchHeaders(req), key, options)
    } catch (e) {
      if (e instanceof AuthError) return unauthorized(e)
      throw e
    }
    return handler(req, auth, ...rest)
  }
}
