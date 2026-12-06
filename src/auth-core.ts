import { isProvider, type KeyProvider } from './keyset-core.js'

/**
 * Framework adapters shared by sealtok/middleware (Node) and sealtok/web (edge).
 * Parameterized by the entry's verify() and error class, so both use one implementation.
 */

export type AuthOptions<T = Record<string, unknown>, V = Record<string, unknown>> = Omit<V, 'complete'> & AuthExtras<T>

/** Options shared by every adapter */
export interface AuthExtras<T> {
  /** Also read the token from this cookie when the request has no Bearer token */
  cookie?: string
  /** Custom token source; replaces the header and cookie lookup */
  getToken?: (headers: HeaderReader) => string | undefined
  /** Let requests without a token through (the property stays undefined). A bad token still fails. */
  optional?: boolean
  /** Where the result is stored: req[property] (Express, Fastify), ctx.state[property] (Koa), c.get(property) (Hono). Default 'auth'. */
  property?: string
  /** Store the full decoded token `{ header, payload, signature }` (registered claims such as sub, exp, jti) instead of the data */
  complete?: boolean
  /** Extra check on a valid token, such as a role. Returning false answers 403 insufficient_scope. */
  authorize?: (auth: T) => boolean | Promise<boolean>
}

/** Minimal header access shared by every adapter */
export type HeaderReader = (name: string) => string | undefined

/** Error thrown by authenticate(): 401 for a missing or invalid token, 403 when `authorize` refuses */
export class AuthError extends Error {
  readonly status: 401 | 403
  /** RFC 6750 error code; undefined when no token was sent */
  constructor(message: string, readonly code?: 'invalid_token' | 'insufficient_scope') {
    super(message)
    this.status = code === 'insufficient_scope' ? 403 : 401
  }
  /** Value for the WWW-Authenticate response header */
  get challenge(): string {
    // RFC 6750 limits error_description to %x20-21 / %x23-5B / %x5D-7E; anything else (non-ASCII, newlines from a schema message) is dropped
    return this.code ? `Bearer error="${this.code}", error_description="${this.message.replace(/[^\x20\x21\x23-\x5B\x5D-\x7E]/g, '')}"` : 'Bearer'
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

const BEARER = /^Bearer[ ]+(\S+)\s*$/i

/** Find the raw token in a request: Bearer header first, then the configured cookie */
export function tokenFrom(headers: HeaderReader, options: Pick<AuthExtras<unknown>, 'cookie' | 'getToken'> = {}): string | undefined {
  if (options.getToken) return options.getToken(headers) || undefined
  const auth = headers('authorization')
  if (auth) {
    const m = BEARER.exec(auth)
    if (m) return m[1]
  }
  return options.cookie ? cookieValue(headers('cookie'), options.cookie) : undefined
}

export interface NodeLikeReq { headers: Record<string, string | string[] | undefined>; [k: string]: any }
export interface ExpressLikeRes { status(code: number): ExpressLikeRes; set?(name: string, value: string): unknown; setHeader?(name: string, value: string): unknown; json?(body: unknown): unknown; end(body?: string): unknown }
export interface FastifyLikeReply { code(status: number): FastifyLikeReply; header(name: string, value: string): FastifyLikeReply; send(body: unknown): unknown }
export interface KoaLikeContext { headers: Record<string, string | string[] | undefined>; state: Record<string, any>; status: number; body: unknown; set(name: string, value: string): void }
export interface FetchLikeRequest { headers: { get(name: string): string | null } }
export interface HonoLikeContext { req: { raw: FetchLikeRequest }; set(key: string, value: unknown): void }

type VerifyFn<K, V> = (token: string, key: K | readonly K[] | KeyProvider<K>, options: V & { complete: boolean }) => Promise<unknown>

// eslint-disable-next-line @typescript-eslint/explicit-function-return-type
export function createAdapters<K extends { type: string }, V extends object>(verify: VerifyFn<K, V>, TokenError: abstract new (...a: any[]) => Error) {
  /** Build the per-request check once, when the middleware is created */
  function compile<T>(key: K | readonly K[] | KeyProvider<K>, options: AuthOptions<T, V>): (headers: HeaderReader) => Promise<T | undefined> {
    const list: readonly K[] = isProvider(key) ? [] : Array.isArray(key) ? key : [key as K]
    if ((!isProvider(key) && !list.length) || list.some(k => !k || (k.type !== 'secret' && k.type !== 'public'))) throw new TypeError('sealtok middleware needs a secret or public key (or a list of them)')
    const { cookie, getToken, optional, property, complete, authorize, ...rest } = options
    const vo = { ...rest, complete: !!complete } as unknown as V & { complete: boolean }
    const lookup = { cookie, getToken }
    return async (headers) => {
      const token = tokenFrom(headers, lookup)
      if (!token) {
        if (optional) return undefined
        throw new AuthError('Missing token')
      }
      let auth: T
      try {
        auth = (await verify(token, key, vo)) as T // data, or the decoded token with `complete`
      } catch (e) {
        if (e instanceof TokenError) throw new AuthError((e as Error).message, 'invalid_token')
        throw e
      }
      if (authorize && !(await authorize(auth))) throw new AuthError('Not allowed', 'insufficient_scope')
      return auth
    }
  }

  /**
   * Framework-free core: returns the payload, undefined (optional and no token),
   * or throws AuthError. Configuration mistakes (wrong key type) are thrown as TypeError.
   * Adapters prepare the options once; for many calls, build your own with these options in a closure.
   */
  function authenticate<T = Record<string, unknown>>(headers: HeaderReader, key: K | readonly K[] | KeyProvider<K>, options: AuthOptions<T, V> = {} as AuthOptions<T, V>): Promise<T | undefined> {
    try {
      return compile(key, options)(headers)
    } catch (e) {
      return Promise.reject(e)
    }
  }

  // --- Express (and Connect-style servers) ---------------------------------------


  function nodeHeaders(h: Record<string, string | string[] | undefined>): HeaderReader {
    return (name) => { const v = h[name.toLowerCase()]; return Array.isArray(v) ? v[0] : v }
  }

  /** Express middleware: `app.use(expressAuth(key))`; the payload is at `req.auth` */
  function expressAuth<T = Record<string, unknown>>(key: K | readonly K[] | KeyProvider<K>, options: AuthOptions<T, V> = {} as AuthOptions<T, V>) {
    const run = compile(key, options), prop = options.property ?? 'auth'
    return (req: NodeLikeReq, res: ExpressLikeRes, next: (err?: unknown) => void): void => {
      run(nodeHeaders(req.headers)).then(
        (auth) => { req[prop] = auth; next() },
        (e) => {
          if (!(e instanceof AuthError)) return next(e)
          res.status(e.status)
          if (res.set) res.set('WWW-Authenticate', e.challenge); else res.setHeader?.('WWW-Authenticate', e.challenge)
          if (res.json) res.json(e.body); else res.end(JSON.stringify(e.body))
        },
      )
    }
  }

  // --- Fastify -------------------------------------------------------------------


  /** Fastify hook: `app.addHook('preHandler', fastifyAuth(key))` or a route's `preHandler`; payload at `request.auth` */
  function fastifyAuth<T = Record<string, unknown>>(key: K | readonly K[] | KeyProvider<K>, options: AuthOptions<T, V> = {} as AuthOptions<T, V>) {
    const run = compile(key, options), prop = options.property ?? 'auth'
    return async (request: NodeLikeReq, reply: FastifyLikeReply): Promise<void> => {
      try {
        request[prop] = await run(nodeHeaders(request.headers))
      } catch (e) {
        if (!(e instanceof AuthError)) throw e
        // Returning the reply ends the request in an async hook
        return reply.code(e.status).header('WWW-Authenticate', e.challenge).send(e.body) as any
      }
    }
  }

  // --- Koa -----------------------------------------------------------------------


  /** Koa middleware: `app.use(koaAuth(key))`; the payload is `ctx.state.auth` */
  function koaAuth<T = Record<string, unknown>>(key: K | readonly K[] | KeyProvider<K>, options: AuthOptions<T, V> = {} as AuthOptions<T, V>) {
    const run = compile(key, options), prop = options.property ?? 'auth'
    return async (ctx: KoaLikeContext, next: () => Promise<unknown>): Promise<void> => {
      try {
        ctx.state[prop] = await run(nodeHeaders(ctx.headers))
      } catch (e) {
        if (!(e instanceof AuthError)) throw e
        ctx.status = e.status
        ctx.set('WWW-Authenticate', e.challenge)
        ctx.body = e.body
        return
      }
      await next()
    }
  }

  // --- Fetch API: Hono, Next.js route handlers, Bun, Deno -------------------------


  function fetchHeaders(req: FetchLikeRequest): HeaderReader {
    return (name) => req.headers.get(name) ?? undefined
  }

  function errorResponse(e: AuthError): Response {
    return new Response(JSON.stringify(e.body), {
      status: e.status,
      headers: { 'content-type': 'application/json', 'www-authenticate': e.challenge },
    })
  }


  /** Hono middleware: `app.use('/api/*', honoAuth(key))`; the payload is `c.get('auth')` */
  function honoAuth<T = Record<string, unknown>>(key: K | readonly K[] | KeyProvider<K>, options: AuthOptions<T, V> = {} as AuthOptions<T, V>) {
    const run = compile(key, options), prop = options.property ?? 'auth'
    return async (c: HonoLikeContext, next: () => Promise<void>): Promise<Response | void> => {
      try {
        c.set(prop, await run(fetchHeaders(c.req.raw)))
      } catch (e) {
        if (e instanceof AuthError) return errorResponse(e)
        throw e
      }
      await next()
    }
  }

  /**
   * Wrap a Fetch-API handler (Next.js App Router route, Bun.serve, Deno.serve):
   * `export const GET = withAuth(key, async (req, auth) => Response.json(auth))`
   */
  function withAuth<T = Record<string, unknown>, Req extends FetchLikeRequest = Request, Rest extends unknown[] = unknown[]>(
    key: K | readonly K[] | KeyProvider<K>,
    handler: (req: Req, auth: T | undefined, ...rest: Rest) => Response | Promise<Response>,
    options: AuthOptions<T, V> = {} as AuthOptions<T, V>,
  ) {
    const run = compile(key, options)
    return async (req: Req, ...rest: Rest): Promise<Response> => {
      let auth: T | undefined
      try {
        auth = await run(fetchHeaders(req))
      } catch (e) {
        if (e instanceof AuthError) return errorResponse(e)
        throw e
      }
      return handler(req, auth, ...rest)
    }
  }
  return { authenticate, expressAuth, fastifyAuth, koaAuth, honoAuth, withAuth }
}
