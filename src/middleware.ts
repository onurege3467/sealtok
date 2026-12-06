/**
 * sealtok/middleware — verify a request's token in Express, Fastify, Koa, Hono or any
 * Fetch-API handler (Next.js route handlers, Bun, Deno). No framework dependency:
 * each adapter only relies on the shape of the request it receives.
 *
 * The token is read from `Authorization: Bearer <token>`, then from a cookie if
 * `cookie` is set. Failures answer 401 (403 when `authorize` refuses) with an
 * RFC 6750 `WWW-Authenticate` header.
 */
import { verify, SealtokError, type VerifyingKey, type VerifyOptions } from 'sealtok'
import { createAdapters, type AuthOptions as CoreOptions } from './auth-core.js'

export { AuthError, tokenFrom, type HeaderReader } from './auth-core.js'
export type { AuthOptions as BaseAuthOptions, AuthExtras, ExpressLikeRes, FastifyLikeReply, FetchLikeRequest, HonoLikeContext, KoaLikeContext, NodeLikeReq } from './auth-core.js'
export type AuthOptions<T = Record<string, unknown>> = CoreOptions<T, VerifyOptions>

export const { authenticate, expressAuth, fastifyAuth, koaAuth, honoAuth, withAuth } =
  createAdapters<VerifyingKey, VerifyOptions>(verify as never, SealtokError)
