/**
 * Public key sets served over HTTP, shared by the Node and web entries.
 * Format: { "keys": ["stk_ed_pk_…", "stk_pq_pk_…"] }, newest first. Public keys only.
 */

export interface KeySetOptions {
  /** How long a fetched set is reused, in seconds (default 300) */
  ttl?: number
  /** A token signed by an unknown key triggers one refetch, at most this often, in seconds (default 30) */
  minRefresh?: number
  /** fetch implementation (default globalThis.fetch) */
  fetch?: (url: string, init?: { headers?: Record<string, string> }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>
  /** Extra request headers, such as an API key */
  headers?: Record<string, string>
}

/** A key source that verify() and the middleware accept in place of a key */
export interface KeyProvider<K> {
  readonly kind: 'provider'
  /** Current keys; `refresh` asks for a refetch (rate-limited by minRefresh) */
  keys(refresh?: boolean): Promise<readonly K[]>
}

export const isProvider = (k: unknown): k is KeyProvider<unknown> =>
  !!k && typeof k === 'object' && (k as { kind?: unknown }).kind === 'provider'

export function parseKeySet(body: unknown): string[] {
  const list = (body as { keys?: unknown })?.keys
  if (!Array.isArray(list) || !list.length || list.some((s) => typeof s !== 'string')) throw new TypeError('Key set must be { "keys": [string, ...] }')
  return list as string[]
}

export function createRemoteKeys<K extends { type: string }>(
  url: string,
  importKey: (s: string) => K | Promise<K>,
  o: KeySetOptions = {},
): KeyProvider<K> {
  const ttl = (o.ttl ?? 300) * 1000, minRefresh = (o.minRefresh ?? 30) * 1000
  const doFetch = o.fetch ?? (globalThis.fetch as unknown as NonNullable<KeySetOptions['fetch']>)
  let cache: readonly K[] | undefined, at = 0, inflight: Promise<readonly K[]> | undefined

  const load = (): Promise<readonly K[]> =>
    (inflight ??= (async () => {
      try {
        const res = await doFetch(url, { headers: { accept: 'application/json', ...o.headers } })
        if (!res.ok) throw new Error(`Key set request failed: HTTP ${res.status}`)
        const list = await Promise.all(parseKeySet(await res.json()).map(importKey))
        if (list.some((k) => k.type !== 'public')) throw new TypeError('A key set may only hold public keys')
        cache = list
        at = Date.now()
        return list
      } finally {
        inflight = undefined
      }
    })())

  return {
    kind: 'provider',
    async keys(refresh = false) {
      const age = Date.now() - at
      if (!cache || age > ttl || (refresh && age > minRefresh)) {
        try {
          return await load()
        } catch (e) {
          if (cache) return cache // keep serving the last good set while the endpoint is down
          throw e
        }
      }
      return cache
    },
  }
}

/** Run verify with a provider: on a wrong-key error, refetch once and retry if the set changed */
export async function withProvider<K, R>(p: KeyProvider<K>, run: (keys: readonly K[]) => Promise<R>, wrongKey: (e: unknown) => boolean): Promise<R> {
  const ks = await p.keys()
  try {
    return await run(ks)
  } catch (e) {
    if (!wrongKey(e)) throw e
    const fresh = await p.keys(true)
    if (fresh === ks) throw e
    return run(fresh)
  }
}
