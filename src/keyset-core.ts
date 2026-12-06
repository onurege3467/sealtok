/**
 * Public key sets served over HTTP, shared by the Node and web entries.
 * Format: { "keys": ["stk_ed_pk_…", "stk_pq_pk_…"] }, newest first. Public keys only.
 */

export interface KeySetOptions {
  /** How long a fetched set is reused, in seconds (default 300) */
  ttl?: number
  /** Minimum seconds between refetches triggered by unknown keys, and between retries after a failed request (default 30). An expired set is refetched at `ttl` regardless. */
  minRefresh?: number
  /** Give up on a request after this many seconds and keep the last good set (default 5) */
  timeout?: number
  /** Allow http:// URLs. Only for local development: anyone on the network could swap the keys. */
  allowInsecure?: boolean
  /** fetch implementation (default globalThis.fetch) */
  fetch?: (url: string, init: { headers: Record<string, string>; redirect: 'error'; signal: AbortSignal }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>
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
  // An empty list is valid: the issuer withdrew every key, so nothing verifies
  if (!Array.isArray(list) || list.some((s) => typeof s !== 'string')) throw new TypeError('Key set must be { "keys": [string, ...] }')
  return list as string[]
}

export function createRemoteKeys<K extends { type: string }>(
  url: string,
  importKey: (s: string) => K | Promise<K>,
  o: KeySetOptions = {},
): KeyProvider<K> {
  const proto = new URL(url).protocol
  if (proto !== 'https:' && !(proto === 'http:' && o.allowInsecure)) {
    throw new TypeError(`remoteKeys() needs an https:// URL (got ${proto}); pass allowInsecure: true only for local development`)
  }
  const ttl = (o.ttl ?? 300) * 1000, minRefresh = (o.minRefresh ?? 30) * 1000, timeout = (o.timeout ?? 5) * 1000
  const doFetch = o.fetch ?? (globalThis.fetch as unknown as NonNullable<KeySetOptions['fetch']>)
  let cache: readonly K[] | undefined, loadedAt = 0, failedAt = -Infinity, inflight: Promise<readonly K[]> | undefined, gen = 0

  async function fetchSet(signal: AbortSignal): Promise<readonly K[]> {
    // redirect: 'error' stops an https URL from being redirected somewhere else, http included
    const res = await doFetch(url, { headers: { accept: 'application/json', ...o.headers }, redirect: 'error', signal })
    if (!res.ok) throw new Error(`Key set request failed: HTTP ${res.status}`)
    const list = await Promise.all(parseKeySet(await res.json()).map(importKey))
    if (list.some((k) => k.type !== 'public')) throw new TypeError('A key set may only hold public keys')
    return list
  }

  function load(): Promise<readonly K[]> {
    if (inflight) return inflight
    const my = ++gen
    const ac = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    const timedOut = new Promise<never>((_, rej) => {
      timer = setTimeout(() => { ac.abort(); rej(new Error(`Key set request timed out after ${timeout / 1000} s`)) }, timeout)
    })
    // Promise.resolve().then: a fetch that throws synchronously still goes through the cleanup below
    const p = Promise.race([Promise.resolve().then(() => fetchSet(ac.signal)), timedOut]).then(
      (list) => {
        if (my === gen) { cache = list; loadedAt = Date.now(); failedAt = -Infinity } // a late, older load never overwrites a newer one
        return list
      },
      (e) => {
        failedAt = Date.now()
        throw e
      },
    ).finally(() => {
      clearTimeout(timer)
      if (inflight === p) inflight = undefined
    })
    inflight = p
    return p
  }

  return {
    kind: 'provider',
    async keys(refresh = false) {
      const now = Date.now()
      const stale = !cache || now - loadedAt > ttl || (refresh && now - loadedAt > minRefresh)
      // After a failed request, wait minRefresh before the next, so a dead endpoint is not hammered.
      // A request already in flight is shared.
      if (inflight || (stale && now - failedAt >= minRefresh)) {
        try {
          return await load()
        } catch (e) {
          if (cache) return cache // keep serving the last good set while the endpoint is down
          throw e
        }
      }
      if (!cache) throw new Error('Key set unavailable; retrying after minRefresh')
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
