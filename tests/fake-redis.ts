export function fakeRedis() {
  const kv = new Map<string, { v: any; exp?: number }>()
  const alive = (k: string) => { const e = kv.get(k); if (e?.exp && e.exp <= Date.now()) { kv.delete(k); return undefined } return e }
  const c: any = {
    status: 'ready', connect: async () => {}, quit: async () => {},
    setex: async (k: string, s: number, v: string) => (kv.set(k, { v, exp: Date.now() + s * 1000 }), 'OK'),
    get: async (k: string) => alive(k)?.v ?? null,
    set: async (k: string, v: string, _ex: string, s: number, nx?: string) => (nx === 'NX' && alive(k) ? null : (kv.set(k, { v, exp: Date.now() + s * 1000 }), 'OK')),
    del: async (...ks: string[]) => ks.filter(k => kv.delete(k)).length,
    sadd: async (k: string, ...m: string[]) => { const e = alive(k) ?? { v: new Set() }; m.forEach(x => e.v.add(x)); kv.set(k, e); return m.length },
    smembers: async (k: string) => [...(alive(k)?.v ?? [])],
    srem: async (k: string, ...m: string[]) => m.filter(x => alive(k)?.v.delete(x)).length,
    sismember: async (k: string, m: string) => (alive(k)?.v.has(m) ? 1 : 0),
    expire: async (k: string, s: number) => { const e = alive(k); if (e) e.exp = Date.now() + s * 1000; return e ? 1 : 0 },
    ttl: async (k: string) => { const e = alive(k); return e ? (e.exp ? Math.ceil((e.exp - Date.now()) / 1000) : -1) : -2 },
    scan: async () => ['0', []],
    hset: async () => 1, hmset: async () => 'OK', hgetall: async () => ({}), hexists: async () => 0,
  }
  c.pipeline = () => { const ops: any[] = []; const p: any = new Proxy({}, { get: (_, n) => n === 'exec' ? async () => { for (const [m, a] of ops) await c[m](...a); return [] } : (...a: any[]) => (ops.push([n, a]), p) }); return p }
  return c
}
