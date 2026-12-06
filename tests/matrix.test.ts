/**
 * Parameterized coverage: every key kind × format × input shape.
 * Each case is a separate test so a failure names the exact combination.
 */
import { describe, it, expect, vi, afterEach, beforeAll } from 'vitest'
import { randomBytes, generateKeyPairSync } from 'node:crypto'
import { sign, verify, inspect, keys, configure } from '../src/sealtok.js'
import { MemoryStore, SQLiteStore, RevocationManager } from '../src/revocation/index.js'
import { BinaryFormat, ProtobufFormat } from '../src/formats/index.js'
import { base64UrlEncode, base64UrlDecode, parseTimeValue } from '../src/utils/index.js'
import { SealtokError, TokenExpiredError, TokenNotBeforeError, TokenRevokedError } from '../src/types/index.js'

afterEach(() => { vi.useRealTimers(); configure({ threads: true }) })

// ML-DSA-65 needs Node >= 24.7; on older Node the pq cases are left out
const HAS_PQ = (() => { try { generateKeyPairSync('ml-dsa-65' as any); return true } catch { return false } })()
const ALL_KINDS = ['secret', 'ed25519', 'pq'] as const
const KINDS = ALL_KINDS.filter((k) => HAS_PQ || k !== 'pq')
const ASYM = (['ed25519', 'pq'] as const).filter((k) => HAS_PQ || k !== 'pq')
const FORMATS = ['binary', 'protobuf'] as const
type Kind = typeof ALL_KINDS[number]
const K: Record<Kind, { s: any; v: any }> = {} as any

beforeAll(async () => {
  const s = keys.secret()
  K.secret = { s, v: s }
  const e = await keys.pair(); K.ed25519 = { s: e.privateKey, v: e.publicKey }
  if (HAS_PQ) { const q = await keys.pair('pq'); K.pq = { s: q.privateKey, v: q.publicKey } }
})

// Deterministic PRNG so failures reproduce
function rng(seed: number) { return () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32) }

const PAYLOADS: Record<string, Record<string, unknown>> = {
  empty: {},
  one: { a: 1 },
  string: { s: 'hello' },
  unicode: { s: 'çğıöşü 漢字 😀' },
  emoji_keys: { '😀': 'k', 'ü': 1 },
  nested: { a: { b: { c: { d: [1, 2, { e: 'f' }] } } } },
  array: { list: Array.from({ length: 50 }, (_, i) => i) },
  numbers: { int: 42, neg: -7, float: 3.14159, big: Number.MAX_SAFE_INTEGER, zero: 0 },
  bools: { t: true, f: false, n: null },
  long_string: { s: 'x'.repeat(10_000) },
  over_64k: { s: 'y'.repeat(70_000) },
  many_keys: Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`k${i}`, i])),
  nul_in_data: { s: 'a\0b\0c' },
  dot_and_slash: { s: 'a.b/c+d=e' },
  json_like: { s: '{"x":1}' },
  quotes: { s: '"\'`\\' },
  whitespace: { s: ' \t\n\r ' },
  deep_array: { a: [[[[[[[[1]]]]]]]] },
}

describe('round trip: kind × format × payload', () => {
  for (const kind of KINDS) for (const format of FORMATS) for (const [name, p] of Object.entries(PAYLOADS)) {
    it(`${kind} / ${format} / ${name}`, async () => {
      const t = await sign(p, K[kind].s, { format })
      expect(await verify(t, K[kind].v)).toEqual(p)
    })
  }
})

describe('registered claims survive: kind × format × claim set', () => {
  const sets: Record<string, any> = {
    issuer: { issuer: 'auth.example' },
    subject: { subject: 'user-1' },
    audience_one: { audience: 'api' },
    audience_many: { audience: ['api', 'web', 'cli'] },
    jti_string: { jti: 'id-123' },
    jti_fn: { jti: () => 'fn-id' },
    all: { issuer: 'i', subject: 's', audience: ['a', 'b'], jti: 'j' },
  }
  for (const kind of KINDS) for (const format of FORMATS) for (const [name, o] of Object.entries(sets)) {
    it(`${kind} / ${format} / ${name}`, async () => {
      const t = await sign({ x: 1 }, K[kind].s, { format, ...o })
      const { payload } = await verify(t, K[kind].v, { complete: true })
      if (o.issuer) expect(payload.iss).toBe(o.issuer)
      if (o.subject) expect(payload.sub).toBe(o.subject)
      if (o.audience) expect(payload.aud).toEqual(o.audience)
      if (o.jti) expect(payload.jti).toBe(typeof o.jti === 'function' ? o.jti() : o.jti)
      expect(payload.exp! - payload.iat!).toBe(3600)
    })
  }
})

describe('tampering any character is rejected: kind × format × position', () => {
  for (const kind of KINDS) for (const format of FORMATS) {
    for (let i = 0; i < 24; i++) {
      it(`${kind} / ${format} / position ${i}`, async () => {
        const t = await sign({ role: 'user', n: i }, K[kind].s, { format })
        const [a, b] = t.split('.')
        // Positions spread over both parts; never the last char of a part (its low bits may be padding)
        const inFirst = i % 2 === 0
        const part = inFirst ? a : b
        const pos = Math.floor((i / 24) * (part.length - 1))
        const c = part[pos]
        const swapped = part.slice(0, pos) + (c === 'A' ? 'w' : 'A') + part.slice(pos + 1)
        const bad = inFirst ? `${swapped}.${b}` : `${a}.${swapped}`
        await expect(verify(bad, K[kind].v)).rejects.toBeInstanceOf(SealtokError)
      })
    }
  }
})

describe('truncated and extended tokens are rejected', () => {
  for (const kind of KINDS) for (const format of FORMATS) for (const cut of [1, 2, 4, 8, 16, 32]) {
    it(`${kind} / ${format} / cut ${cut}`, async () => {
      const t = await sign({ a: 1 }, K[kind].s, { format })
      await expect(verify(t.slice(0, -cut), K[kind].v)).rejects.toThrow()
    })
    it(`${kind} / ${format} / append ${cut}`, async () => {
      const t = await sign({ a: 1 }, K[kind].s, { format })
      await expect(verify(t + 'A'.repeat(cut * 4), K[kind].v)).rejects.toThrow()
    })
  }
})

describe('a key of another kind or another instance is refused', () => {
  for (const signer of KINDS) for (const verifier of KINDS) {
    it(`signed ${signer}, verified with ${verifier}`, async () => {
      const t = await sign({ a: 1 }, K[signer].s)
      if (signer === verifier) {
        const other = signer === 'secret' ? keys.secret() : (await keys.pair(signer === 'pq' ? 'pq' : 'ed25519')).publicKey
        await expect(verify(t, other)).rejects.toThrow()
      } else {
        await expect(verify(t, K[verifier].v)).rejects.toThrow()
      }
    })
  }
  for (const kind of ASYM) {
    it(`${kind}: private key cannot verify`, async () => {
      const t = await sign({}, K[kind].s)
      await expect(verify(t, K[kind].s as any)).rejects.toThrow(TypeError)
    })
    it(`${kind}: public key cannot sign`, async () => {
      await expect(sign({}, K[kind].v as any)).rejects.toThrow(TypeError)
    })
  }
  for (const bad of [null, undefined, {}, 'key', 42, Buffer.alloc(32)]) {
    it(`sign rejects key ${JSON.stringify(bad)}`, async () => {
      await expect(sign({}, bad as any)).rejects.toThrow(TypeError)
    })
    it(`verify rejects key ${JSON.stringify(bad)}`, async () => {
      await expect(verify('a.b', bad as any)).rejects.toThrow(TypeError)
    })
  }
})

describe('time claims: kind × format × offset', () => {
  const T0 = 1_800_000_000_000
  // [label, expiresIn seconds, seconds later, clockTolerance, expect]
  const cases: [string, number, number, number, 'ok' | 'expired'][] = [
    ['fresh', 60, 0, 0, 'ok'],
    ['just before exp', 60, 59, 0, 'ok'],
    ['at exp', 60, 60, 0, 'ok'],
    ['1s after exp', 60, 61, 0, 'expired'],
    ['long after exp', 60, 10_000, 0, 'expired'],
    ['after exp within tolerance', 60, 65, 10, 'ok'],
    ['after exp beyond tolerance', 60, 75, 10, 'expired'],
    ['1h token after 59m', 3600, 3540, 0, 'ok'],
    ['1h token after 61m', 3600, 3660, 0, 'expired'],
  ]
  for (const kind of KINDS) for (const format of FORMATS) for (const [label, ttl, later, tol, want] of cases) {
    it(`${kind} / ${format} / ${label}`, async () => {
      vi.useFakeTimers({ now: T0, toFake: ['Date'] })
      const t = await sign({ a: 1 }, K[kind].s, { format, expiresIn: `${ttl}s` }) // a bare number means ms
      vi.setSystemTime(T0 + later * 1000)
      const p = verify(t, K[kind].v, { clockTolerance: tol })
      if (want === 'ok') await expect(p).resolves.toEqual({ a: 1 })
      else await expect(p).rejects.toBeInstanceOf(TokenExpiredError)
    })
  }
  for (const kind of KINDS) for (const [nbf, later, ok] of [[60, 0, false], [60, 59, false], [60, 60, true], [60, 120, true]] as const) {
    it(`${kind} / notBefore ${nbf}s, checked after ${later}s`, async () => {
      vi.useFakeTimers({ now: T0, toFake: ['Date'] })
      const t = await sign({}, K[kind].s, { notBefore: nbf * 1000 }) // ms
      vi.setSystemTime(T0 + later * 1000)
      const p = verify(t, K[kind].v)
      if (ok) await expect(p).resolves.toEqual({})
      else await expect(p).rejects.toBeInstanceOf(TokenNotBeforeError)
    })
  }
  for (const kind of KINDS) for (const [maxAge, later, ok] of [['10m', 300, true], ['10m', 700, false], [60_000, 59, true], [60_000, 120, false], ['1m', 59, true]] as const) {
    it(`${kind} / maxAge ${maxAge}, checked after ${later}s`, async () => {
      vi.useFakeTimers({ now: T0, toFake: ['Date'] })
      const t = await sign({}, K[kind].s, { expiresIn: '1d' })
      vi.setSystemTime(T0 + later * 1000)
      const p = verify(t, K[kind].v, { maxAge })
      if (ok) await expect(p).resolves.toEqual({})
      else await expect(p).rejects.toThrow()
    })
  }
})

describe('issuer and audience matching', () => {
  const cases: [string, any, any, boolean][] = [
    ['iss exact', { issuer: 'a' }, { issuer: 'a' }, true],
    ['iss mismatch', { issuer: 'a' }, { issuer: 'b' }, false],
    ['iss one of list', { issuer: 'b' }, { issuer: ['a', 'b'] }, true],
    ['iss not in list', { issuer: 'c' }, { issuer: ['a', 'b'] }, false],
    ['iss required but missing', {}, { issuer: 'a' }, false],
    ['iss case sensitive', { issuer: 'A' }, { issuer: 'a' }, false],
    ['aud exact', { audience: 'api' }, { audience: 'api' }, true],
    ['aud mismatch', { audience: 'api' }, { audience: 'web' }, false],
    ['aud array contains', { audience: ['api', 'web'] }, { audience: 'web' }, true],
    ['aud any of list', { audience: 'web' }, { audience: ['cli', 'web'] }, true],
    ['aud no overlap', { audience: ['a', 'b'] }, { audience: ['c', 'd'] }, false],
    ['aud required but missing', {}, { audience: 'api' }, false],
    ['aud prefix is not a match', { audience: 'api' }, { audience: 'ap' }, false],
    ['no requirement', { issuer: 'x', audience: 'y' }, {}, true],
  ]
  for (const kind of KINDS) for (const [label, so, vo, ok] of cases) {
    it(`${kind} / ${label}`, async () => {
      const t = await sign({ a: 1 }, K[kind].s, so)
      const p = verify(t, K[kind].v, vo)
      if (ok) await expect(p).resolves.toEqual({ a: 1 })
      else await expect(p).rejects.toThrow()
    })
  }
  for (const bad of [['a\0b'], 'x\0', [''], ['ok', 'b\0']]) {
    it(`sign refuses audience ${JSON.stringify(bad)}`, async () => {
      await expect(sign({}, K.secret.s, { audience: bad as any })).rejects.toThrow()
    })
  }
})

describe('garbage never verifies and never crashes', () => {
  const r = rng(7)
  const junk: string[] = [
    '', '.', '..', 'a', 'a.', '.a', 'a.b', 'a.b.c', '....', '=', '==.==', '\0.\0', '😀.😀', ' . ',
    'AAAA.AAAA', 'AQID.AQID', 'AQEB.' + 'A'.repeat(100), 'A'.repeat(1000) + '.' + 'A'.repeat(1000),
    'x'.repeat(262_145), '%%%.%%%', 'eyJhbGciOiJub25lIn0.e30', 'eyJhbGciOiJub25lIn0.e30.',
  ]
  for (let i = 0; i < 40; i++) {
    const n1 = 1 + Math.floor(r() * 120), n2 = Math.floor(r() * 200)
    junk.push(base64UrlEncode(Buffer.from(Array.from({ length: n1 }, () => Math.floor(r() * 256)))) + '.' +
      base64UrlEncode(Buffer.from(Array.from({ length: n2 }, () => Math.floor(r() * 256)))))
  }
  junk.forEach((j, i) => {
    for (const kind of KINDS) {
      it(`junk #${i} / ${kind}`, async () => {
        await expect(verify(j, K[kind].v)).rejects.toThrow()
      })
    }
    it(`junk #${i} / inspect throws cleanly or returns an object`, () => {
      try { expect(typeof inspect(j)).toBe('object') } catch (e) { expect(e).toBeInstanceOf(Error) }
    })
  })
  for (const nonString of [null, undefined, 42, {}, [], Buffer.from('a.b')]) {
    it(`verify rejects non-string ${Object.prototype.toString.call(nonString)}`, async () => {
      await expect(verify(nonString as any, K.secret.v)).rejects.toThrow()
    })
  }
})

describe('inspect', () => {
  for (const kind of ASYM) for (const format of FORMATS) for (const [name, p] of Object.entries(PAYLOADS).slice(0, 10)) {
    it(`${kind} / ${format} / ${name}: reads claims without a key`, async () => {
      const t = await sign(p, K[kind].s, { format, subject: 's' })
      const d = inspect(t)
      expect(d.payload.data).toEqual(p)
      expect(d.payload.sub).toBe('s')
    })
  }
  for (const format of FORMATS) it(`secret / ${format}: claims stay sealed`, async () => {
    const t = await sign({ secret: 'x' }, K.secret.s, { format })
    expect(() => inspect(t)).toThrow()
  })
})

describe('keys: export / import', () => {
  for (let i = 0; i < 15; i++) {
    it(`secret #${i} round trip signs compatible tokens`, async () => {
      const k = keys.secret()
      const k2 = keys.import(keys.export(k)) as any
      expect(await verify(await sign({ i }, k), k2)).toEqual({ i })
    })
  }
  for (const kind of ASYM) for (let i = 0; i < 6; i++) {
    it(`${kind} #${i} private+public round trip`, async () => {
      const { privateKey, publicKey } = await keys.pair(kind)
      const sk = keys.import(keys.export(privateKey)) as any
      const pk = keys.import(keys.export(publicKey)) as any
      expect(keys.export(keys.publicOf(sk))).toBe(keys.export(publicKey))
      expect(await verify(await sign({ i }, sk), pk)).toEqual({ i })
    })
  }
  const badImports = ['', 'stk_', 'stk_sk_', 'stk_sk_AAAA', 'stk_ed_sk_AAAA', 'stk_ed_pk_AAAA', 'stk_pq_sk_AAAA', 'stk_pq_pk_AAAA',
    'sk_' + 'A'.repeat(43), 'STK_SK_' + 'A'.repeat(43), 'random text', 'stk_xx_' + 'A'.repeat(43)]
  for (const b of badImports) it(`import rejects ${JSON.stringify(b.slice(0, 20))}`, () => {
    expect(() => keys.import(b)).toThrow(TypeError)
  })
  it('key objects are frozen and bytes are copies', () => {
    const k = keys.secret() as any
    const b = k.bytes; b.fill(0)
    expect(k.bytes.equals(b)).toBe(false)
    expect(Object.isFrozen(k)).toBe(true)
  })
})

describe('keys.secret input validation', () => {
  for (let n = 0; n <= 40; n += 2) {
    it(`string of ${n} chars`, () => {
      const s = 'z'.repeat(n)
      if (n >= 32) expect(keys.secret(s).type).toBe('secret')
      else expect(() => keys.secret(s)).toThrow(TypeError)
    })
    it(`buffer of ${n} bytes`, () => {
      if (n === 32) expect(keys.secret(Buffer.alloc(32, 1)).type).toBe('secret')
      else expect(() => keys.secret(Buffer.alloc(n))).toThrow(TypeError)
    })
  }
  for (let i = 0; i < 8; i++) it(`same string #${i} gives the same key`, async () => {
    const s = randomBytes(32).toString('base64')
    const t = await sign({ i }, keys.secret(s))
    expect(await verify(t, keys.secret(s))).toEqual({ i })
  })
})

describe('keys.fromPassword', () => {
  const fast = { N: 2 ** 10 }
  for (const [pw, salt, ok] of [['pw', 'x'.repeat(16), true], ['pw', 'x'.repeat(15), false], ['', 'x'.repeat(16), false], ['şifre', 'salt-salt-salt-1', true]] as const) {
    it(`password ${JSON.stringify(pw)} salt ${salt.length}B`, async () => {
      const p = keys.fromPassword(pw, salt, fast)
      if (ok) await expect(p).resolves.toMatchObject({ type: 'secret' })
      else await expect(p).rejects.toThrow(TypeError)
    })
  }
  it('NFKC: composed and decomposed forms give one key', async () => {
    const a = await keys.fromPassword('é', 'x'.repeat(16), fast)
    const b = await keys.fromPassword('é', 'x'.repeat(16), fast)
    expect(await verify(await sign({}, a), b)).toEqual({})
  })
  it('different salts give different keys', async () => {
    const a = await keys.fromPassword('pw', 'a'.repeat(16), fast)
    const b = await keys.fromPassword('pw', 'b'.repeat(16), fast)
    await expect(verify(await sign({}, a), b)).rejects.toThrow()
  })
})

describe('size limits', () => {
  for (const kind of KINDS) for (const [len, ok] of [[1000, true], [100_000, true], [180_000, true], [200_000, false], [1_000_000, false]] as const) {
    it(`${kind} / ${len} chars of data`, async () => {
      const p = sign({ s: 'q'.repeat(len) }, K[kind].s)
      if (ok) { const t = await p; expect(t.length).toBeLessThanOrEqual(262_144); expect((await verify<any>(t, K[kind].v)).s.length).toBe(len) }
      else await expect(p).rejects.toThrow(/maxTokenLength|maxPayloadSize/)
    })
  }
  for (const [limit, ok] of [[50, false], [500, true], [10_000, true]] as const) {
    it(`maxTokenLength ${limit} on sign`, async () => {
      const p = sign({ a: 'b' }, K.secret.s, { maxTokenLength: limit })
      if (ok) await expect(p).resolves.toBeTypeOf('string')
      else await expect(p).rejects.toThrow(/maxTokenLength/)
    })
    it(`maxTokenLength ${limit} on verify`, async () => {
      const t = await sign({ a: 'b' }, K.secret.s)
      const p = verify(t, K.secret.v, { maxTokenLength: limit })
      if (t.length <= limit) await expect(p).resolves.toEqual({ a: 'b' })
      else await expect(p).rejects.toThrow()
    })
  }
})

describe('thread pool on and off give identical results', () => {
  for (const threads of [true, false]) for (const kind of ASYM) for (const conc of [1, 8, 32]) {
    it(`threads=${threads} / ${kind} / ${conc} concurrent`, async () => {
      configure({ threads })
      const ts = await Promise.all(Array.from({ length: conc }, (_, i) => sign({ i }, K[kind].s)))
      const out = await Promise.all(ts.map((t) => verify<any>(t, K[kind].v)))
      expect(out.map((o) => o.i)).toEqual([...Array(conc).keys()])
    })
  }
})

describe('binary and protobuf decoders: fuzzed truncation and corruption', () => {
  const header = { version: 2, purpose: 'local', format: 'binary' } as any
  const payload = { iss: 'i', sub: 's', aud: ['a', 'b'], exp: 2e9, iat: 1.9e9, jti: 'j', data: { x: 'y'.repeat(50) } } as any
  for (const [name, F] of [['binary', BinaryFormat], ['protobuf', ProtobufFormat]] as const) {
    const enc = F.encode({ ...header, format: name }, payload)
    it(`${name}: clean round trip`, () => {
      expect(F.decode(enc).payload).toMatchObject({ iss: 'i', sub: 's', aud: ['a', 'b'], jti: 'j', data: { x: 'y'.repeat(50) } })
    })
    for (let cut = 2; cut < 62; cut += 2) { // cut 1 only drops the optional end marker
      it(`${name}: truncated by ${cut} bytes throws`, () => {
        expect(() => F.decode(enc.subarray(0, enc.length - cut))).toThrow()
      })
    }
    const r = rng(name === 'binary' ? 1 : 2)
    for (let i = 0; i < 40; i++) {
      it(`${name}: corruption #${i} throws or decodes, never hangs`, () => {
        const b = Buffer.from(enc)
        for (let k = 0; k < 3; k++) b[Math.floor(r() * b.length)] = Math.floor(r() * 256)
        try { F.decode(b) } catch (e) { expect(e).toBeInstanceOf(Error) }
      })
    }
  }
})

describe('base64url and time values', () => {
  const r = rng(3)
  for (let n = 0; n < 40; n++) {
    it(`base64url round trip ${n} bytes`, () => {
      const b = Buffer.from(Array.from({ length: n }, () => Math.floor(r() * 256)))
      const s = base64UrlEncode(b)
      expect(s).toMatch(/^[A-Za-z0-9_-]*$/)
      expect(base64UrlDecode(s).equals(b)).toBe(true)
    })
  }
  // parseTimeValue returns milliseconds; a number passes through as ms
  const times: [any, number][] = [[1, 1], [60, 60], ['1s', 1e3], ['30s', 3e4], ['1m', 6e4], ['5m', 3e5], ['1h', 3.6e6], ['2h', 7.2e6], ['1d', 8.64e7], ['7d', 6.048e8], ['1w', 6.048e8], ['1H', 3.6e6]]
  for (const [v, s] of times) it(`parseTimeValue(${JSON.stringify(v)}) = ${s}`, () => expect(parseTimeValue(v)).toBe(s))
  for (const bad of ['', 'abc', '1x', '-5m', 'h']) it(`parseTimeValue rejects ${JSON.stringify(bad)}`, () => expect(() => parseTimeValue(bad)).toThrow())
})

describe('revocation through verify: store × kind × method', () => {
  const stores = { memory: () => new MemoryStore({ autoCleanupInterval: 0 }), sqlite: () => new SQLiteStore({ memory: true, autoCleanupInterval: 0 } as any) }
  for (const [sname, mk] of Object.entries(stores)) for (const kind of KINDS) {
    const setup = async () => {
      const store = mk() as any, m = new RevocationManager({ store })
      const t = await sign({ userId: 'u1', sessionId: 's1' }, K[kind].s, { jti: () => randomBytes(8).toString('hex') })
      return { store, m, t, d: await verify(t, K[kind].v, { complete: true }) }
    }
    it(`${sname} / ${kind} / not revoked passes`, async () => {
      const { store, t } = await setup()
      await expect(verify(t, K[kind].v, { revocationStore: store })).resolves.toMatchObject({ userId: 'u1' })
      await store.disconnect()
    })
    it(`${sname} / ${kind} / revokeToken`, async () => {
      const { store, m, t, d } = await setup()
      await m.revokeToken(d, 'logout')
      await expect(verify(t, K[kind].v, { revocationStore: store })).rejects.toBeInstanceOf(TokenRevokedError)
      await store.disconnect()
    })
    it(`${sname} / ${kind} / revokeToken(string) needs verify options`, async () => {
      const { store, m, t } = await setup()
      await expect(m.revokeToken(t)).rejects.toThrow(/verify options/)
      await store.disconnect()
    })
    it(`${sname} / ${kind} / revokeUser then unrevokeUser`, async () => {
      const { store, m, t } = await setup()
      await m.revokeUser('u1')
      await expect(verify(t, K[kind].v, { revocationStore: store })).rejects.toBeInstanceOf(TokenRevokedError)
      await m.unrevokeUser('u1')
      await expect(verify(t, K[kind].v, { revocationStore: store })).resolves.toBeDefined()
      await store.disconnect()
    })
    it(`${sname} / ${kind} / revokeSession`, async () => {
      const { store, m, t } = await setup()
      await m.revokeSession('s1')
      await expect(verify(t, K[kind].v, { revocationStore: store })).rejects.toBeInstanceOf(TokenRevokedError)
      await store.disconnect()
    })
    it(`${sname} / ${kind} / other user unaffected`, async () => {
      const { store, m } = await setup()
      await m.revokeUser('u2')
      const t2 = await sign({ userId: 'u1' }, K[kind].s)
      await expect(verify(t2, K[kind].v, { revocationStore: store })).resolves.toBeDefined()
      await store.disconnect()
    })
    it(`${sname} / ${kind} / skipRevocationCheck`, async () => {
      const { store, m, t, d } = await setup()
      await m.revokeToken(d)
      await expect(verify(t, K[kind].v, { revocationStore: store, skipRevocationCheck: true })).resolves.toBeDefined()
      await store.disconnect()
    })
  }
})
