import { describe, it, expect } from 'vitest'
import fc from 'fast-check'
import { sign, verify, inspect, keys, SealtokError } from '../src/index.js'
import * as web from '../src/web.js'

const RUNS = { numRuns: 300 }
const secret = keys.secret()
const ed = await keys.pair()
const wSecret = (await web.keys.import(keys.export(secret))) as web.SecretKey
const wPub = (await web.keys.import(keys.export(ed.publicKey))) as web.PublicKey
const wPriv = (await web.keys.import(keys.export(ed.privateKey))) as web.PrivateKey

// JSON values that survive JSON.stringify unchanged (no -0, no undefined)
const json = fc.jsonValue().map(v => JSON.parse(JSON.stringify(v)))
const data = fc.dictionary(fc.string(), json)
const claim = fc.string({ minLength: 1 }).filter(s => !s.includes('\0'))
const opts = fc.record({ issuer: claim, subject: claim, audience: fc.oneof(claim, fc.array(claim, { minLength: 1, maxLength: 3 })), jti: claim }, { requiredKeys: [] })

const isSealtok = (e: unknown) => e instanceof SealtokError || e instanceof web.SealtokError

describe('fuzz', () => {
  it('node sign → verify round-trips any payload and claims (binary + protobuf)', async () => {
    await fc.assert(fc.asyncProperty(data, opts, fc.constantFrom('binary', 'protobuf') as fc.Arbitrary<'binary' | 'protobuf'>, async (d, o, format) => {
      for (const [sk, vk] of [[secret, secret], [ed.privateKey, ed.publicKey]] as const) {
        const full = await verify(await sign(d, sk, { ...o, format }), vk, { complete: true })
        expect(full.payload.data).toEqual(d)
        if (o.subject) expect(full.payload.sub).toBe(o.subject)
        if (o.jti) expect(full.payload.jti).toBe(o.jti)
      }
    }), RUNS)
  })

  it('node and web read each other for any payload', async () => {
    await fc.assert(fc.asyncProperty(data, opts, async (d, o) => {
      expect(await web.verify(await sign(d, secret, o), wSecret)).toEqual(d)
      expect(await verify(await web.sign(d, wSecret, o), secret)).toEqual(d)
      expect(await verify(await web.sign(d, wPriv, o), ed.publicKey)).toEqual(d)
      expect(await web.verify(await sign(d, ed.privateKey, o), wPub)).toEqual(d)
    }), RUNS)
  })

  it('any single-character change to a token is rejected', async () => {
    const tokens = await Promise.all([sign({ admin: false, n: 1 }, secret), sign({ admin: false, n: 1 }, ed.privateKey)])
    await fc.assert(fc.asyncProperty(fc.nat(), fc.nat(), fc.constantFrom(0, 1), async (pos, ch, which) => {
      const t = tokens[which]!
      const i = pos % t.length
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.'
      const c = alphabet[ch % alphabet.length]!
      if (c === t[i]) return
      const bad = t.slice(0, i) + c + t.slice(i + 1)
      const key = which ? ed.publicKey : secret
      // A change in the unused low bits of the last base64 char decodes to the same bytes; anything else must fail
      const ok = await verify(bad, key).then(() => true, e => { if (!isSealtok(e)) throw e; return false })
      if (ok) {
        // Only unused low bits of a segment's last base64 char may differ: both segments must decode to the same bytes
        const seg = (x: string) => x.split('.').map(p => Buffer.from(p, 'base64url'))
        expect(seg(bad)).toEqual(seg(t))
      }
    }), { numRuns: 1000 })
  })

  it('random strings never crash verify/inspect with anything but a SealtokError', async () => {
    const tok = fc.oneof(fc.string(), fc.tuple(fc.base64String(), fc.base64String()).map(([a, b]) => `${a.replace(/=/g, '')}.${b.replace(/=/g, '')}`),
      fc.uint8Array({ maxLength: 300 }).map(b => `${Buffer.from(b).toString('base64url')}.${Buffer.from(b.slice(3)).toString('base64url')}`))
    await fc.assert(fc.asyncProperty(tok, async (s) => {
      for (const run of [() => verify(s, secret), () => verify(s, ed.publicKey), () => web.verify(s, wSecret), () => web.verify(s, wPub)]) {
        await run().then(() => { throw new Error('random input verified') }, e => { if (!isSealtok(e)) throw e })
      }
      for (const run of [() => inspect(s), () => web.inspect(s)]) {
        try { run() } catch (e) { if (!isSealtok(e)) throw e }
      }
    }), { numRuns: 2000 })
  })

  it('signed random binary bodies never crash the decoder', async () => {
    // Valid signature over arbitrary bytes: the decoder itself must reject cleanly, never hang or throw a TypeError
    const { Ed25519 } = await import('../src/advanced.js')
    const raw = (await import('../src/sealtok.js')).rawBytes(ed.privateKey)
    await fc.assert(fc.asyncProperty(fc.uint8Array({ maxLength: 200 }), fc.constantFrom(1, 2), async (body, format) => {
      const header = Buffer.from([1, 2, format])
      const msg = Buffer.concat([header, body])
      const sig = await Ed25519.sign(msg, raw)
      const t = `${msg.toString('base64url')}.${Buffer.from(sig).toString('base64url')}`
      await verify(t, ed.publicKey).catch(e => { if (!isSealtok(e)) throw e })
      if (format === 1) await web.verify(t, wPub).catch(e => { if (!isSealtok(e)) throw e })
    }), { numRuns: 1000 })
  })
})
