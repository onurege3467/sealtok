/**
 * ML-DSA-65 (NIST FIPS 204, CNSA 2.0) — post-quantum signatures for v3.public.
 * Native node:crypto (Node >= 24.7). Keys: 32-byte seed (private), 1952-byte raw public key.
 */

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto'
import { signAsync, verifyAsync } from './pool.js'

const SEED_SIZE = 32
const PUBLIC_KEY_SIZE = 1952
const SIG_SIZE = 3309
const PKCS8_PREFIX = Buffer.from('3034020100300b060960864801650304031204228020', 'hex')
const SPKI_PREFIX = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex')
const CACHE_MAX = 32
const cache = new Map<string, KeyObject>()

/** A prepared KeyObject must be exactly this algorithm and key type (no algorithm confusion) */
function checked(k: KeyObject, type: 'private' | 'public'): KeyObject {
  if (k.type !== type || (k.asymmetricKeyType as string) !== 'ml-dsa-65') throw new Error(`Invalid ml-dsa-65 ${type} key`)
  return k
}

export interface MLDSA65KeyPair {
  privateKey: Buffer
  publicKey: Buffer
}

function cached(id: string, make: () => KeyObject): KeyObject {
  let k = cache.get(id)
  if (!k) {
    if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value!)
    cache.set(id, (k = make()))
  }
  return k
}

function privKey(seed: Buffer | KeyObject): KeyObject {
  if (!Buffer.isBuffer(seed)) return checked(seed, 'private')
  if (seed.length !== SEED_SIZE) throw new Error(`Invalid ML-DSA-65 private key size: expected ${SEED_SIZE} bytes, got ${seed.length}`)
  return cached('s' + seed.toString('base64'), () =>
    createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' }))
}

function pubKey(raw: Buffer | KeyObject): KeyObject {
  if (!Buffer.isBuffer(raw)) return checked(raw, 'public')
  if (raw.length !== PUBLIC_KEY_SIZE) throw new Error(`Invalid ML-DSA-65 public key size: expected ${PUBLIC_KEY_SIZE} bytes, got ${raw.length}`)
  // Large key: cache by SHA-256 of the full key (collision-resistant, cheaper map key)
  return cached('p' + createHash('sha256').update(raw).digest('base64'), () =>
    createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki' }))
}

export class MLDSA65 {
  static isSupported(): boolean {
    try {
      generateKeyPairSync('ml-dsa-65' as 'ed25519')
      return true
    } catch {
      return false
    }
  }

  static async generateKeyPair(): Promise<MLDSA65KeyPair> {
    const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-65' as 'ed25519')
    const sk = privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer
    const pk = publicKey.export({ format: 'der', type: 'spki' }) as Buffer
    if (!sk.subarray(0, PKCS8_PREFIX.length).equals(PKCS8_PREFIX)) throw new Error('Unexpected ML-DSA-65 PKCS8 encoding')
    return { privateKey: sk.subarray(PKCS8_PREFIX.length), publicKey: pk.subarray(SPKI_PREFIX.length) }
  }

  static async sign(data: Buffer, privateKey: Buffer | KeyObject): Promise<Buffer> {
    return signAsync(data, privKey(privateKey))
  }

  static async verify(data: Buffer, signature: Buffer, publicKey: Buffer | KeyObject): Promise<boolean> {
    if (signature.length !== SIG_SIZE) return false
    try {
      return await verifyAsync(data, pubKey(publicKey), signature)
    } catch {
      return false
    }
  }

  static getPublicKeyFromPrivate(privateKey: Buffer): Buffer {
    return (createPublicKey(privKey(privateKey)).export({ format: 'der', type: 'spki' }) as Buffer).subarray(SPKI_PREFIX.length)
  }
}
