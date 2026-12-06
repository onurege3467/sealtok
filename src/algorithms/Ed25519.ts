/**
 * Ed25519 (v1.public) — native node:crypto with a bounded KeyObject cache.
 * Keys are raw 32-byte buffers.
 */

import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto'
import { signAsync, verifyAsync } from './pool.js'

const KEY_SIZE = 32
const SIG_SIZE = 64
const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const CACHE_MAX = 64
const cache = new Map<string, KeyObject>()

/** A prepared KeyObject must be exactly this algorithm and key type (no algorithm confusion) */
function checked(k: KeyObject, type: 'private' | 'public'): KeyObject {
  if (k.type !== type || k.asymmetricKeyType !== 'ed25519') throw new Error(`Invalid ed25519 ${type} key`)
  return k
}

export interface Ed25519KeyPair {
  privateKey: Buffer
  publicKey: Buffer
}

function cached(tag: string, raw: Buffer, make: () => KeyObject): KeyObject {
  const id = tag + raw.toString('base64')
  let k = cache.get(id)
  if (!k) {
    if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value!)
    cache.set(id, (k = make()))
  }
  return k
}

function privKey(raw: Buffer | KeyObject): KeyObject {
  if (!Buffer.isBuffer(raw)) return checked(raw, 'private')
  if (raw.length !== KEY_SIZE) throw new Error(`Invalid private key size: expected ${KEY_SIZE} bytes, got ${raw.length}`)
  return cached('s', raw, () => createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, raw]), format: 'der', type: 'pkcs8' }))
}

function pubKey(raw: Buffer | KeyObject): KeyObject {
  if (!Buffer.isBuffer(raw)) return checked(raw, 'public')
  if (raw.length !== KEY_SIZE) throw new Error(`Invalid public key size: expected ${KEY_SIZE} bytes, got ${raw.length}`)
  return cached('p', raw, () => createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki' }))
}

export class Ed25519 {
  static async generateKeyPair(): Promise<Ed25519KeyPair> {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519')
    return {
      privateKey: (privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer).subarray(PKCS8_PREFIX.length),
      publicKey: (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(SPKI_PREFIX.length),
    }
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

  /** Derive the real Ed25519 public key from a raw private key */
  static getPublicKeyFromPrivate(privateKey: Buffer): Buffer {
    return (createPublicKey(privKey(privateKey)).export({ format: 'der', type: 'spki' }) as Buffer).subarray(SPKI_PREFIX.length)
  }
}
