/**
 * AES-256-GCM (v1.local / v2.local) — native node:crypto, synchronous core.
 * Format: [iv (12)] [ciphertext] [tag (16)]
 */

import { createCipheriv, createDecipheriv, randomBytes, randomFillSync, pbkdf2, type KeyObject } from 'node:crypto'
import { promisify } from 'node:util'

const KEY_SIZE = 32
const IV_SIZE = 12
const TAG_SIZE = 16
const ALG = 'aes-256-gcm'
const pbkdf2Async = promisify(pbkdf2)

/** A Buffer, or a prepared secret KeyObject (about 4x faster: no key setup per call) */
export type AESKey = Buffer | KeyObject

// IVs come from a CSPRNG pool refilled 4 KB at a time: one syscall per ~341 tokens instead of one each.
// Every IV is still 96 fresh random bits, never reused.
const POOL = Buffer.allocUnsafe(4096)
let poolPos = POOL.length
function nextIv(out: Buffer): void {
  if (poolPos + IV_SIZE > POOL.length) { randomFillSync(POOL); poolPos = 0 }
  POOL.copy(out, 0, poolPos, poolPos + IV_SIZE)
  POOL.fill(0, poolPos, poolPos + IV_SIZE) // do not keep used IV bytes around
  poolPos += IV_SIZE
}

function checkKey(key: AESKey): void {
  if ((Buffer.isBuffer(key) ? key.length : key.type === 'secret' ? key.symmetricKeySize : -1) !== KEY_SIZE) {
    throw new Error(`Invalid key size: expected ${KEY_SIZE} bytes, got ${Buffer.isBuffer(key) ? key.length : key.symmetricKeySize}`)
  }
}

export class AES256GCM {
  static async generateKey(): Promise<Buffer> {
    return randomBytes(KEY_SIZE)
  }

  static async encrypt(plaintext: Buffer, key: AESKey, aad?: Buffer): Promise<Buffer> {
    return AES256GCM.encryptSync(plaintext, key, aad)
  }

  /** Same as encrypt(), without the Promise (AES-GCM is synchronous in node:crypto) */
  static encryptSync(plaintext: Buffer, key: AESKey, aad?: Buffer): Buffer {
    checkKey(key)
    // Output: iv (12) | ciphertext (same length as plaintext) | tag (16), written into one buffer
    const out = Buffer.allocUnsafe(IV_SIZE + plaintext.length + TAG_SIZE)
    const iv = out.subarray(0, IV_SIZE)
    nextIv(iv)
    const cipher = createCipheriv(ALG, key, iv) // GCM tag defaults to 16 bytes
    if (aad) cipher.setAAD(aad)
    const body = cipher.update(plaintext)
    body.copy(out, IV_SIZE)
    const fin = cipher.final() // empty for GCM
    if (fin.length) throw new Error('Unexpected cipher output')
    cipher.getAuthTag().copy(out, IV_SIZE + plaintext.length)
    return out
  }

  static async decrypt(ciphertext: Buffer, key: AESKey, aad?: Buffer): Promise<Buffer> {
    return AES256GCM.decryptSync(ciphertext, key, aad)
  }

  /** Same as decrypt(), without the Promise */
  static decryptSync(ciphertext: Buffer, key: AESKey, aad?: Buffer): Buffer {
    if (ciphertext.length < IV_SIZE + TAG_SIZE) throw new Error('Ciphertext too short')
    checkKey(key)
    try {
      // The tag slice is always exactly TAG_SIZE bytes, so no authTagLength option is needed (it costs ~16% of verify)
      const decipher = createDecipheriv(ALG, key, ciphertext.subarray(0, IV_SIZE))
      if (aad) decipher.setAAD(aad)
      decipher.setAuthTag(ciphertext.subarray(ciphertext.length - TAG_SIZE))
      const out = decipher.update(ciphertext.subarray(IV_SIZE, ciphertext.length - TAG_SIZE))
      decipher.final() // throws on a bad tag; returns nothing for GCM
      return out
    } catch {
      throw new Error('Decryption failed: invalid key or corrupted data')
    }
  }

  /** Derive key from password using PBKDF2-SHA256 (OWASP 2023: >= 600k iterations) */
  static async deriveKey(password: string, salt: Buffer, iterations = 600_000): Promise<Buffer> {
    return pbkdf2Async(password, salt, iterations, KEY_SIZE, 'sha256')
  }
}
