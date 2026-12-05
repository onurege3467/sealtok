/**
 * AES-256-GCM (v1.local / v2.local) — native node:crypto, synchronous core.
 * Format: [iv (12)] [ciphertext] [tag (16)]
 */

import { createCipheriv, createDecipheriv, randomBytes, pbkdf2, type KeyObject } from 'node:crypto'
import { promisify } from 'node:util'

const KEY_SIZE = 32
const IV_SIZE = 12
const TAG_SIZE = 16
const ALG = 'aes-256-gcm'
const pbkdf2Async = promisify(pbkdf2)

/** A Buffer, or a prepared secret KeyObject (about 4x faster: no key setup per call) */
export type AESKey = Buffer | KeyObject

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
    checkKey(key)
    const iv = randomBytes(IV_SIZE)
    const cipher = createCipheriv(ALG, key, iv) // GCM tag defaults to 16 bytes; the decipher enforces it
    if (aad) cipher.setAAD(aad)
    return Buffer.concat([iv, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()])
  }

  static async decrypt(ciphertext: Buffer, key: AESKey, aad?: Buffer): Promise<Buffer> {
    if (ciphertext.length < IV_SIZE + TAG_SIZE) throw new Error('Ciphertext too short')
    checkKey(key)
    try {
      const decipher = createDecipheriv(ALG, key, ciphertext.subarray(0, IV_SIZE), { authTagLength: TAG_SIZE })
      if (aad) decipher.setAAD(aad)
      decipher.setAuthTag(ciphertext.subarray(ciphertext.length - TAG_SIZE))
      return Buffer.concat([decipher.update(ciphertext.subarray(IV_SIZE, ciphertext.length - TAG_SIZE)), decipher.final()])
    } catch {
      throw new Error('Decryption failed: invalid key or corrupted data')
    }
  }

  /** Derive key from password using PBKDF2-SHA256 (OWASP 2023: >= 600k iterations) */
  static async deriveKey(password: string, salt: Buffer, iterations = 600_000): Promise<Buffer> {
    return pbkdf2Async(password, salt, iterations, KEY_SIZE, 'sha256')
  }
}
