/**
 * Algorithm factory and registry
 */

import type { KeyObject } from 'node:crypto'
import { AES256GCM } from './AES256GCM.js'
import { Ed25519, type Ed25519KeyPair } from './Ed25519.js'
import { MLDSA65, type MLDSA65KeyPair } from './MLDSA65.js'
import type { Algorithm, ICryptoEngine, CryptoKeyPair } from '../types/index.js'

export { AES256GCM, Ed25519, MLDSA65, type Ed25519KeyPair, type MLDSA65KeyPair }

export class CryptoEngine implements ICryptoEngine {
  private algorithm: Algorithm

  constructor(algorithm: Algorithm) {
    this.algorithm = algorithm
  }

  async encrypt(data: Buffer, key: Buffer | KeyObject, aad?: Buffer): Promise<Buffer> {
    switch (this.algorithm) {
      case 'v1.local':
      case 'v2.local':
        return AES256GCM.encrypt(data, key, aad)
      default:
        throw new Error(`Encryption not supported for algorithm: ${this.algorithm}`)
    }
  }

  async decrypt(data: Buffer, key: Buffer | KeyObject, aad?: Buffer): Promise<Buffer> {
    switch (this.algorithm) {
      case 'v1.local':
      case 'v2.local':
        return AES256GCM.decrypt(data, key, aad)
      default:
        throw new Error(`Decryption not supported for algorithm: ${this.algorithm}`)
    }
  }

  async sign(data: Buffer, privateKey: Buffer | KeyObject): Promise<Buffer> {
    switch (this.algorithm) {
      case 'v1.public':
        return Ed25519.sign(data, privateKey)
      case 'v3.public':
        return MLDSA65.sign(data, privateKey)
      default:
        throw new Error(`Signing not supported for algorithm: ${this.algorithm}`)
    }
  }

  async verify(data: Buffer, signature: Buffer, publicKey: Buffer | KeyObject): Promise<boolean> {
    switch (this.algorithm) {
      case 'v1.public':
        return Ed25519.verify(data, signature, publicKey)
      case 'v3.public':
        return MLDSA65.verify(data, signature, publicKey)
      default:
        throw new Error(`Verification not supported for algorithm: ${this.algorithm}`)
    }
  }

  async generateKey(): Promise<Buffer> {
    switch (this.algorithm) {
      case 'v1.local':
      case 'v2.local':
        return AES256GCM.generateKey()
      default:
        throw new Error(`Key generation not supported for algorithm: ${this.algorithm}`)
    }
  }

  async generateKeyPair(): Promise<CryptoKeyPair> {
    switch (this.algorithm) {
      case 'v1.public':
        return Ed25519.generateKeyPair()
      case 'v3.public':
        return MLDSA65.generateKeyPair()
      default:
        throw new Error(`Key pair generation not supported for algorithm: ${this.algorithm}`)
    }
  }

  static isLocal(algorithm: Algorithm): boolean {
    return algorithm === 'v1.local' || algorithm === 'v2.local'
  }

  static isPublic(algorithm: Algorithm): boolean {
    return algorithm === 'v1.public' || algorithm === 'v3.public'
  }

  static getVersion(algorithm: Algorithm): 'v1' | 'v2' | 'v3' {
    return algorithm.split('.')[0] as 'v1' | 'v2' | 'v3'
  }

  static getPurpose(algorithm: Algorithm): 'local' | 'public' {
    return algorithm.split('.')[1] as 'local' | 'public'
  }
}
