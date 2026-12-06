/**
 * Signature work on libuv's thread pool (callback form of node:crypto sign/verify),
 * so concurrent sign/verify calls use several cores and never block the event loop.
 * Pool size: UV_THREADPOOL_SIZE (default 4). AES-GCM stays synchronous: it is too
 * short (~4 µs) to pay for the thread hop.
 */
import { sign, verify, type KeyObject } from 'node:crypto'

export const settings = { threads: true }

export function signAsync(data: Buffer, key: KeyObject): Promise<Buffer> | Buffer {
  if (!settings.threads) return sign(null, data, key)
  return new Promise((res, rej) => sign(null, data, key, (e, s) => (e ? rej(e) : res(s))))
}

export function verifyAsync(data: Buffer, key: KeyObject, sig: Buffer): Promise<boolean> | boolean {
  if (!settings.threads) return verify(null, data, key, sig)
  return new Promise((res) => verify(null, data, key, sig, (e, ok) => res(!e && ok)))
}
