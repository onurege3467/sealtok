/**
 * Ultra-fast binary format encoder/decoder
 * Custom binary format optimized for speed and compactness
 */

import type { TokenHeader, TokenPayload } from '../types/index.js'

// Binary format constants
const HEADER_VERSION_OFFSET = 0
const HEADER_PURPOSE_OFFSET = 1
const HEADER_FORMAT_OFFSET = 2
const HEADER_SIZE = 3

// Type markers for payload fields
const MARKER_ISS = 0x01
const MARKER_SUB = 0x02
const MARKER_AUD = 0x03
const MARKER_EXP = 0x04
const MARKER_NBF = 0x05
const MARKER_IAT = 0x06
const MARKER_JTI = 0x07
const MARKER_DATA = 0x08
const MARKER_END = 0x00
const LONG = 0xffff

function writeStr(out: Buffer, o: number, marker: number, v: string | undefined, len: number): number {
  if (v === undefined) return o
  out[o] = marker
  if (len >= LONG) { out.writeUInt16BE(LONG, o + 1); out.writeUInt32BE(len, o + 3); o += 7 }
  else { out.writeUInt16BE(len, o + 1); o += 3 }
  return o + out.write(v, o, 'utf8')
}

function writeU32(out: Buffer, o: number, marker: number, v: number | undefined): number {
  if (v === undefined) return o
  out[o] = marker
  out.writeUInt16BE(4, o + 1)
  out.writeUInt32BE(v, o + 3)
  return o + 7
}

function readNum(buf: Buffer, start: number, length: number): number {
  if (length !== 4) throw new Error('Invalid payload: bad number field')
  return buf.readUInt32BE(start)
} // length escape: a 4-byte length follows

export class BinaryFormat {
  /**
   * Encode header to binary format
   */
  static encodeHeader(header: TokenHeader): Buffer {
    const buffer = Buffer.allocUnsafe(HEADER_SIZE)
    
    // Version: 1 byte
    buffer[HEADER_VERSION_OFFSET] = header.version === 'v1' ? 0x01 : header.version === 'v2' ? 0x02 : 0x03
    
    // Purpose: 1 byte
    buffer[HEADER_PURPOSE_OFFSET] = header.purpose === 'local' ? 0x01 : 0x02
    
    // Format: 1 byte
    buffer[HEADER_FORMAT_OFFSET] = header.format === 'binary' ? 0x01 : 0x02
    
    return buffer
  }

  /**
   * Decode header from binary format
   */
  static decodeHeader(buffer: Buffer): TokenHeader {
    if (buffer.length < HEADER_SIZE) {
      throw new Error('Invalid header: buffer too short')
    }
    
    const v = buffer[HEADER_VERSION_OFFSET], p = buffer[HEADER_PURPOSE_OFFSET], f = buffer[HEADER_FORMAT_OFFSET]
    if ((v !== 0x01 && v !== 0x02 && v !== 0x03) || (p !== 0x01 && p !== 0x02) || (f !== 0x01 && f !== 0x02)) {
      throw new Error('Invalid header: unknown version/purpose/format')
    }
    const version = v === 0x01 ? 'v1' : v === 0x02 ? 'v2' : 'v3'
    const purpose = p === 0x01 ? 'local' : 'public'
    const format = f === 0x01 ? 'binary' : 'protobuf'
    
    return { version, purpose, format } as TokenHeader
  }

  /**
   * Encode payload to binary format
   * Format: [marker] [length (2 bytes)] [data] ... [MARKER_END]
   * A field of >= 0xFFFF bytes uses [marker] [0xFFFF] [length (4 bytes)] [data].
   * Older decoders still read every field below 64 KB unchanged.
   */
  static encodePayload(payload: TokenPayload): Buffer {
    // String fields as [marker, value] in wire order; numbers are written directly (always 4 bytes)
    const aud = payload.aud === undefined ? undefined : Array.isArray(payload.aud) ? payload.aud.join('\x00') : payload.aud
    const data = payload.data === undefined ? undefined : JSON.stringify(payload.data)
    const iss = payload.iss, sub = payload.sub, jti = payload.jti
    const lIss = iss === undefined ? -1 : Buffer.byteLength(iss)
    const lSub = sub === undefined ? -1 : Buffer.byteLength(sub)
    const lAud = aud === undefined ? -1 : Buffer.byteLength(aud)
    const lJti = jti === undefined ? -1 : Buffer.byteLength(jti)
    const lData = data === undefined ? -1 : Buffer.byteLength(data)
    const field = (l: number) => (l < 0 ? 0 : (l >= LONG ? 7 : 3) + l)
    const size = 1 + field(lIss) + field(lSub) + field(lAud) + field(lJti) + field(lData) +
      (payload.exp !== undefined ? 7 : 0) + (payload.nbf !== undefined ? 7 : 0) + (payload.iat !== undefined ? 7 : 0)

    const out = Buffer.allocUnsafe(size)
    let o = 0
    o = writeStr(out, o, MARKER_ISS, iss, lIss)
    o = writeStr(out, o, MARKER_SUB, sub, lSub)
    o = writeStr(out, o, MARKER_AUD, aud, lAud)
    o = writeU32(out, o, MARKER_EXP, payload.exp)
    o = writeU32(out, o, MARKER_NBF, payload.nbf)
    o = writeU32(out, o, MARKER_IAT, payload.iat)
    o = writeStr(out, o, MARKER_JTI, jti, lJti)
    o = writeStr(out, o, MARKER_DATA, data, lData)
    out[o] = MARKER_END
    return out
  }

  /**
   * Decode payload from binary format
   */
  static decodePayload(buffer: Buffer): TokenPayload {
    const payload: TokenPayload = {}
    let offset = 0
    
    while (offset < buffer.length) {
      const marker = buffer[offset]
      if (marker === MARKER_END) break
      if (offset + 3 > buffer.length) throw new Error('Invalid payload: truncated data')
      let length = buffer.readUInt16BE(offset + 1)
      let start = offset + 3
      if (length === LONG) {
        if (start + 4 > buffer.length) throw new Error('Invalid payload: truncated data')
        length = buffer.readUInt32BE(start)
        start += 4
      }
      if (start + length > buffer.length) throw new Error('Invalid payload: data exceeds buffer')
      const end = start + length

      switch (marker) {
        case MARKER_ISS: payload.iss = buffer.toString('utf8', start, end); break
        case MARKER_SUB: payload.sub = buffer.toString('utf8', start, end); break
        case MARKER_AUD: {
          const audStr = buffer.toString('utf8', start, end)
          payload.aud = audStr.includes('\x00') ? audStr.split('\x00') : audStr
          break
        }
        case MARKER_EXP: payload.exp = readNum(buffer, start, length); break
        case MARKER_NBF: payload.nbf = readNum(buffer, start, length); break
        case MARKER_IAT: payload.iat = readNum(buffer, start, length); break
        case MARKER_JTI: payload.jti = buffer.toString('utf8', start, end); break
        case MARKER_DATA: payload.data = JSON.parse(buffer.toString('utf8', start, end)); break
        default: break // unknown marker, skip
      }
      offset = start + length
    }
    
    return payload
  }

  /**
   * Encode complete token (header + payload)
   */
  static encode(header: TokenHeader, payload: TokenPayload): Buffer {
    const headerBuffer = this.encodeHeader(header)
    const payloadBuffer = this.encodePayload(payload)
    
    // Format: [header size (2 bytes)] [header] [payload]
    const result = Buffer.allocUnsafe(2 + headerBuffer.length + payloadBuffer.length)
    result.writeUInt16BE(headerBuffer.length, 0)
    headerBuffer.copy(result, 2)
    payloadBuffer.copy(result, 2 + headerBuffer.length)
    
    return result
  }

  /**
   * Decode complete token
   */
  static decode(buffer: Buffer): { header: TokenHeader; payload: TokenPayload } {
    if (buffer.length < 2) {
      throw new Error('Invalid token: buffer too short')
    }
    
    const headerSize = buffer.readUInt16BE(0)
    
    if (buffer.length < 2 + headerSize) {
      throw new Error('Invalid token: header exceeds buffer')
    }
    
    const header = this.decodeHeader(buffer.subarray(2, 2 + headerSize))
    const payload = this.decodePayload(buffer.subarray(2 + headerSize))
    
    return { header, payload }
  }

  /**
   * Exact encoded size of a payload (header + size prefix included)
   */
  static getEncodedSize(payload: TokenPayload): number {
    return HEADER_SIZE + 2 + this.encodePayload(payload).length
  }
}
