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
const LONG = 0xffff // length escape: a 4-byte length follows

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
    const fields: Array<[number, Buffer]> = []
    const str = (m: number, v: string) => fields.push([m, Buffer.from(v, 'utf8')])
    const u32 = (m: number, v: number) => { const b = Buffer.allocUnsafe(4); b.writeUInt32BE(v, 0); fields.push([m, b]) }
    if (payload.iss !== undefined) str(MARKER_ISS, payload.iss)
    if (payload.sub !== undefined) str(MARKER_SUB, payload.sub)
    if (payload.aud !== undefined) str(MARKER_AUD, Array.isArray(payload.aud) ? payload.aud.join('\x00') : payload.aud)
    if (payload.exp !== undefined) u32(MARKER_EXP, payload.exp)
    if (payload.nbf !== undefined) u32(MARKER_NBF, payload.nbf)
    if (payload.iat !== undefined) u32(MARKER_IAT, payload.iat)
    if (payload.jti !== undefined) str(MARKER_JTI, payload.jti)
    if (payload.data !== undefined) str(MARKER_DATA, JSON.stringify(payload.data))

    let size = 1
    for (const [, d] of fields) size += (d.length >= LONG ? 7 : 3) + d.length
    const out = Buffer.allocUnsafe(size)
    let o = 0
    for (const [m, d] of fields) {
      out[o] = m
      if (d.length >= LONG) { out.writeUInt16BE(LONG, o + 1); out.writeUInt32BE(d.length, o + 3); o += 7 }
      else { out.writeUInt16BE(d.length, o + 1); o += 3 }
      o += d.copy(out, o)
    }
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
      const data = buffer.subarray(start, start + length)
      const num = () => { if (length !== 4) throw new Error('Invalid payload: bad number field'); return data.readUInt32BE(0) }
      
      switch (marker) {
        case MARKER_ISS: payload.iss = data.toString('utf8'); break
        case MARKER_SUB: payload.sub = data.toString('utf8'); break
        case MARKER_AUD: {
          const audStr = data.toString('utf8')
          payload.aud = audStr.includes('\x00') ? audStr.split('\x00') : audStr
          break
        }
        case MARKER_EXP: payload.exp = num(); break
        case MARKER_NBF: payload.nbf = num(); break
        case MARKER_IAT: payload.iat = num(); break
        case MARKER_JTI: payload.jti = data.toString('utf8'); break
        case MARKER_DATA: payload.data = JSON.parse(data.toString('utf8')); break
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
