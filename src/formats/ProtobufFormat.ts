/**
 * Protocol Buffers format encoder/decoder
 * Optional format for maximum compatibility
 */

import type { TokenHeader, TokenPayload } from '../types/index.js'

// Simple protobuf-like encoding (simplified implementation)
// In production, use actual protobufjs library

const WIRE_TYPE_VARINT = 0
const WIRE_TYPE_LENGTH_DELIMITED = 2

// Field numbers
const FIELD_VERSION = 1
const FIELD_PURPOSE = 2
const FIELD_FORMAT = 3
const FIELD_ISS = 1
const FIELD_SUB = 2
const FIELD_AUD = 3
const FIELD_EXP = 4
const FIELD_NBF = 5
const FIELD_IAT = 6
const FIELD_JTI = 7
const FIELD_DATA = 8

export class ProtobufFormat {
  /**
   * Encode varint (variable-length integer)
   */
  private static encodeVarint(value: number): Buffer {
    const bytes: number[] = []
    
    while (value > 127) {
      bytes.push((value & 0x7f) | 0x80)
      value >>>= 7
    }
    
    bytes.push(value)
    return Buffer.from(bytes)
  }

  /**
   * Decode varint
   */
  private static decodeVarint(buffer: Buffer, offset: number): { value: number; bytesRead: number } {
    let value = 0
    let shift = 0
    let bytesRead = 0
    
    while (true) {
      if (offset + bytesRead >= buffer.length) {
        throw new Error('Invalid varint: buffer exhausted')
      }
      
      const byte = buffer[offset + bytesRead]
      value += (byte & 0x7f) * 2 ** shift // unsigned: never negative
      bytesRead++
      
      if ((byte & 0x80) === 0) {
        break
      }
      
      shift += 7
      if (shift >= 32) {
        throw new Error('Invalid varint: too large')
      }
    }
    
    return { value, bytesRead }
  }

  /**
   * Encode field key (field number + wire type)
   */
  private static encodeFieldKey(fieldNumber: number, wireType: number): Buffer {
    return this.encodeVarint((fieldNumber << 3) | wireType)
  }

  /**
   * Encode string field
   */
  private static encodeStringField(fieldNumber: number, value: string): Buffer {
    const data = Buffer.from(value, 'utf8')
    const key = this.encodeFieldKey(fieldNumber, WIRE_TYPE_LENGTH_DELIMITED)
    const length = this.encodeVarint(data.length)
    return Buffer.concat([key, length, data])
  }

  /**
   * Encode uint32 field
   */
  private static encodeUint32Field(fieldNumber: number, value: number): Buffer {
    const key = this.encodeFieldKey(fieldNumber, WIRE_TYPE_VARINT)
    const data = this.encodeVarint(value)
    return Buffer.concat([key, data])
  }

  /**
   * Encode header to protobuf format
   */
  static encodeHeader(header: TokenHeader): Buffer {
    const chunks: Buffer[] = []
    
    // Version: enum -> varint
    const versionValue = header.version === 'v1' ? 1 : header.version === 'v2' ? 2 : 3
    chunks.push(this.encodeUint32Field(FIELD_VERSION, versionValue))
    
    // Purpose: enum -> varint
    const purposeValue = header.purpose === 'local' ? 1 : 2
    chunks.push(this.encodeUint32Field(FIELD_PURPOSE, purposeValue))
    
    // Format: enum -> varint
    const formatValue = header.format === 'binary' ? 1 : 2
    chunks.push(this.encodeUint32Field(FIELD_FORMAT, formatValue))
    
    return Buffer.concat(chunks)
  }

  /**
   * Read one field with bounds checks. Unknown wire types are rejected.
   */
  private static readField(buffer: Buffer, offset: number): { field: number; wire: number; num: number; bytes?: Buffer; next: number } {
    const { value: key, bytesRead } = this.decodeVarint(buffer, offset)
    offset += bytesRead
    const field = key >>> 3, wire = key & 0x07
    if (wire === WIRE_TYPE_VARINT) {
      const v = this.decodeVarint(buffer, offset)
      return { field, wire, num: v.value, next: offset + v.bytesRead }
    }
    if (wire === WIRE_TYPE_LENGTH_DELIMITED) {
      const { value: length, bytesRead: lb } = this.decodeVarint(buffer, offset)
      const start = offset + lb
      if (start + length > buffer.length) throw new Error('Invalid field length')
      return { field, wire, num: length, bytes: buffer.subarray(start, start + length), next: start + length }
    }
    throw new Error('Unsupported wire type')
  }

  /**
   * Decode header from protobuf format
   */
  static decodeHeader(buffer: Buffer): TokenHeader {
    const header: Partial<TokenHeader> = {}
    let offset = 0
    while (offset < buffer.length) {
      const f = this.readField(buffer, offset)
      offset = f.next
      if (f.field < FIELD_VERSION || f.field > FIELD_FORMAT) continue // unknown field, skipped
      if (f.wire !== WIRE_TYPE_VARINT) throw new Error('Invalid header: wrong wire type')
      if (f.field === FIELD_VERSION) {
        if (f.num < 1 || f.num > 3) throw new Error('Invalid header: unknown version')
        header.version = f.num === 1 ? 'v1' : f.num === 2 ? 'v2' : 'v3'
      } else {
        if (f.num !== 1 && f.num !== 2) throw new Error('Invalid header: unknown purpose/format')
        if (f.field === FIELD_PURPOSE) header.purpose = f.num === 1 ? 'local' : 'public'
        else header.format = f.num === 1 ? 'binary' : 'protobuf'
      }
    }
    return header as TokenHeader
  }

  /**
   * Encode payload to protobuf format
   */
  static encodePayload(payload: TokenPayload): Buffer {
    const chunks: Buffer[] = []
    
    if (payload.iss !== undefined) {
      chunks.push(this.encodeStringField(FIELD_ISS, payload.iss))
    }
    
    if (payload.sub !== undefined) {
      chunks.push(this.encodeStringField(FIELD_SUB, payload.sub))
    }
    
    if (payload.aud !== undefined) {
      const audStr = Array.isArray(payload.aud) ? payload.aud.join('\x00') : payload.aud
      chunks.push(this.encodeStringField(FIELD_AUD, audStr))
    }
    
    if (payload.exp !== undefined) {
      chunks.push(this.encodeUint32Field(FIELD_EXP, payload.exp))
    }
    
    if (payload.nbf !== undefined) {
      chunks.push(this.encodeUint32Field(FIELD_NBF, payload.nbf))
    }
    
    if (payload.iat !== undefined) {
      chunks.push(this.encodeUint32Field(FIELD_IAT, payload.iat))
    }
    
    if (payload.jti !== undefined) {
      chunks.push(this.encodeStringField(FIELD_JTI, payload.jti))
    }
    
    if (payload.data !== undefined) {
      const dataStr = JSON.stringify(payload.data)
      chunks.push(this.encodeStringField(FIELD_DATA, dataStr))
    }
    
    return Buffer.concat(chunks)
  }

  /**
   * Decode payload from protobuf format
   */
  static decodePayload(buffer: Buffer): TokenPayload {
    const payload: TokenPayload = {}
    let offset = 0
    while (offset < buffer.length) {
      const f = this.readField(buffer, offset)
      offset = f.next
      if (f.field < FIELD_ISS || f.field > FIELD_DATA) continue // unknown field, skipped
      const isNum = f.field === FIELD_EXP || f.field === FIELD_NBF || f.field === FIELD_IAT
      if (f.wire !== (isNum ? WIRE_TYPE_VARINT : WIRE_TYPE_LENGTH_DELIMITED)) throw new Error('Invalid payload: wrong wire type')
      const str = f.bytes?.toString('utf8') ?? ''
      switch (f.field) {
        case FIELD_ISS: payload.iss = str; break
        case FIELD_SUB: payload.sub = str; break
        case FIELD_AUD: payload.aud = str.includes('\x00') ? str.split('\x00') : str; break
        case FIELD_EXP: payload.exp = f.num; break
        case FIELD_NBF: payload.nbf = f.num; break
        case FIELD_IAT: payload.iat = f.num; break
        case FIELD_JTI: payload.jti = str; break
        case FIELD_DATA: payload.data = JSON.parse(str); break
      }
    }
    return payload
  }

  /**
   * Encode complete token (header + payload)
   */
  static encode(header: TokenHeader, payload: TokenPayload): Buffer {
    const headerBuffer = this.encodeHeader(header)
    const payloadBuffer = this.encodePayload(payload)
    
    // Format: [header length (varint)] [header] [payload length (varint)] [payload]
    const headerLen = this.encodeVarint(headerBuffer.length)
    const payloadLen = this.encodeVarint(payloadBuffer.length)
    
    return Buffer.concat([headerLen, headerBuffer, payloadLen, payloadBuffer])
  }

  /**
   * Decode complete token
   */
  static decode(buffer: Buffer): { header: TokenHeader; payload: TokenPayload } {
    let offset = 0
    
    // Decode header length
    const { value: headerLen, bytesRead: headerLenBytes } = this.decodeVarint(buffer, offset)
    offset += headerLenBytes
    
    if (offset + headerLen > buffer.length) {
      throw new Error('Invalid token: header exceeds buffer')
    }
    
    const header = this.decodeHeader(buffer.subarray(offset, offset + headerLen))
    offset += headerLen
    
    // Decode payload length
    const { value: payloadLen, bytesRead: payloadLenBytes } = this.decodeVarint(buffer, offset)
    offset += payloadLenBytes
    
    if (offset + payloadLen > buffer.length) {
      throw new Error('Invalid token: payload exceeds buffer')
    }
    
    const payload = this.decodePayload(buffer.subarray(offset, offset + payloadLen))
    
    return { header, payload }
  }

  /**
   * Get size estimate for payload
   */
  static getEncodedSize(payload: TokenPayload): number {
    let size = 10 // Approximate header size
    
    if (payload.iss) size += 2 + Buffer.byteLength(payload.iss, 'utf8')
    if (payload.sub) size += 2 + Buffer.byteLength(payload.sub, 'utf8')
    if (payload.aud) {
      const audStr = Array.isArray(payload.aud) ? payload.aud.join('\x00') : payload.aud
      size += 2 + Buffer.byteLength(audStr, 'utf8')
    }
    if (payload.exp) size += 5
    if (payload.nbf) size += 5
    if (payload.iat) size += 5
    if (payload.jti) size += 2 + Buffer.byteLength(payload.jti, 'utf8')
    if (payload.data) size += 2 + Buffer.byteLength(JSON.stringify(payload.data), 'utf8')
    
    return size
  }
}
