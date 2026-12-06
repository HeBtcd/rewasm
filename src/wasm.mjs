


import { createHash } from 'node:crypto';
import { bindRawBytes, concatBytes, errorResult, getRawBytes, normalizeParseError, successResult } from './result.mjs';

export class WasmParseError extends Error {
  constructor(code, message, offset = null, detail = null) {
    super(offset === null ? `[${code}] ${message}` : `[${code}] ${message} (at offset ${offset})`);
    this.name = 'WasmParseError';
    this.code = code;
    this.offset = offset;
    this.detail = detail;
  }
}

export const WASM_MAGIC = Object.freeze([0x00, 0x61, 0x73, 0x6d]);
export const WASM_VERSION = 1;

export const SECTION_NAMES = Object.freeze({
  0: 'custom',
  1: 'type',
  2: 'import',
  3: 'function',
  4: 'table',
  5: 'memory',
  6: 'global',
  7: 'export',
  8: 'start',
  9: 'element',
  10: 'code',
  11: 'data',
  12: 'datacount',
});



export const CANONICAL_SECTION_ORDER = Object.freeze({
  1: 1,
  2: 2,
  3: 3,
  4: 4,
  5: 5,
  6: 6,
  7: 7,
  8: 8,
  9: 9,
  12: 10,
  10: 11,
  11: 12,
});

const VALTYPE_NAMES = Object.freeze({
  0x7f: 'i32',
  0x7e: 'i64',
  0x7d: 'f32',
  0x7c: 'f64',
  0x7b: 'v128',
  0x70: 'funcref',
  0x6f: 'externref',
});

const REFTYPE_NAMES = Object.freeze({
  0x70: 'funcref',
  0x6f: 'externref',
});

const EXTERN_KIND_NAMES = Object.freeze({
  0x00: 'func',
  0x01: 'table',
  0x02: 'memory',
  0x03: 'global',
});

const NAME_SUBSECTION_NAMES = Object.freeze({
  0: 'module',
  1: 'function',
  2: 'local',
  3: 'label',
  4: 'type',
  5: 'table',
  6: 'memory',
  7: 'global',
  8: 'elemsegment',
  9: 'datasegment',
  10: 'field',
  11: 'tag',
});

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

function ensureUint8Array(input, label = 'bytes') {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new WasmParseError('INVALID_INPUT', `${label} must be a Uint8Array, Buffer, or ArrayBuffer`);
}

function bytesToHex(bytes, start = 0, end = bytes.length) {
  let out = '';
  for (let i = start; i < end; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

class BinaryReader {
  constructor(bytes, start = 0, end = bytes.length, baseOffset = 0) {
    this.bytes = bytes;
    this.pos = start;
    this.start = start;
    this.end = end;
    this.baseOffset = baseOffset;
  }

  get remaining() {
    return this.end - this.pos;
  }

  get absOffset() {
    return this.baseOffset + this.pos;
  }

  requireBytes(count, context) {
    if (count < 0 || this.pos + count > this.end) {
      throw new WasmParseError(
        'UNEXPECTED_EOF',
        `Unexpected end of input while reading ${context} (needed ${count} bytes, ${this.remaining} remaining)`,
        this.absOffset,
      );
    }
  }

  readByte(context = 'byte') {
    this.requireBytes(1, context);
    return this.bytes[this.pos++];
  }

  readU32LE(context = 'u32') {
    this.requireBytes(4, context);
    const p = this.pos;
    const b = this.bytes;
    const val = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
    this.pos += 4;
    return val;
  }

  readF32(context = 'f32') {
    this.requireBytes(4, context);
    const view = new DataView(this.bytes.buffer, this.bytes.byteOffset + this.pos, 4);
    const bits = view.getUint32(0, true) >>> 0;
    const val = view.getFloat32(0, true);
    this.pos += 4;
    if (Number.isNaN(val)) {
      return { value: 'NaN', bits: bits.toString(16).padStart(8, '0'), encoding: 'ieee754-binary32-le' };
    }
    return Number.isFinite(val) ? val : String(val);
  }

  readF64(context = 'f64') {
    this.requireBytes(8, context);
    const view = new DataView(this.bytes.buffer, this.bytes.byteOffset + this.pos, 8);
    const bits = view.getBigUint64(0, true).toString(16).padStart(16, '0');
    const val = view.getFloat64(0, true);
    this.pos += 8;
    if (Number.isNaN(val)) {
      return { value: 'NaN', bits, encoding: 'ieee754-binary64-le' };
    }
    return Number.isFinite(val) ? val : String(val);
  }

  readVarUint32(context = 'u32 LEB128') {
    const startOffset = this.absOffset;
    let result = 0;
    let shift = 0;
    for (let i = 0; i < 5; i++) {
      if (this.pos >= this.end) {
        throw new WasmParseError('TRUNCATED_LEB128', `Truncated ${context}`, startOffset);
      }
      const byte = this.bytes[this.pos++];
      if (i === 4 && (byte & 0xf0) !== 0) {
        throw new WasmParseError('OVERLONG_LEB128', `Invalid or overflowing ${context}`, startOffset);
      }
      result |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) {
        return result >>> 0;
      }
      shift += 7;
    }
    throw new WasmParseError('OVERLONG_LEB128', `Overlong ${context} (>5 bytes)`, startOffset);
  }

  readVarInt32(context = 'i32 LEB128') {
    const startOffset = this.absOffset;
    let result = 0;
    let shift = 0;
    for (let i = 0; i < 5; i++) {
      if (this.pos >= this.end) {
        throw new WasmParseError('TRUNCATED_LEB128', `Truncated ${context}`, startOffset);
      }
      const byte = this.bytes[this.pos++];
      if (i === 4) {
        const signBits = byte & 0x78;
        if ((byte & 0x80) !== 0 || (signBits !== 0x00 && signBits !== 0x78)) {
          throw new WasmParseError('OVERLONG_LEB128', `Invalid or overflowing ${context}`, startOffset);
        }
      }
      result |= (byte & 0x7f) << shift;
      shift += 7;
      if ((byte & 0x80) === 0) {
        if (shift < 32 && (byte & 0x40) !== 0) {
          result |= ~0 << shift;
        }
        return result | 0;
      }
    }
    throw new WasmParseError('OVERLONG_LEB128', `Overlong ${context} (>5 bytes)`, startOffset);
  }

  readVarUint64(context = 'u64 LEB128') {
    const startOffset = this.absOffset;
    let result = 0n;
    let shift = 0n;
    for (let i = 0; i < 10; i++) {
      if (this.pos >= this.end) {
        throw new WasmParseError('TRUNCATED_LEB128', `Truncated ${context}`, startOffset);
      }
      const byte = this.bytes[this.pos++];
      if (i === 9 && (byte & 0xfe) !== 0) {
        throw new WasmParseError('OVERLONG_LEB128', `Invalid or overflowing ${context}`, startOffset);
      }
      result |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) {
        return result;
      }
      shift += 7n;
    }
    throw new WasmParseError('OVERLONG_LEB128', `Overlong ${context} (>10 bytes)`, startOffset);
  }

  readVarInt64(context = 'i64 LEB128') {
    const startOffset = this.absOffset;
    let result = 0n;
    let shift = 0n;
    for (let i = 0; i < 10; i++) {
      if (this.pos >= this.end) {
        throw new WasmParseError('TRUNCATED_LEB128', `Truncated ${context}`, startOffset);
      }
      const byte = this.bytes[this.pos++];
      if (i === 9) {
        const signBits = byte & 0x7f;
        if ((byte & 0x80) !== 0 || (signBits !== 0x00 && signBits !== 0x7f)) {
          throw new WasmParseError('OVERLONG_LEB128', `Invalid or overflowing ${context}`, startOffset);
        }
      }
      result |= BigInt(byte & 0x7f) << shift;
      shift += 7n;
      if ((byte & 0x80) === 0) {
        if (shift < 64n && (byte & 0x40) !== 0) {
          result |= (-1n) << shift;
        }
        return result;
      }
    }
    throw new WasmParseError('OVERLONG_LEB128', `Overlong ${context} (>10 bytes)`, startOffset);
  }

  readUtf8Name(context = 'UTF-8 name') {
    const startOffset = this.absOffset;
    const len = this.readVarUint32(`${context} length`);
    this.requireBytes(len, context);
    const slice = this.bytes.subarray(this.pos, this.pos + len);
    this.pos += len;
    try {
      return UTF8_DECODER.decode(slice);
    } catch {
      throw new WasmParseError('INVALID_UTF8', `Invalid UTF-8 in ${context}`, startOffset);
    }
  }

  readValType(context = 'valtype') {
    const off = this.absOffset;
    const code = this.readByte(context);
    const name = VALTYPE_NAMES[code];
    if (!name) {
      throw new WasmParseError('INVALID_VALTYPE', `Unknown value type 0x${code.toString(16)}`, off);
    }
    return name;
  }

  readRefType(context = 'reftype') {
    const off = this.absOffset;
    const code = this.readByte(context);
    const name = REFTYPE_NAMES[code];
    if (!name) {
      throw new WasmParseError('INVALID_REFTYPE', `Unknown reference type 0x${code.toString(16)}`, off);
    }
    return name;
  }

  readLimits(context = 'limits') {
    const off = this.absOffset;
    const flags = this.readByte(`${context} flags`);
    if (flags > 0x07) {
      throw new WasmParseError('INVALID_LIMITS', `Invalid limits flags 0x${flags.toString(16)}`, off);
    }
    const hasMax = (flags & 0x01) !== 0;
    const shared = (flags & 0x02) !== 0;
    const memory64 = (flags & 0x04) !== 0;
    if (shared && !hasMax) {
      throw new WasmParseError('INVALID_LIMITS', 'Shared limits must specify a maximum', off);
    }
    const readBound = (label) => {
      if (!memory64) return this.readVarUint32(label);
      const v = this.readVarUint64(label);
      return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v.toString();
    };
    const min = readBound(`${context} min`);
    const max = hasMax ? readBound(`${context} max`) : null;
    return { min, max, shared, memory64 };
  }

  readTableType() {
    const elementType = this.readRefType('table element type');
    const limits = this.readLimits('table limits');
    return { elementType, limits };
  }

  readGlobalType() {
    const valueType = this.readValType('global value type');
    const mutOff = this.absOffset;
    const mutByte = this.readByte('global mutability');
    if (mutByte !== 0x00 && mutByte !== 0x01) {
      throw new WasmParseError('INVALID_MUTABILITY', `Invalid global mutability byte 0x${mutByte.toString(16)}`, mutOff);
    }
    return { valueType, mutable: mutByte === 0x01 };
  }

  readConstExpr(context = 'const expression') {
    const startPos = this.pos;
    const startAbs = this.absOffset;
    const instructions = [];
    while (true) {
      const opOff = this.absOffset;
      const op = this.readByte(`${context} opcode`);
      if (op === 0x0b) {
        return {
          instructions,
          offset: startAbs,
          length: this.pos - startPos,
        };
      }
      switch (op) {
        case 0x41: {
          instructions.push({ op: 'i32.const', value: this.readVarInt32('i32.const') });
          break;
        }
        case 0x42: {
          const val = this.readVarInt64('i64.const');
          instructions.push({ op: 'i64.const', value: val.toString() });
          break;
        }
        case 0x43: {
          instructions.push({ op: 'f32.const', value: this.readF32('f32.const') });
          break;
        }
        case 0x44: {
          instructions.push({ op: 'f64.const', value: this.readF64('f64.const') });
          break;
        }
        case 0x23: {
          instructions.push({ op: 'global.get', globalIndex: this.readVarUint32('global.get index') });
          break;
        }
        case 0xd0: {
          instructions.push({ op: 'ref.null', refType: this.readRefType('ref.null heaptype') });
          break;
        }
        case 0xd2: {
          instructions.push({ op: 'ref.func', funcIndex: this.readVarUint32('ref.func index') });
          break;
        }
        case 0x6a:
          instructions.push({ op: 'i32.add' });
          break;
        case 0x6b:
          instructions.push({ op: 'i32.sub' });
          break;
        case 0x6c:
          instructions.push({ op: 'i32.mul' });
          break;
        case 0x7c:
          instructions.push({ op: 'i64.add' });
          break;
        case 0x7d:
          instructions.push({ op: 'i64.sub' });
          break;
        case 0x7e:
          instructions.push({ op: 'i64.mul' });
          break;
        case 0xfd: {
          const simdOp = this.readVarUint32('simd const opcode');
          if (simdOp !== 0x0c) {
            throw new WasmParseError(
              'INVALID_CONST_EXPR',
              `Unsupported SIMD opcode 0xfd 0x${simdOp.toString(16)} in ${context}`,
              opOff,
            );
          }
          this.requireBytes(16, 'v128.const immediate');
          const hex = bytesToHex(this.bytes, this.pos, this.pos + 16);
          this.pos += 16;
          instructions.push({ op: 'v128.const', hex });
          break;
        }
        default:
          throw new WasmParseError(
            'INVALID_CONST_EXPR',
            `Unsupported opcode 0x${op.toString(16)} in ${context}`,
            opOff,
          );
      }
    }
  }

  assertConsumed(context) {
    if (this.pos !== this.end) {
      throw new WasmParseError(
        'TRAILING_BYTES',
        `Unexpected ${this.end - this.pos} trailing bytes in ${context}`,
        this.absOffset,
      );
    }
  }
}

function parseNameMap(reader, context) {
  const count = reader.readVarUint32(`${context} count`);
  const entries = [];
  for (let i = 0; i < count; i++) {
    const index = reader.readVarUint32(`${context} index`);
    const name = reader.readUtf8Name(`${context} name`);
    entries.push({ index, name });
  }
  return entries;
}

function parseIndirectNameMap(reader, context) {
  const count = reader.readVarUint32(`${context} outer count`);
  const entries = [];
  for (let i = 0; i < count; i++) {
    const funcIndex = reader.readVarUint32(`${context} parent index`);
    const locals = parseNameMap(reader, `${context} inner`);
    entries.push({ funcIndex, locals });
  }
  return entries;
}






function decodeNameSectionCore(payloadBytes, options = {}) {
  const bytes = ensureUint8Array(payloadBytes, 'payloadBytes');
  const includeFunctions = options.includeFunctions !== false;
  const includeLocals = options.includeLocals !== false;
  const baseOffset = Number.isInteger(options.baseOffset) ? options.baseOffset : 0;

  const reader = new BinaryReader(bytes, 0, bytes.length, baseOffset);
  let moduleName = null;
  const functions = [];
  let functionCount = 0;
  const locals = [];
  let localFuncCount = 0;
  const extended = {};
  const subsections = [];

  while (reader.remaining > 0) {
    const subStart = reader.absOffset;
    const id = reader.readByte('name subsection id');
    const size = reader.readVarUint32('name subsection size');
    reader.requireBytes(size, `name subsection ${id}`);
    const payloadStart = reader.pos;
    const payloadEnd = payloadStart + size;
    const subReader = new BinaryReader(bytes, payloadStart, payloadEnd, baseOffset);
    reader.pos = payloadEnd;

    const subName = NAME_SUBSECTION_NAMES[id] ?? `unknown_${id}`;
    subsections.push({
      id,
      name: subName,
      offset: subStart,
      size: (baseOffset + payloadEnd) - subStart,
      payloadOffset: baseOffset + payloadStart,
      payloadSize: size,
    });

    if (id === 0) {
      moduleName = subReader.readUtf8Name('module name');
      subReader.assertConsumed('name subsection 0 (module)');
    } else if (id === 1) {
      const entries = parseNameMap(subReader, 'function name map');
      subReader.assertConsumed('name subsection 1 (function)');
      functionCount += entries.length;
      if (includeFunctions) {
        for (let i = 0; i < entries.length; i++) {
          functions.push(entries[i]);
        }
      }
    } else if (id === 2) {
      const entries = parseIndirectNameMap(subReader, 'local name map');
      subReader.assertConsumed('name subsection 2 (local)');
      localFuncCount += entries.length;
      if (includeLocals) {
        for (let i = 0; i < entries.length; i++) {
          locals.push(entries[i]);
        }
      }
    } else if (id >= 4 && id <= 9 || id === 11) {
      const entries = parseNameMap(subReader, `${subName} name map`);
      subReader.assertConsumed(`name subsection ${id} (${subName})`);
      extended[subName] = entries;
    } else if (id === 3 || id === 10) {
      const entries = parseIndirectNameMap(subReader, `${subName} indirect name map`);
      subReader.assertConsumed(`name subsection ${id} (${subName})`);
      extended[subName] = entries;
    }
  }

  const result = {
    moduleName,
    functionCount,
    localFuncCount,
    subsections,
  };
  if (includeFunctions) {
    result.functions = functions;
  }
  if (includeLocals) {
    result.locals = locals;
  }
  if (Object.keys(extended).length > 0) {
    result.extended = extended;
  }
  return result;
}

export function decodeNameSection(payloadBytes, options = {}) {
  let input;
  try {
    input = ensureUint8Array(payloadBytes, 'payloadBytes');
  } catch {
    return errorResult('INVALID_INPUT', 'payloadBytes must be a Uint8Array, Buffer, or ArrayBuffer', null, { argument: 'payloadBytes' }, null, true);
  }
  try {
    const value = decodeNameSectionCore(input, options);
    bindRawBytes(value, input, 'wasm-name-section');
    return successResult(value, input.length);
  } catch (err) {
    return normalizeParseError(err, 'WASM_NAME_PARSE_FAILED', input.length);
  }
}

function decodeBuildIdPayload(payloadBytes) {
  const rawHex = bytesToHex(payloadBytes);

  if (payloadBytes.length > 0) {
    try {
      const r = new BinaryReader(payloadBytes, 0, payloadBytes.length, 0);
      const len = r.readVarUint32('build_id length');
      if (r.remaining === len) {
        const valueSlice = payloadBytes.subarray(r.pos, r.pos + len);
        return {
          encoding: 'wasm-vec-byte',
          hex: bytesToHex(valueSlice),
          byteLength: len,
          rawHex,
        };
      }
    } catch {

    }
  }
  return {
    encoding: 'raw-bytes',
    hex: rawHex,
    byteLength: payloadBytes.length,
    rawHex,
  };
}

function decodeSourceMappingUrlPayload(payloadBytes) {
  const rawHex = bytesToHex(payloadBytes);

  if (payloadBytes.length > 0) {
    try {
      const r = new BinaryReader(payloadBytes, 0, payloadBytes.length, 0);
      const url = r.readUtf8Name('sourceMappingURL');
      if (r.remaining === 0) {
        return {
          encoding: 'wasm-name',
          url,
          rawHex,
        };
      }
    } catch {

    }
  }
  try {
    return {
      encoding: 'raw-utf8',
      url: UTF8_DECODER.decode(payloadBytes),
      rawHex,
    };
  } catch {
    return {
      encoding: 'raw-bytes',
      url: null,
      rawHex,
    };
  }
}






function parseWasmCore(inputBytes, options = {}) {
  const bytes = ensureUint8Array(inputBytes, 'bytes');
  const includeDetails = options.includeDetails !== false;
  const includeNameLocals = options.includeNameLocals !== false;

  if (bytes.length < 8) {
    throw new WasmParseError(
      'TRUNCATED_HEADER',
      `WebAssembly binary must be at least 8 bytes (got ${bytes.length})`,
      0,
    );
  }
  if (
    bytes[0] !== WASM_MAGIC[0] ||
    bytes[1] !== WASM_MAGIC[1] ||
    bytes[2] !== WASM_MAGIC[2] ||
    bytes[3] !== WASM_MAGIC[3]
  ) {
    throw new WasmParseError(
      'INVALID_MAGIC',
      `Invalid WebAssembly magic bytes: ${bytesToHex(bytes, 0, 4)} (expected 0061736d)`,
      0,
    );
  }

  const root = new BinaryReader(bytes, 4, bytes.length, 0);
  const version = root.readU32LE('wasm version');
  if (version !== WASM_VERSION) {
    throw new WasmParseError(
      'UNSUPPORTED_VERSION',
      `Unsupported WebAssembly binary version: ${version} (expected ${WASM_VERSION})`,
      4,
    );
  }

  const sections = [];
  const types = [];
  const imports = [];
  const functions = [];
  const tables = [];
  const memories = [];
  const globals = [];
  const exportsList = [];
  let start = null;
  const elements = [];
  let datacount = null;
  const codeBodies = [];
  let codeCount = 0;
  const dataSegments = [];
  const customSections = [];

  let importedFunctions = 0;
  let importedTables = 0;
  let importedMemories = 0;
  let importedGlobals = 0;
  let nameFunctionsTotal = 0;
  let nameLocalsTotal = 0;

  let lastOrderRank = 0;

  while (root.remaining > 0) {
    const sectionOffset = root.pos;
    const id = root.readByte('section id');
    const secName = SECTION_NAMES[id];
    if (!secName) {
      throw new WasmParseError(
        'INVALID_SECTION_ID',
        `Unknown WebAssembly section id ${id}`,
        sectionOffset,
      );
    }

    if (id !== 0) {
      const rank = CANONICAL_SECTION_ORDER[id];
      if (rank <= lastOrderRank) {
        throw new WasmParseError(
          'INVALID_SECTION_ORDER',
          `Duplicate or out-of-order standard section ${id} (${secName})`,
          sectionOffset,
        );
      }
      lastOrderRank = rank;
    }

    const payloadSize = root.readVarUint32(`section ${id} (${secName}) size`);
    const payloadOffset = root.pos;
    root.requireBytes(payloadSize, `section ${id} (${secName}) payload`);
    const payloadEnd = payloadOffset + payloadSize;
    const secReader = new BinaryReader(bytes, payloadOffset, payloadEnd, 0);
    root.pos = payloadEnd;

    const sectionMeta = {
      index: sections.length,
      id,
      name: secName,
      offset: sectionOffset,
      size: payloadEnd - sectionOffset,
      sizeOffset: sectionOffset + 1,
      sizeWidth: payloadOffset - (sectionOffset + 1),
      payloadOffset,
      payloadSize,
      payloadSha256: sha256Hex(bytes.subarray(payloadOffset, payloadEnd)),
    };

    switch (id) {
      case 0: {
        const customName = secReader.readUtf8Name('custom section name');
        const customPayloadOffset = secReader.pos;
        const customPayloadSize = payloadEnd - customPayloadOffset;
        sectionMeta.customName = customName;
        const payloadView = bytes.subarray(customPayloadOffset, payloadEnd);
        const customEntry = {
          name: customName,
          offset: sectionOffset,
          size: payloadEnd - sectionOffset,
          payloadOffset: customPayloadOffset,
          payloadSize: customPayloadSize,
        };
        if (customName === 'name') {
          const decoded = decodeNameSectionCore(payloadView, {
            includeFunctions: includeDetails,
            includeLocals: includeDetails && includeNameLocals,
            baseOffset: customPayloadOffset,
          });
          nameFunctionsTotal += decoded.functionCount;
          nameLocalsTotal += decoded.localFuncCount;
          customEntry.decoded = decoded;
        } else if (customName === 'build_id') {
          customEntry.decoded = decodeBuildIdPayload(payloadView);
        } else if (customName === 'sourceMappingURL') {
          customEntry.decoded = decodeSourceMappingUrlPayload(payloadView);
        }
        customSections.push(customEntry);
        break;
      }

      case 1: {
        const count = secReader.readVarUint32('type count');
        for (let i = 0; i < count; i++) {
          const formOff = secReader.absOffset;
          const form = secReader.readByte('functype form');
          if (form !== 0x60) {
            throw new WasmParseError(
              'INVALID_TYPE_FORM',
              `Expected functype form 0x60, got 0x${form.toString(16)}`,
              formOff,
            );
          }
          const paramCount = secReader.readVarUint32('param count');
          const params = [];
          for (let p = 0; p < paramCount; p++) {
            params.push(secReader.readValType('param valtype'));
          }
          const resultCount = secReader.readVarUint32('result count');
          const results = [];
          for (let r = 0; r < resultCount; r++) {
            results.push(secReader.readValType('result valtype'));
          }
          types.push({ index: i, params, results });
        }
        secReader.assertConsumed('type section');
        break;
      }

      case 2: {
        const count = secReader.readVarUint32('import count');
        for (let i = 0; i < count; i++) {
          const mod = secReader.readUtf8Name('import module');
          const field = secReader.readUtf8Name('import name');
          const kindOff = secReader.absOffset;
          const kindByte = secReader.readByte('import kind');
          const kind = EXTERN_KIND_NAMES[kindByte];
          if (!kind) {
            throw new WasmParseError(
              'INVALID_IMPORT_KIND',
              `Unknown import kind 0x${kindByte.toString(16)}`,
              kindOff,
            );
          }
          const entry = { index: i, module: mod, name: field, kind };
          if (kind === 'func') {
            entry.typeIndex = secReader.readVarUint32('import func typeIndex');
            entry.kindIndex = importedFunctions++;
          } else if (kind === 'table') {
            entry.table = secReader.readTableType();
            entry.kindIndex = importedTables++;
          } else if (kind === 'memory') {
            entry.memory = { limits: secReader.readLimits('import memory limits') };
            entry.kindIndex = importedMemories++;
          } else if (kind === 'global') {
            entry.global = secReader.readGlobalType();
            entry.kindIndex = importedGlobals++;
          }
          imports.push(entry);
        }
        secReader.assertConsumed('import section');
        break;
      }

      case 3: {
        const count = secReader.readVarUint32('function count');
        for (let i = 0; i < count; i++) {
          const typeIndex = secReader.readVarUint32('function typeIndex');
          functions.push({ index: i, typeIndex });
        }
        secReader.assertConsumed('function section');
        break;
      }

      case 4: {
        const count = secReader.readVarUint32('table count');
        for (let i = 0; i < count; i++) {
          const { elementType, limits } = secReader.readTableType();
          tables.push({ index: i, elementType, limits });
        }
        secReader.assertConsumed('table section');
        break;
      }

      case 5: {
        const count = secReader.readVarUint32('memory count');
        for (let i = 0; i < count; i++) {
          const limits = secReader.readLimits('memory limits');
          memories.push({ index: i, limits });
        }
        secReader.assertConsumed('memory section');
        break;
      }

      case 6: {
        const count = secReader.readVarUint32('global count');
        for (let i = 0; i < count; i++) {
          const { valueType, mutable } = secReader.readGlobalType();
          const init = secReader.readConstExpr('global init expr');
          globals.push({ index: i, valueType, mutable, init });
        }
        secReader.assertConsumed('global section');
        break;
      }

      case 7: {
        const count = secReader.readVarUint32('export count');
        for (let i = 0; i < count; i++) {
          const name = secReader.readUtf8Name('export name');
          const kindOff = secReader.absOffset;
          const kindByte = secReader.readByte('export kind');
          const kind = EXTERN_KIND_NAMES[kindByte];
          if (!kind) {
            throw new WasmParseError(
              'INVALID_EXPORT_KIND',
              `Unknown export kind 0x${kindByte.toString(16)}`,
              kindOff,
            );
          }
          const itemIndex = secReader.readVarUint32('export item index');
          exportsList.push({ index: i, name, kind, itemIndex });
        }
        secReader.assertConsumed('export section');
        break;
      }

      case 8: {
        start = secReader.readVarUint32('start func index');
        secReader.assertConsumed('start section');
        break;
      }

      case 9: {
        const count = secReader.readVarUint32('element segment count');
        for (let i = 0; i < count; i++) {
          const flagsOff = secReader.absOffset;
          const flags = secReader.readVarUint32('element segment flags');
          if (flags > 7) {
            throw new WasmParseError(
              'INVALID_ELEMENT_FLAGS',
              `Unsupported element segment flags ${flags}`,
              flagsOff,
            );
          }
          const isPassiveOrDeclarative = (flags & 0x01) !== 0;
          const hasExplicitTableOrDeclarative = (flags & 0x02) !== 0;
          const usesExpressions = (flags & 0x04) !== 0;

          let mode;
          let tableIndex = null;
          let offsetExpr = null;
          let elemType = 'funcref';

          if (!isPassiveOrDeclarative) {
            mode = 'active';
            tableIndex = hasExplicitTableOrDeclarative ? secReader.readVarUint32('element tableIndex') : 0;
            offsetExpr = secReader.readConstExpr('element offset expr');
          } else {
            mode = hasExplicitTableOrDeclarative ? 'declarative' : 'passive';
          }

          if (isPassiveOrDeclarative || hasExplicitTableOrDeclarative) {
            if (usesExpressions) {
              elemType = secReader.readRefType('element reftype');
            } else {
              const kindOff = secReader.absOffset;
              const elemKind = secReader.readByte('elemkind');
              if (elemKind !== 0x00) {
                throw new WasmParseError(
                  'INVALID_ELEMKIND',
                  `Unsupported elemkind 0x${elemKind.toString(16)}`,
                  kindOff,
                );
              }
              elemType = 'funcref';
            }
          }

          const itemCount = secReader.readVarUint32('element init count');
          const seg = {
            index: i,
            flags,
            mode,
            tableIndex,
            offsetExpr,
            elemType,
            count: itemCount,
          };
          if (usesExpressions) {
            const initExprs = [];
            for (let j = 0; j < itemCount; j++) {
              const expr = secReader.readConstExpr('element init expr');
              if (includeDetails) initExprs.push(expr);
            }
            if (includeDetails) seg.initExprs = initExprs;
          } else {
            const funcIndices = [];
            for (let j = 0; j < itemCount; j++) {
              const idx = secReader.readVarUint32('element funcIndex');
              if (includeDetails) funcIndices.push(idx);
            }
            if (includeDetails) seg.funcIndices = funcIndices;
          }
          elements.push(seg);
        }
        secReader.assertConsumed('element section');
        break;
      }

      case 12: {
        datacount = secReader.readVarUint32('datacount');
        secReader.assertConsumed('datacount section');
        break;
      }

      case 10: {
        codeCount = secReader.readVarUint32('code body count');
        for (let i = 0; i < codeCount; i++) {
          const bodySize = secReader.readVarUint32('code body size');
          const bodyOffset = secReader.pos;
          secReader.requireBytes(bodySize, `code body ${i}`);
          secReader.pos += bodySize;
          if (includeDetails) {
            codeBodies.push({
              index: i,
              funcIndex: importedFunctions + i,
              offset: bodyOffset,
              size: bodySize,
            });
          }
        }
        secReader.assertConsumed('code section');
        break;
      }

      case 11: {
        const count = secReader.readVarUint32('data segment count');
        for (let i = 0; i < count; i++) {
          const flagsOff = secReader.absOffset;
          const flags = secReader.readVarUint32('data segment flags');
          if (flags > 2) {
            throw new WasmParseError(
              'INVALID_DATA_FLAGS',
              `Unsupported data segment flags ${flags}`,
              flagsOff,
            );
          }
          let mode;
          let memoryIndex = null;
          let offsetExpr = null;
          if (flags === 0) {
            mode = 'active';
            memoryIndex = 0;
            offsetExpr = secReader.readConstExpr('data offset expr');
          } else if (flags === 1) {
            mode = 'passive';
          } else {
            mode = 'active';
            memoryIndex = secReader.readVarUint32('data memoryIndex');
            offsetExpr = secReader.readConstExpr('data offset expr');
          }
          const dataLength = secReader.readVarUint32('data segment byte length');
          const dataOffset = secReader.pos;
          secReader.requireBytes(dataLength, `data segment ${i} bytes`);
          secReader.pos += dataLength;
          dataSegments.push({
            index: i,
            flags,
            mode,
            memoryIndex,
            offsetExpr,
            dataOffset,
            dataLength,
          });
        }
        secReader.assertConsumed('data section');
        break;
      }
    }

    sections.push(sectionMeta);
  }

  if (codeCount !== functions.length) {
    throw new WasmParseError(
      'SECTION_COUNT_MISMATCH',
      `Function section count (${functions.length}) does not match code section count (${codeCount})`,
    );
  }
  if (datacount !== null && datacount !== dataSegments.length) {
    throw new WasmParseError(
      'DATACOUNT_MISMATCH',
      `DataCount section value (${datacount}) does not match data section count (${dataSegments.length})`,
    );
  }

  const counts = {
    types: types.length,
    imports: imports.length,
    functions: functions.length,
    tables: tables.length,
    memories: memories.length,
    globals: globals.length,
    exports: exportsList.length,
    start: start === null ? 0 : 1,
    elements: elements.length,
    datacount: datacount === null ? 0 : datacount,
    code: codeCount,
    data: dataSegments.length,
    custom: customSections.length,
    importedFunctions,
    importedTables,
    importedMemories,
    importedGlobals,
    definedFunctions: functions.length,
    totalFunctions: importedFunctions + functions.length,
    nameFunctions: nameFunctionsTotal,
    nameLocals: nameLocalsTotal,
  };

  if (!includeDetails) {
    return {
      magic: bytesToHex(bytes, 0, 4),
      version,
      byteLength: bytes.length,
      sections,
      counts,
      start,
      datacount,
      custom: customSections,
    };
  }

  return {
    magic: bytesToHex(bytes, 0, 4),
    version,
    byteLength: bytes.length,
    sections,
    counts,
    types,
    imports,
    functions,
    tables,
    memories,
    globals,
    exports: exportsList,
    start,
    elements,
    datacount,
    code: {
      count: codeCount,
      bodies: codeBodies,
    },
    data: dataSegments,
    custom: customSections,
  };
}

export function parseWasm(inputBytes, options = {}) {
  let bytes;
  try {
    bytes = ensureUint8Array(inputBytes, 'bytes');
  } catch {
    return errorResult('INVALID_INPUT', 'bytes must be a Uint8Array, Buffer, or ArrayBuffer', null, { argument: 'bytes' }, null, true);
  }
  try {
    const value = parseWasmCore(bytes, options);
    bindRawBytes(value, bytes, 'wasm-module');
    return successResult(value, bytes.length);
  } catch (err) {
    return normalizeParseError(err, 'WASM_PARSE_FAILED', bytes.length);
  }
}

function requireWasmValue(result) {
  if (result && typeof result === 'object' && result.ok === true && result.value && typeof result.value === 'object') return result.value;
  if (result && typeof result === 'object' && result.ok === false && result.error) {
    throw new WasmParseError(result.error.code ?? 'WASM_PARSE_FAILED', result.error.message ?? 'Wasm parse failed', result.error.offset ?? null, result.error.facts ?? null);
  }
  return result;
}

export function encodeWasm(decoded) {
  const facts = decoded && typeof decoded === 'object' && decoded.ok === true && decoded.value ? decoded.value : decoded;
  if (!facts || typeof facts !== 'object' || !Array.isArray(facts.sections)) {
    throw new WasmParseError('INVALID_INPUT', 'encodeWasm requires a decoded Wasm result');
  }
  const raw = getRawBytes(facts) ?? getRawBytes(decoded);
  if (!raw) {
    throw new WasmParseError('MISSING_RAW_SPAN', 'decoded Wasm value does not carry its raw source bytes');
  }
  const parts = [raw.slice(0, 8)];
  let pos = 8;
  for (const section of facts.sections) {
    if (!Number.isInteger(section.offset) || !Number.isInteger(section.size) || section.offset !== pos || section.size < 0 || pos + section.size > raw.length) {
      throw new WasmParseError('NONCONTIGUOUS_SECTIONS', `raw section span for index ${facts.sections.indexOf(section)} is not contiguous`, pos);
    }
    parts.push(raw.slice(pos, pos + section.size));
    pos += section.size;
  }
  if (pos !== raw.length) {
    throw new WasmParseError('TRAILING_BYTES', `decoded Wasm raw source has ${raw.length - pos} bytes outside its section spans`, pos);
  }
  return concatBytes(parts);
}





export function summarizeWasm(parsedOrBytes) {
  if (parsedOrBytes instanceof Uint8Array || parsedOrBytes instanceof ArrayBuffer || ArrayBuffer.isView(parsedOrBytes)) {
    return requireWasmValue(parseWasm(parsedOrBytes, { includeDetails: false }));
  }
  parsedOrBytes = requireWasmValue(parsedOrBytes);
  if (!parsedOrBytes || typeof parsedOrBytes !== 'object' || !Array.isArray(parsedOrBytes.sections)) {
    throw new WasmParseError('INVALID_INPUT', 'Expected parsed Wasm object or Uint8Array');
  }
  return {
    magic: parsedOrBytes.magic,
    version: parsedOrBytes.version,
    byteLength: parsedOrBytes.byteLength,
    sections: parsedOrBytes.sections,
    counts: parsedOrBytes.counts,
    start: parsedOrBytes.start ?? null,
    datacount: parsedOrBytes.datacount ?? null,
    custom: (parsedOrBytes.custom ?? []).map((c) => {
      if (c.name === 'name' && c.decoded) {
        return {
          name: c.name,
          offset: c.offset,
          size: c.size,
          payloadOffset: c.payloadOffset,
          payloadSize: c.payloadSize,
          decoded: {
            moduleName: c.decoded.moduleName,
            functionCount: c.decoded.functionCount,
            localFuncCount: c.decoded.localFuncCount,
            subsections: c.decoded.subsections,
          },
        };
      }
      return c;
    }),
  };
}






export function extractWasmSymbols(parsedOrBytes, options = {}) {
  const includeLocals = options.includeLocals === true;
  const namePrefix = typeof options.namePrefix === 'string' && options.namePrefix.length > 0
    ? options.namePrefix
    : null;
  const limit = Number.isInteger(options.limit) && options.limit >= 0 ? options.limit : null;
  const offset = Number.isInteger(options.offset) && options.offset >= 0 ? options.offset : 0;

  let parsed;
  if (parsedOrBytes instanceof Uint8Array || parsedOrBytes instanceof ArrayBuffer || ArrayBuffer.isView(parsedOrBytes)) {
    parsed = requireWasmValue(parseWasm(parsedOrBytes, { includeDetails: true, includeNameLocals: includeLocals }));
  } else if (parsedOrBytes && typeof parsedOrBytes === 'object' && parsedOrBytes.ok === true) {
    parsed = requireWasmValue(parsedOrBytes);
  } else if (parsedOrBytes && typeof parsedOrBytes === 'object' && Array.isArray(parsedOrBytes.types)) {
    parsed = parsedOrBytes;
  } else {
    throw new WasmParseError(
      'INVALID_INPUT',
      'extractWasmSymbols requires a Uint8Array or a detailed parseWasm() result',
    );
  }

  let moduleName = null;
  const funcNameMap = new Map();
  const localNameMap = new Map();
  for (const c of parsed.custom ?? []) {
    if (c.name === 'name' && c.decoded) {
      if (c.decoded.moduleName !== null && moduleName === null) {
        moduleName = c.decoded.moduleName;
      }
      if (Array.isArray(c.decoded.functions)) {
        for (const entry of c.decoded.functions) {
          funcNameMap.set(entry.index, entry.name);
        }
      }
      if (includeLocals && Array.isArray(c.decoded.locals)) {
        for (const entry of c.decoded.locals) {
          localNameMap.set(entry.funcIndex, entry.locals);
        }
      }
    }
  }

  const funcExportMap = new Map();
  const exportViews = (parsed.exports ?? []).map((exp) => {
    const view = {
      index: exp.index,
      name: exp.name,
      kind: exp.kind,
      itemIndex: exp.itemIndex,
    };
    if (exp.kind === 'func') {
      const list = funcExportMap.get(exp.itemIndex);
      if (list) {
        list.push(exp.name);
      } else {
        funcExportMap.set(exp.itemIndex, [exp.name]);
      }
      const debugName = funcNameMap.get(exp.itemIndex) ?? null;
      if (debugName !== null) {
        view.debugName = debugName;
      }
    }
    return view;
  });

  const typeTable = parsed.types ?? [];
  const importViews = (parsed.imports ?? []).map((imp) => {
    const view = {
      index: imp.index,
      kindIndex: imp.kindIndex,
      kind: imp.kind,
      module: imp.module,
      name: imp.name,
    };
    if (imp.kind === 'func') {
      view.typeIndex = imp.typeIndex;
      const t = typeTable[imp.typeIndex];
      view.type = t ? { params: [...t.params], results: [...t.results] } : null;
      const debugName = funcNameMap.get(imp.kindIndex) ?? null;
      if (debugName !== null) {
        view.debugName = debugName;
      }
    } else if (imp.kind === 'table') {
      view.table = imp.table;
    } else if (imp.kind === 'memory') {
      view.memory = imp.memory;
    } else if (imp.kind === 'global') {
      view.global = imp.global;
    }
    return view;
  });

  const allFunctions = [];
  for (const imp of parsed.imports ?? []) {
    if (imp.kind !== 'func') continue;
    const funcIndex = imp.kindIndex;
    const t = typeTable[imp.typeIndex];
    const entry = {
      funcIndex,
      origin: 'import',
      typeIndex: imp.typeIndex,
      type: t ? { params: [...t.params], results: [...t.results] } : null,
      import: { module: imp.module, name: imp.name },
      exports: funcExportMap.get(funcIndex) ? [...funcExportMap.get(funcIndex)] : [],
      debugName: funcNameMap.get(funcIndex) ?? null,
      codeRange: null,
    };
    if (includeLocals) {
      entry.locals = localNameMap.get(funcIndex) ?? [];
    }
    allFunctions.push(entry);
  }

  const importedFuncCount = parsed.counts?.importedFunctions ?? allFunctions.length;
  const codeBodies = parsed.code?.bodies ?? [];
  for (let i = 0; i < (parsed.functions ?? []).length; i++) {
    const fn = parsed.functions[i];
    const funcIndex = importedFuncCount + i;
    const t = typeTable[fn.typeIndex];
    const body = codeBodies[i];
    const entry = {
      funcIndex,
      origin: 'defined',
      typeIndex: fn.typeIndex,
      type: t ? { params: [...t.params], results: [...t.results] } : null,
      import: null,
      exports: funcExportMap.get(funcIndex) ? [...funcExportMap.get(funcIndex)] : [],
      debugName: funcNameMap.get(funcIndex) ?? null,
      codeRange: body ? { offset: body.offset, size: body.size } : null,
    };
    if (includeLocals) {
      entry.locals = localNameMap.get(funcIndex) ?? [];
    }
    allFunctions.push(entry);
  }

  let filteredFunctions = allFunctions;
  if (namePrefix !== null) {
    filteredFunctions = allFunctions.filter((f) => {
      if (f.debugName && f.debugName.startsWith(namePrefix)) return true;
      if (f.import && (`${f.import.module}.${f.import.name}`.startsWith(namePrefix) || f.import.name.startsWith(namePrefix))) {
        return true;
      }
      return f.exports.some((e) => e.startsWith(namePrefix));
    });
  }

  const totalMatchedFunctions = filteredFunctions.length;
  const slicedFunctions = limit === null
    ? filteredFunctions.slice(offset)
    : filteredFunctions.slice(offset, offset + limit);

  return {
    moduleName,
    counts: {
      importedFunctions: importedFuncCount,
      definedFunctions: (parsed.functions ?? []).length,
      totalFunctions: allFunctions.length,
      namedFunctions: funcNameMap.size,
      exportedFunctions: funcExportMap.size,
      exports: exportViews.length,
      imports: importViews.length,
      matchedFunctions: totalMatchedFunctions,
      returnedFunctions: slicedFunctions.length,
    },
    imports: importViews,
    exports: exportViews,
    functions: slicedFunctions,
  };
}



function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function resolveDataSegmentMemoryOffset(segment) {
  if (segment.mode !== 'active' || !segment.offsetExpr || !Array.isArray(segment.offsetExpr.instructions)) {
    return null;
  }
  const insns = segment.offsetExpr.instructions;
  if (insns.length !== 1) return null;
  const first = insns[0];
  if (first.op === 'i32.const' && typeof first.value === 'number') {
    return first.value >>> 0;
  }
  if (first.op === 'i64.const' && typeof first.value === 'string') {
    try {
      const bi = BigInt(first.value);
      if (bi >= 0n && bi <= BigInt(Number.MAX_SAFE_INTEGER)) {
        return Number(bi);
      }
      return bi.toString();
    } catch {
      return null;
    }
  }
  return null;
}






function printableUtf8CharLen(bytes, pos, end) {
  const b0 = bytes[pos];
  if (b0 >= 0x20 && b0 <= 0x7e) return 1;
  if (b0 < 0x80) return 0;


  if (b0 >= 0xc2 && b0 <= 0xdf) {
    if (pos + 1 >= end) return 0;
    const b1 = bytes[pos + 1];
    if ((b1 & 0xc0) !== 0x80) return 0;
    const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);

    return cp >= 0xa0 ? 2 : 0;
  }


  if (b0 >= 0xe0 && b0 <= 0xef) {
    if (pos + 2 >= end) return 0;
    const b1 = bytes[pos + 1];
    const b2 = bytes[pos + 2];
    if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) return 0;
    if (b0 === 0xe0 && b1 < 0xa0) return 0;
    if (b0 === 0xed && b1 >= 0xa0) return 0;
    const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
    if (cp === 0xfffd || cp === 0xfffe || cp === 0xffff) return 0;
    return 3;
  }


  if (b0 >= 0xf0 && b0 <= 0xf4) {
    if (pos + 3 >= end) return 0;
    const b1 = bytes[pos + 1];
    const b2 = bytes[pos + 2];
    const b3 = bytes[pos + 3];
    if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return 0;
    if (b0 === 0xf0 && b1 < 0x90) return 0;
    if (b0 === 0xf4 && b1 > 0x8f) return 0;
    return 4;
  }

  return 0;
}





export function extractWasmDataStrings(inputBytes, options = {}) {
  const bytes = ensureUint8Array(inputBytes, 'bytes');
  const minLength = options.minLength === undefined ? 4 : options.minLength;
  const contains = options.contains === undefined ? null : options.contains;
  const prefix = options.prefix === undefined ? null : options.prefix;
  const offset = options.offset === undefined ? 0 : options.offset;
  const limit = options.limit === undefined ? 200 : options.limit;

  if (!Number.isInteger(minLength) || minLength < 1) {
    throw new WasmParseError('INVALID_OPTION', 'minLength must be an integer >= 1');
  }
  if (contains !== null && typeof contains !== 'string') {
    throw new WasmParseError('INVALID_OPTION', 'contains must be a string or null');
  }
  if (prefix !== null && typeof prefix !== 'string') {
    throw new WasmParseError('INVALID_OPTION', 'prefix must be a string or null');
  }
  if (!Number.isInteger(offset) || offset < 0) {
    throw new WasmParseError('INVALID_OPTION', 'offset must be a non-negative integer');
  }
  if (limit !== null && (!Number.isInteger(limit) || limit < 0)) {
    throw new WasmParseError('INVALID_OPTION', 'limit must be a non-negative integer or null');
  }

  const parsed = requireWasmValue(parseWasm(bytes, { includeDetails: true, includeNameLocals: false }));
  const segments = parsed.data ?? [];
  const items = [];
  let matchedCount = 0;

  for (let sIdx = 0; sIdx < segments.length; sIdx++) {
    const seg = segments[sIdx];
    const segStart = seg.dataOffset;
    const segEnd = segStart + seg.dataLength;
    const baseMemOffset = resolveDataSegmentMemoryOffset(seg);

    let pos = segStart;
    while (pos < segEnd) {
      const firstLen = printableUtf8CharLen(bytes, pos, segEnd);
      if (firstLen === 0) {
        pos++;
        continue;
      }
      const runStart = pos;
      let charCount = 1;
      pos += firstLen;
      while (pos < segEnd) {
        const clen = printableUtf8CharLen(bytes, pos, segEnd);
        if (clen === 0) break;
        pos += clen;
        charCount++;
      }

      const runByteLen = pos - runStart;
      if (charCount < minLength) continue;

      const text = UTF8_DECODER.decode(bytes.subarray(runStart, pos));
      if (prefix !== null && !text.startsWith(prefix)) continue;
      if (contains !== null && !text.includes(contains)) continue;

      const idx = matchedCount++;
      if (idx >= offset && (limit === null || items.length < limit)) {
        const relOffset = runStart - segStart;
        let memoryOffset = null;
        if (typeof baseMemOffset === 'number') {
          memoryOffset = baseMemOffset + relOffset;
        } else if (typeof baseMemOffset === 'string') {
          memoryOffset = (BigInt(baseMemOffset) + BigInt(relOffset)).toString();
        }
        items.push({
          segmentIndex: seg.index,
          memoryOffset,
          byteOffset: runStart,
          length: runByteLen,
          text,
        });
      }
    }
  }

  return {
    totalSegments: segments.length,
    matchedCount,
    returnedCount: items.length,
    offset,
    limit,
    items,
  };
}

function skipBlockType(reader) {
  const byte = reader.bytes[reader.pos];
  if (reader.pos >= reader.end) {
    throw new WasmParseError('UNEXPECTED_EOF', 'Unexpected EOF reading blocktype', reader.absOffset);
  }
  if (byte === 0x40 || VALTYPE_NAMES[byte] !== undefined) {
    reader.pos++;
    return;
  }

  reader.readVarInt64('blocktype s33');
}

function skipMemArg(reader) {
  const align = reader.readVarUint32('memarg align');
  if ((align & 0x40) !== 0) {

    reader.readVarUint32('memarg memidx');
  }

  reader.readVarUint64('memarg offset');
}

function skipPrefixFC(reader, opOffset) {
  const sub = reader.readVarUint32('0xfc sub-opcode');
  if (sub <= 7) {

    return;
  }
  switch (sub) {
    case 8:
      reader.readVarUint32('memory.init dataidx');
      reader.readVarUint32('memory.init memidx');
      return;
    case 9:
      reader.readVarUint32('data.drop dataidx');
      return;
    case 10:
      reader.readVarUint32('memory.copy dst');
      reader.readVarUint32('memory.copy src');
      return;
    case 11:
      reader.readVarUint32('memory.fill memidx');
      return;
    case 12:
      reader.readVarUint32('table.init elemidx');
      reader.readVarUint32('table.init tableidx');
      return;
    case 13:
      reader.readVarUint32('elem.drop elemidx');
      return;
    case 14:
      reader.readVarUint32('table.copy dst');
      reader.readVarUint32('table.copy src');
      return;
    case 15:
    case 16:
    case 17:
      reader.readVarUint32(`0xfc ${sub} tableidx`);
      return;
    default:
      throw new WasmParseError('UNKNOWN_OPCODE', `Unsupported 0xfc sub-opcode ${sub}`, opOffset);
  }
}

function skipPrefixFD(reader, opOffset) {
  const sub = reader.readVarUint32('0xfd SIMD sub-opcode');

  if (sub <= 0x0b) {
    skipMemArg(reader);
    return;
  }

  if (sub === 0x0c || sub === 0x0d) {
    reader.requireBytes(16, `0xfd 0x${sub.toString(16)} 16-byte immediate`);
    reader.pos += 16;
    return;
  }

  if (sub >= 0x15 && sub <= 0x22) {
    reader.readByte(`0xfd 0x${sub.toString(16)} lane index`);
    return;
  }

  if (sub >= 0x54 && sub <= 0x5b) {
    skipMemArg(reader);
    reader.readByte(`0xfd 0x${sub.toString(16)} lane index`);
    return;
  }

  if (sub === 0x5c || sub === 0x5d) {
    skipMemArg(reader);
    return;
  }

  if (sub <= 0x113) {
    return;
  }
  throw new WasmParseError('UNKNOWN_OPCODE', `Unsupported 0xfd SIMD sub-opcode 0x${sub.toString(16)}`, opOffset);
}

function skipPrefixFE(reader, opOffset) {
  const sub = reader.readVarUint32('0xfe atomic sub-opcode');
  if (sub === 0x03) {

    reader.readByte('atomic.fence flags');
    return;
  }
  if (sub <= 0x02 || (sub >= 0x10 && sub <= 0x4e)) {
    skipMemArg(reader);
    return;
  }
  throw new WasmParseError('UNKNOWN_OPCODE', `Unsupported 0xfe atomic sub-opcode 0x${sub.toString(16)}`, opOffset);
}

function walkFunctionBodyCalls(bytes, bodyOffset, bodySize) {
  const reader = new BinaryReader(bytes, bodyOffset, bodyOffset + bodySize, 0);


  const localDeclCount = reader.readVarUint32('code locals vec count');
  for (let i = 0; i < localDeclCount; i++) {
    reader.readVarUint32('local group count');
    reader.readValType('local valtype');
  }

  const directCounts = new Map();
  const indirectCounts = new Map();
  let depth = 0;
  let ended = false;

  while (reader.remaining > 0) {
    const opOff = reader.absOffset;
    const op = reader.readByte('opcode');

    if (op === 0x0b) {

      if (depth === 0) {
        ended = true;
        break;
      }
      depth--;
      continue;
    }

    if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0f || op === 0x19 || op === 0x1a || op === 0x1b || op === 0xd1) {

      continue;
    }

    if (op === 0x02 || op === 0x03 || op === 0x04 || op === 0x06) {

      skipBlockType(reader);
      depth++;
      continue;
    }

    if (op === 0x07 || op === 0x08 || op === 0x09 || op === 0x0c || op === 0x0d || op === 0x14 || op === 0x15 || op === 0xd2) {

      reader.readVarUint32(`opcode 0x${op.toString(16)} immediate`);
      continue;
    }

    if (op === 0x18) {

      reader.readVarUint32('delegate depth');
      if (depth === 0) {
        ended = true;
        break;
      }
      depth--;
      continue;
    }

    if (op === 0x0e) {

      const count = reader.readVarUint32('br_table label count');
      for (let i = 0; i < count; i++) {
        reader.readVarUint32('br_table label');
      }
      reader.readVarUint32('br_table default label');
      continue;
    }

    if (op === 0x10 || op === 0x12) {

      const targetIndex = reader.readVarUint32('call target funcidx');
      directCounts.set(targetIndex, (directCounts.get(targetIndex) ?? 0) + 1);
      continue;
    }

    if (op === 0x11 || op === 0x13) {

      const typeIndex = reader.readVarUint32('call_indirect typeidx');
      const tableIndex = reader.readVarUint32('call_indirect tableidx');
      const key = `${typeIndex}:${tableIndex}`;
      const existing = indirectCounts.get(key);
      if (existing) {
        existing.count++;
      } else {
        indirectCounts.set(key, { typeIndex, tableIndex, count: 1 });
      }
      continue;
    }

    if (op === 0x1c) {

      const count = reader.readVarUint32('select valtype count');
      for (let i = 0; i < count; i++) {
        reader.readValType('select valtype');
      }
      continue;
    }

    if (op === 0x1f) {

      skipBlockType(reader);
      const catchCount = reader.readVarUint32('try_table catch count');
      for (let i = 0; i < catchCount; i++) {
        const kind = reader.readByte('catch clause kind');
        if (kind === 0x00 || kind === 0x01) {
          reader.readVarUint32('catch tagidx');
          reader.readVarUint32('catch labelidx');
        } else if (kind === 0x02 || kind === 0x03) {
          reader.readVarUint32('catch_all labelidx');
        } else {
          throw new WasmParseError('INVALID_CATCH_KIND', `Unknown catch clause kind 0x${kind.toString(16)}`, opOff);
        }
      }
      depth++;
      continue;
    }

    if (op >= 0x20 && op <= 0x26) {

      reader.readVarUint32(`var/table op 0x${op.toString(16)} idx`);
      continue;
    }

    if (op >= 0x28 && op <= 0x3e) {

      skipMemArg(reader);
      continue;
    }

    if (op === 0x3f || op === 0x40) {

      reader.readVarUint32(`memory op 0x${op.toString(16)} memidx`);
      continue;
    }

    if (op === 0x41) {
      reader.readVarInt32('i32.const');
      continue;
    }
    if (op === 0x42) {
      reader.readVarInt64('i64.const');
      continue;
    }
    if (op === 0x43) {
      reader.requireBytes(4, 'f32.const');
      reader.pos += 4;
      continue;
    }
    if (op === 0x44) {
      reader.requireBytes(8, 'f64.const');
      reader.pos += 8;
      continue;
    }

    if (op >= 0x45 && op <= 0xc4) {

      continue;
    }

    if (op === 0xd0) {

      skipBlockType(reader);
      continue;
    }

    if (op === 0xfc) {
      skipPrefixFC(reader, opOff);
      continue;
    }

    if (op === 0xfd) {
      skipPrefixFD(reader, opOff);
      continue;
    }

    if (op === 0xfe) {
      skipPrefixFE(reader, opOff);
      continue;
    }

    throw new WasmParseError('UNKNOWN_OPCODE', `Unsupported Wasm opcode 0x${op.toString(16)}`, opOff);
  }

  if (!ended) {
    throw new WasmParseError('UNTERMINATED_BODY', 'Function body ended without matching top-level end (0x0b)', bodyOffset + bodySize);
  }
  reader.assertConsumed('function code body');

  return { directCounts, indirectCounts };
}






export function extractWasmCalls(inputBytes, options = {}) {
  const bytes = ensureUint8Array(inputBytes, 'bytes');
  const funcIndices = options.funcIndices;
  const includeNames = options.includeNames !== false;

  if (!Array.isArray(funcIndices) || funcIndices.length === 0) {
    throw new WasmParseError('INVALID_FUNC_INDICES', 'funcIndices must be a non-empty array of non-negative integers');
  }
  for (let i = 0; i < funcIndices.length; i++) {
    const idx = funcIndices[i];
    if (!Number.isInteger(idx) || idx < 0) {
      throw new WasmParseError('INVALID_FUNC_INDICES', `funcIndices[${i}] must be a non-negative integer (got ${JSON.stringify(idx)})`);
    }
  }

  const parsed = requireWasmValue(parseWasm(bytes, { includeDetails: true, includeNameLocals: false }));
  const importedFunctions = parsed.counts.importedFunctions;
  const definedFunctions = parsed.counts.definedFunctions;
  const totalFunctions = parsed.counts.totalFunctions;

  for (const funcIndex of funcIndices) {
    if (funcIndex >= totalFunctions) {
      throw new WasmParseError(
        'FUNC_INDEX_OUT_OF_RANGE',
        `Function index ${funcIndex} out of range (total functions: ${totalFunctions})`,
      );
    }
    if (funcIndex < importedFunctions) {
      throw new WasmParseError(
        'IMPORTED_FUNCTION_NO_BODY',
        `Function index ${funcIndex} is an imported function (defined functions start at ${importedFunctions})`,
      );
    }
  }

  const funcNameMap = new Map();
  if (includeNames) {
    for (const c of parsed.custom ?? []) {
      if (c.name === 'name' && c.decoded && Array.isArray(c.decoded.functions)) {
        for (const entry of c.decoded.functions) {
          funcNameMap.set(entry.index, entry.name);
        }
      }
    }
  }

  const bodies = parsed.code.bodies;
  const functions = [];

  for (const funcIndex of funcIndices) {
    const definedIndex = funcIndex - importedFunctions;
    const body = bodies[definedIndex];
    const { directCounts, indirectCounts } = walkFunctionBodyCalls(bytes, body.offset, body.size);

    const directCalls = Array.from(directCounts.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([targetIndex, count]) => {
        const entry = { targetIndex };
        if (includeNames) {
          entry.targetName = funcNameMap.get(targetIndex) ?? null;
        }
        entry.count = count;
        return entry;
      });

    const indirectCalls = Array.from(indirectCounts.values())
      .sort((a, b) => (a.typeIndex - b.typeIndex) || (a.tableIndex - b.tableIndex));

    const fnEntry = { funcIndex };
    if (includeNames) {
      fnEntry.name = funcNameMap.get(funcIndex) ?? null;
    }
    fnEntry.bodyOffset = body.offset;
    fnEntry.bodyBytes = body.size;
    fnEntry.directCallCount = directCalls.reduce((acc, c) => acc + c.count, 0);
    fnEntry.indirectCallCount = indirectCalls.reduce((acc, c) => acc + c.count, 0);
    fnEntry.directCalls = directCalls;
    fnEntry.indirectCalls = indirectCalls;
    functions.push(fnEntry);
  }

  return {
    importedFunctions,
    definedFunctions,
    totalFunctions,
    functions,
  };
}

function buildFuncNameMap(parsed) {
  const map = new Map();
  for (const c of parsed.custom ?? []) {
    if (c.name === 'name' && c.decoded && Array.isArray(c.decoded.functions)) {
      for (const entry of c.decoded.functions) {
        map.set(entry.index, entry.name);
      }
    }
  }
  return map;
}

function extractCustomMetadata(parsed) {
  const sectionNames = [];
  let buildId = null;
  let sourceMappingURL = null;
  for (const c of parsed.custom ?? []) {
    sectionNames.push(c.name);
    if (c.name === 'build_id' && c.decoded && buildId === null) {
      buildId = c.decoded.hex ?? null;
    } else if (c.name === 'sourceMappingURL' && c.decoded && sourceMappingURL === null) {
      sourceMappingURL = c.decoded.url ?? null;
    }
  }
  sectionNames.sort(compareStrings);
  return { sectionNames, buildId, sourceMappingURL };
}






export function diffWasm(bytesA, bytesB, options = {}) {
  const rawA = ensureUint8Array(bytesA, 'bytesA');
  const rawB = ensureUint8Array(bytesB, 'bytesB');
  const limit = options.limit === undefined ? 500 : options.limit;

  if (limit !== null && (!Number.isInteger(limit) || limit < 0)) {
    throw new WasmParseError('INVALID_OPTION', 'limit must be a non-negative integer or null');
  }

  const sha256A = sha256Hex(rawA);
  const sha256B = sha256Hex(rawB);
  const parsedA = requireWasmValue(parseWasm(rawA, { includeDetails: true, includeNameLocals: false }));
  const parsedB = requireWasmValue(parseWasm(rawB, { includeDetails: true, includeNameLocals: false }));


  const countDelta = {};
  for (const key of Object.keys(parsedA.counts).sort(compareStrings)) {
    countDelta[key] = (parsedB.counts[key] ?? 0) - (parsedA.counts[key] ?? 0);
  }


  const customA = extractCustomMetadata(parsedA);
  const customB = extractCustomMetadata(parsedB);
  const secSetA = new Set(customA.sectionNames);
  const secSetB = new Set(customB.sectionNames);
  const addedSections = Array.from(secSetB).filter((s) => !secSetA.has(s)).sort(compareStrings);
  const removedSections = Array.from(secSetA).filter((s) => !secSetB.has(s)).sort(compareStrings);


  const nameMapA = buildFuncNameMap(parsedA);
  const nameMapB = buildFuncNameMap(parsedB);

  const exportMapA = new Map();
  for (const e of parsedA.exports ?? []) {
    exportMapA.set(e.name, {
      name: e.name,
      kind: e.kind,
      itemIndex: e.itemIndex,
      funcName: e.kind === 'func' ? (nameMapA.get(e.itemIndex) ?? null) : null,
    });
  }
  const exportMapB = new Map();
  for (const e of parsedB.exports ?? []) {
    exportMapB.set(e.name, {
      name: e.name,
      kind: e.kind,
      itemIndex: e.itemIndex,
      funcName: e.kind === 'func' ? (nameMapB.get(e.itemIndex) ?? null) : null,
    });
  }

  const allExportNames = Array.from(new Set([...exportMapA.keys(), ...exportMapB.keys()])).sort(compareStrings);
  const exportsAdded = [];
  const exportsRemoved = [];
  const exportsChanged = [];
  let exportsCommonCount = 0;

  for (const name of allExportNames) {
    const a = exportMapA.get(name);
    const b = exportMapB.get(name);
    if (!a && b) {
      exportsAdded.push(b);
    } else if (a && !b) {
      exportsRemoved.push(a);
    } else if (a.kind !== b.kind || a.funcName !== b.funcName) {
      exportsChanged.push({
        name,
        kindA: a.kind,
        kindB: b.kind,
        itemIndexA: a.itemIndex,
        itemIndexB: b.itemIndex,
        funcNameA: a.funcName,
        funcNameB: b.funcName,
      });
    } else {
      exportsCommonCount++;
    }
  }


  const importKey = (imp) => `${imp.module}\u0000${imp.name}\u0000${imp.kind}`;
  const importMapA = new Map();
  for (const imp of parsedA.imports ?? []) {
    importMapA.set(importKey(imp), { module: imp.module, name: imp.name, kind: imp.kind });
  }
  const importMapB = new Map();
  for (const imp of parsedB.imports ?? []) {
    importMapB.set(importKey(imp), { module: imp.module, name: imp.name, kind: imp.kind });
  }
  const allImportKeys = Array.from(new Set([...importMapA.keys(), ...importMapB.keys()])).sort(compareStrings);
  const importsAdded = [];
  const importsRemoved = [];
  let importsCommonCount = 0;

  for (const k of allImportKeys) {
    const a = importMapA.get(k);
    const b = importMapB.get(k);
    if (!a && b) importsAdded.push(b);
    else if (a && !b) importsRemoved.push(a);
    else importsCommonCount++;
  }


  const uniqueNamesA = new Set(nameMapA.values());
  const uniqueNamesB = new Set(nameMapB.values());
  const namesAddedAll = [];
  const namesRemovedAll = [];
  let namesCommonCount = 0;

  for (const n of uniqueNamesB) {
    if (uniqueNamesA.has(n)) namesCommonCount++;
    else namesAddedAll.push(n);
  }
  for (const n of uniqueNamesA) {
    if (!uniqueNamesB.has(n)) namesRemovedAll.push(n);
  }
  namesAddedAll.sort(compareStrings);
  namesRemovedAll.sort(compareStrings);

  const sliceBound = (arr) => (limit === null ? arr : arr.slice(0, limit));

  return {
    summary: {
      sha256A,
      sha256B,
      byteLengthA: rawA.length,
      byteLengthB: rawB.length,
      identical: sha256A === sha256B,
      limit,
    },
    counts: {
      a: parsedA.counts,
      b: parsedB.counts,
      delta: countDelta,
    },
    custom: {
      sectionNamesA: customA.sectionNames,
      sectionNamesB: customB.sectionNames,
      addedSections,
      removedSections,
      buildId: {
        a: customA.buildId,
        b: customB.buildId,
        changed: customA.buildId !== customB.buildId,
      },
      sourceMappingURL: {
        a: customA.sourceMappingURL,
        b: customB.sourceMappingURL,
        changed: customA.sourceMappingURL !== customB.sourceMappingURL,
      },
    },
    exports: {
      totalA: exportMapA.size,
      totalB: exportMapB.size,
      commonCount: exportsCommonCount,
      addedCount: exportsAdded.length,
      removedCount: exportsRemoved.length,
      changedCount: exportsChanged.length,
      added: sliceBound(exportsAdded),
      removed: sliceBound(exportsRemoved),
      changed: sliceBound(exportsChanged),
      truncated:
        limit !== null &&
        (exportsAdded.length > limit || exportsRemoved.length > limit || exportsChanged.length > limit),
    },
    imports: {
      totalA: importMapA.size,
      totalB: importMapB.size,
      commonCount: importsCommonCount,
      addedCount: importsAdded.length,
      removedCount: importsRemoved.length,
      added: sliceBound(importsAdded),
      removed: sliceBound(importsRemoved),
      truncated: limit !== null && (importsAdded.length > limit || importsRemoved.length > limit),
    },
    names: {
      totalA: uniqueNamesA.size,
      totalB: uniqueNamesB.size,
      commonCount: namesCommonCount,
      addedCount: namesAddedAll.length,
      removedCount: namesRemovedAll.length,
      added: sliceBound(namesAddedAll),
      removed: sliceBound(namesRemovedAll),
      truncated: limit !== null && (namesAddedAll.length > limit || namesRemovedAll.length > limit),
    },
  };
}



const SINGLE_BYTE_MNEMONICS = Object.freeze({
  0x00: 'unreachable',
  0x01: 'nop',
  0x02: 'block',
  0x03: 'loop',
  0x04: 'if',
  0x05: 'else',
  0x06: 'try',
  0x07: 'catch',
  0x08: 'throw',
  0x09: 'rethrow',
  0x0b: 'end',
  0x0c: 'br',
  0x0d: 'br_if',
  0x0e: 'br_table',
  0x0f: 'return',
  0x10: 'call',
  0x11: 'call_indirect',
  0x12: 'return_call',
  0x13: 'return_call_indirect',
  0x14: 'call_ref',
  0x15: 'return_call_ref',
  0x18: 'delegate',
  0x19: 'catch_all',
  0x1a: 'drop',
  0x1b: 'select',
  0x1c: 'select',
  0x1f: 'try_table',
  0x20: 'local.get',
  0x21: 'local.set',
  0x22: 'local.tee',
  0x23: 'global.get',
  0x24: 'global.set',
  0x25: 'table.get',
  0x26: 'table.set',
  0x28: 'i32.load',
  0x29: 'i64.load',
  0x2a: 'f32.load',
  0x2b: 'f64.load',
  0x2c: 'i32.load8_s',
  0x2d: 'i32.load8_u',
  0x2e: 'i32.load16_s',
  0x2f: 'i32.load16_u',
  0x30: 'i64.load8_s',
  0x31: 'i64.load8_u',
  0x32: 'i64.load16_s',
  0x33: 'i64.load16_u',
  0x34: 'i64.load32_s',
  0x35: 'i64.load32_u',
  0x36: 'i32.store',
  0x37: 'i64.store',
  0x38: 'f32.store',
  0x39: 'f64.store',
  0x3a: 'i32.store8',
  0x3b: 'i32.store16',
  0x3c: 'i64.store8',
  0x3d: 'i64.store16',
  0x3e: 'i64.store32',
  0x3f: 'memory.size',
  0x40: 'memory.grow',
  0x41: 'i32.const',
  0x42: 'i64.const',
  0x43: 'f32.const',
  0x44: 'f64.const',
  0x45: 'i32.eqz',
  0x46: 'i32.eq',
  0x47: 'i32.ne',
  0x48: 'i32.lt_s',
  0x49: 'i32.lt_u',
  0x4a: 'i32.gt_s',
  0x4b: 'i32.gt_u',
  0x4c: 'i32.le_s',
  0x4d: 'i32.le_u',
  0x4e: 'i32.ge_s',
  0x4f: 'i32.ge_u',
  0x50: 'i64.eqz',
  0x51: 'i64.eq',
  0x52: 'i64.ne',
  0x53: 'i64.lt_s',
  0x54: 'i64.lt_u',
  0x55: 'i64.gt_s',
  0x56: 'i64.gt_u',
  0x57: 'i64.le_s',
  0x58: 'i64.le_u',
  0x59: 'i64.ge_s',
  0x5a: 'i64.ge_u',
  0x5b: 'f32.eq',
  0x5c: 'f32.ne',
  0x5d: 'f32.lt',
  0x5e: 'f32.gt',
  0x5f: 'f32.le',
  0x60: 'f32.ge',
  0x61: 'f64.eq',
  0x62: 'f64.ne',
  0x63: 'f64.lt',
  0x64: 'f64.gt',
  0x65: 'f64.le',
  0x66: 'f64.ge',
  0x67: 'i32.clz',
  0x68: 'i32.ctz',
  0x69: 'i32.popcnt',
  0x6a: 'i32.add',
  0x6b: 'i32.sub',
  0x6c: 'i32.mul',
  0x6d: 'i32.div_s',
  0x6e: 'i32.div_u',
  0x6f: 'i32.rem_s',
  0x70: 'i32.rem_u',
  0x71: 'i32.and',
  0x72: 'i32.or',
  0x73: 'i32.xor',
  0x74: 'i32.shl',
  0x75: 'i32.shr_s',
  0x76: 'i32.shr_u',
  0x77: 'i32.rotl',
  0x78: 'i32.rotr',
  0x79: 'i64.clz',
  0x7a: 'i64.ctz',
  0x7b: 'i64.popcnt',
  0x7c: 'i64.add',
  0x7d: 'i64.sub',
  0x7e: 'i64.mul',
  0x7f: 'i64.div_s',
  0x80: 'i64.div_u',
  0x81: 'i64.rem_s',
  0x82: 'i64.rem_u',
  0x83: 'i64.and',
  0x84: 'i64.or',
  0x85: 'i64.xor',
  0x86: 'i64.shl',
  0x87: 'i64.shr_s',
  0x88: 'i64.shr_u',
  0x89: 'i64.rotl',
  0x8a: 'i64.rotr',
  0x8b: 'f32.abs',
  0x8c: 'f32.neg',
  0x8d: 'f32.ceil',
  0x8e: 'f32.floor',
  0x8f: 'f32.trunc',
  0x90: 'f32.nearest',
  0x91: 'f32.sqrt',
  0x92: 'f32.add',
  0x93: 'f32.sub',
  0x94: 'f32.mul',
  0x95: 'f32.div',
  0x96: 'f32.min',
  0x97: 'f32.max',
  0x98: 'f32.copysign',
  0x99: 'f64.abs',
  0x9a: 'f64.neg',
  0x9b: 'f64.ceil',
  0x9c: 'f64.floor',
  0x9d: 'f64.trunc',
  0x9e: 'f64.nearest',
  0x9f: 'f64.sqrt',
  0xa0: 'f64.add',
  0xa1: 'f64.sub',
  0xa2: 'f64.mul',
  0xa3: 'f64.div',
  0xa4: 'f64.min',
  0xa5: 'f64.max',
  0xa6: 'f64.copysign',
  0xa7: 'i32.wrap_i64',
  0xa8: 'i32.trunc_f32_s',
  0xa9: 'i32.trunc_f32_u',
  0xaa: 'i32.trunc_f64_s',
  0xab: 'i32.trunc_f64_u',
  0xac: 'i64.extend_i32_s',
  0xad: 'i64.extend_i32_u',
  0xae: 'i64.trunc_f32_s',
  0xaf: 'i64.trunc_f32_u',
  0xb0: 'i64.trunc_f64_s',
  0xb1: 'i64.trunc_f64_u',
  0xb2: 'f32.convert_i32_s',
  0xb3: 'f32.convert_i32_u',
  0xb4: 'f32.convert_i64_s',
  0xb5: 'f32.convert_i64_u',
  0xb6: 'f32.demote_f64',
  0xb7: 'f64.convert_i32_s',
  0xb8: 'f64.convert_i32_u',
  0xb9: 'f64.convert_i64_s',
  0xba: 'f64.convert_i64_u',
  0xbb: 'f64.promote_f32',
  0xbc: 'i32.reinterpret_f32',
  0xbd: 'i64.reinterpret_f64',
  0xbe: 'f32.reinterpret_i32',
  0xbf: 'f64.reinterpret_i64',
  0xc0: 'i32.extend8_s',
  0xc1: 'i32.extend16_s',
  0xc2: 'i64.extend8_s',
  0xc3: 'i64.extend16_s',
  0xc4: 'i64.extend32_s',
  0xd0: 'ref.null',
  0xd1: 'ref.is_null',
  0xd2: 'ref.func',
});

const PREFIX_FC_MNEMONICS = Object.freeze({
  0: 'i32.trunc_sat_f32_s',
  1: 'i32.trunc_sat_f32_u',
  2: 'i32.trunc_sat_f64_s',
  3: 'i32.trunc_sat_f64_u',
  4: 'i64.trunc_sat_f32_s',
  5: 'i64.trunc_sat_f32_u',
  6: 'i64.trunc_sat_f64_s',
  7: 'i64.trunc_sat_f64_u',
  8: 'memory.init',
  9: 'data.drop',
  10: 'memory.copy',
  11: 'memory.fill',
  12: 'table.init',
  13: 'elem.drop',
  14: 'table.copy',
  15: 'table.grow',
  16: 'table.size',
  17: 'table.fill',
});

const PREFIX_FD_MNEMONICS = Object.freeze({
  0x00: 'v128.load',
  0x01: 'v128.load8x8_s',
  0x02: 'v128.load8x8_u',
  0x03: 'v128.load16x4_s',
  0x04: 'v128.load16x4_u',
  0x05: 'v128.load32x2_s',
  0x06: 'v128.load32x2_u',
  0x07: 'v128.load8_splat',
  0x08: 'v128.load16_splat',
  0x09: 'v128.load32_splat',
  0x0a: 'v128.load64_splat',
  0x0b: 'v128.store',
  0x0c: 'v128.const',
  0x0d: 'i8x16.shuffle',
  0x0e: 'i8x16.swizzle',
  0x0f: 'i8x16.splat',
  0x10: 'i16x8.splat',
  0x11: 'i32x4.splat',
  0x12: 'i64x2.splat',
  0x13: 'f32x4.splat',
  0x14: 'f64x2.splat',
  0x15: 'i8x16.extract_lane_s',
  0x16: 'i8x16.extract_lane_u',
  0x17: 'i8x16.replace_lane',
  0x18: 'i16x8.extract_lane_s',
  0x19: 'i16x8.extract_lane_u',
  0x1a: 'i16x8.replace_lane',
  0x1b: 'i32x4.extract_lane',
  0x1c: 'i32x4.replace_lane',
  0x1d: 'i64x2.extract_lane',
  0x1e: 'i64x2.replace_lane',
  0x1f: 'f32x4.extract_lane',
  0x20: 'f32x4.replace_lane',
  0x21: 'f64x2.extract_lane',
  0x22: 'f64x2.replace_lane',
  0x54: 'v128.load8_lane',
  0x55: 'v128.load16_lane',
  0x56: 'v128.load32_lane',
  0x57: 'v128.load64_lane',
  0x58: 'v128.store8_lane',
  0x59: 'v128.store16_lane',
  0x5a: 'v128.store32_lane',
  0x5b: 'v128.store64_lane',
  0x5c: 'v128.load32_zero',
  0x5d: 'v128.load64_zero',
});

const PREFIX_FE_MNEMONICS = Object.freeze({
  0x00: 'memory.atomic.notify',
  0x01: 'memory.atomic.wait32',
  0x02: 'memory.atomic.wait64',
  0x03: 'atomic.fence',
});

function readBlockTypeInfo(reader) {
  if (reader.pos >= reader.end) {
    throw new WasmParseError('UNEXPECTED_EOF', 'Unexpected EOF reading blocktype', reader.absOffset);
  }
  const byte = reader.bytes[reader.pos];
  if (byte === 0x40) {
    reader.pos++;
    return { blockType: 'empty' };
  }
  if (VALTYPE_NAMES[byte] !== undefined) {
    reader.pos++;
    return { blockType: VALTYPE_NAMES[byte] };
  }
  const idx = reader.readVarInt64('blocktype s33');
  return { blockType: 'typeIndex', typeIndex: Number(idx) };
}

function readMemArgInfo(reader) {
  const rawAlign = reader.readVarUint32('memarg align');
  let memIndex = 0;
  let align = rawAlign;
  if ((rawAlign & 0x40) !== 0) {
    align = rawAlign & ~0x40;
    memIndex = reader.readVarUint32('memarg memidx');
  }
  const rawOffset = reader.readVarUint64('memarg offset');
  const offset = rawOffset <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(rawOffset) : rawOffset.toString();
  return memIndex === 0 ? { align, offset } : { align, offset, memIndex };
}

function decodePrefixFC(reader, opOffset) {
  const sub = reader.readVarUint32('0xfc sub-opcode');
  const opcode = `0xfc 0x${sub.toString(16).padStart(2, '0')}`;
  const mnemonic = PREFIX_FC_MNEMONICS[sub];
  if (!mnemonic) {
    throw new WasmParseError('UNKNOWN_OPCODE', `Unsupported 0xfc sub-opcode ${sub}`, opOffset);
  }
  if (sub <= 7) {
    return { opcode, mnemonic, immediates: null };
  }
  switch (sub) {
    case 8:
      return {
        opcode,
        mnemonic,
        immediates: {
          dataIndex: reader.readVarUint32('memory.init dataidx'),
          memIndex: reader.readVarUint32('memory.init memidx'),
        },
      };
    case 9:
      return { opcode, mnemonic, immediates: { dataIndex: reader.readVarUint32('data.drop dataidx') } };
    case 10:
      return {
        opcode,
        mnemonic,
        immediates: {
          dstMemIndex: reader.readVarUint32('memory.copy dst'),
          srcMemIndex: reader.readVarUint32('memory.copy src'),
        },
      };
    case 11:
      return { opcode, mnemonic, immediates: { memIndex: reader.readVarUint32('memory.fill memidx') } };
    case 12:
      return {
        opcode,
        mnemonic,
        immediates: {
          elemIndex: reader.readVarUint32('table.init elemidx'),
          tableIndex: reader.readVarUint32('table.init tableidx'),
        },
      };
    case 13:
      return { opcode, mnemonic, immediates: { elemIndex: reader.readVarUint32('elem.drop elemidx') } };
    case 14:
      return {
        opcode,
        mnemonic,
        immediates: {
          dstTableIndex: reader.readVarUint32('table.copy dst'),
          srcTableIndex: reader.readVarUint32('table.copy src'),
        },
      };
    case 15:
    case 16:
    case 17:
      return { opcode, mnemonic, immediates: { tableIndex: reader.readVarUint32(`${mnemonic} tableidx`) } };
    default:
      throw new WasmParseError('UNKNOWN_OPCODE', `Unsupported 0xfc sub-opcode ${sub}`, opOffset);
  }
}

function decodePrefixFD(reader, opOffset) {
  const sub = reader.readVarUint32('0xfd SIMD sub-opcode');
  const opcode = `0xfd 0x${sub.toString(16).padStart(2, '0')}`;
  const mnemonic = PREFIX_FD_MNEMONICS[sub] ?? `simd.0x${sub.toString(16)}`;
  if (sub <= 0x0b || sub === 0x5c || sub === 0x5d) {
    return { opcode, mnemonic, immediates: readMemArgInfo(reader) };
  }
  if (sub === 0x0c) {
    reader.requireBytes(16, 'v128.const');
    const hex = bytesToHex(reader.bytes, reader.pos, reader.pos + 16);
    reader.pos += 16;
    return { opcode, mnemonic, immediates: { hex } };
  }
  if (sub === 0x0d) {
    reader.requireBytes(16, 'i8x16.shuffle lanes');
    const lanes = Array.from(reader.bytes.subarray(reader.pos, reader.pos + 16));
    reader.pos += 16;
    return { opcode, mnemonic, immediates: { lanes } };
  }
  if (sub >= 0x15 && sub <= 0x22) {
    const lane = reader.readByte(`${mnemonic} lane`);
    return { opcode, mnemonic, immediates: { lane } };
  }
  if (sub >= 0x54 && sub <= 0x5b) {
    const memarg = readMemArgInfo(reader);
    const lane = reader.readByte(`${mnemonic} lane`);
    return { opcode, mnemonic, immediates: { ...memarg, lane } };
  }
  if (sub <= 0x113) {
    return { opcode, mnemonic, immediates: null };
  }
  throw new WasmParseError('UNKNOWN_OPCODE', `Unsupported 0xfd SIMD sub-opcode 0x${sub.toString(16)}`, opOffset);
}

function decodePrefixFE(reader, opOffset) {
  const sub = reader.readVarUint32('0xfe atomic sub-opcode');
  const opcode = `0xfe 0x${sub.toString(16).padStart(2, '0')}`;
  const mnemonic = PREFIX_FE_MNEMONICS[sub] ?? `atomic.0x${sub.toString(16)}`;
  if (sub === 0x03) {
    const flags = reader.readByte('atomic.fence flags');
    return { opcode, mnemonic, immediates: { flags } };
  }
  if (sub <= 0x02 || (sub >= 0x10 && sub <= 0x4e)) {
    return { opcode, mnemonic, immediates: readMemArgInfo(reader) };
  }
  throw new WasmParseError('UNKNOWN_OPCODE', `Unsupported 0xfe atomic sub-opcode 0x${sub.toString(16)}`, opOffset);
}






export function disassembleWasmFunction(inputBytes, options = {}) {
  const bytes = ensureUint8Array(inputBytes, 'bytes');
  const funcIndex = options.funcIndex;
  const includeNames = options.includeNames !== false;
  const maxInstructions = options.maxInstructions === undefined ? 5000 : options.maxInstructions;

  if (!Number.isInteger(funcIndex) || funcIndex < 0) {
    throw new WasmParseError('INVALID_FUNC_INDEX', `funcIndex must be a non-negative integer (got ${JSON.stringify(funcIndex)})`);
  }
  if (maxInstructions !== null && (!Number.isInteger(maxInstructions) || maxInstructions < 1)) {
    throw new WasmParseError('INVALID_OPTION', 'maxInstructions must be a positive integer or null');
  }

  const parsed = requireWasmValue(parseWasm(bytes, { includeDetails: true, includeNameLocals: false }));
  const importedFunctions = parsed.counts.importedFunctions;
  const totalFunctions = parsed.counts.totalFunctions;

  if (funcIndex >= totalFunctions) {
    throw new WasmParseError(
      'FUNC_INDEX_OUT_OF_RANGE',
      `Function index ${funcIndex} out of range (total functions: ${totalFunctions})`,
    );
  }
  if (funcIndex < importedFunctions) {
    throw new WasmParseError(
      'IMPORTED_FUNCTION_NO_BODY',
      `Function index ${funcIndex} is an imported function (defined functions start at ${importedFunctions})`,
    );
  }

  const definedIndex = funcIndex - importedFunctions;
  const fnMeta = parsed.functions[definedIndex];
  const typeIndex = fnMeta.typeIndex;
  const typeEntry = parsed.types[typeIndex] ?? null;
  const body = parsed.code.bodies[definedIndex];
  const funcNameMap = includeNames ? buildFuncNameMap(parsed) : null;

  const reader = new BinaryReader(bytes, body.offset, body.offset + body.size, 0);
  const localDeclCount = reader.readVarUint32('code locals vec count');
  const locals = [];
  for (let i = 0; i < localDeclCount; i++) {
    const count = reader.readVarUint32('local group count');
    const type = reader.readValType('local valtype');
    locals.push({ count, type });
  }

  const instructions = [];
  let instructionCount = 0;
  let depth = 0;
  let ended = false;

  const pushInsn = (offset, opcode, mnemonic, immediates, targetName = undefined) => {
    instructionCount++;
    if (maxInstructions === null || instructions.length < maxInstructions) {
      const entry = { offset, opcode, mnemonic, immediates };
      if (targetName !== undefined) {
        entry.targetName = targetName;
      }
      instructions.push(entry);
    }
  };

  while (reader.remaining > 0) {
    const opOff = reader.absOffset;
    const op = reader.readByte('opcode');
    const opHex = `0x${op.toString(16).padStart(2, '0')}`;

    if (op === 0x0b) {
      pushInsn(opOff, opHex, 'end', null);
      if (depth === 0) {
        ended = true;
        break;
      }
      depth--;
      continue;
    }

    if (op === 0x02 || op === 0x03 || op === 0x04 || op === 0x06) {
      const imm = readBlockTypeInfo(reader);
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], imm);
      depth++;
      continue;
    }

    if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0f || op === 0x19 || op === 0x1a || op === 0x1b || op === 0xd1) {
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], null);
      continue;
    }

    if (op === 0x0c || op === 0x0d) {
      const labelIndex = reader.readVarUint32(`${SINGLE_BYTE_MNEMONICS[op]} labelidx`);
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], { labelIndex });
      continue;
    }

    if (op === 0x0e) {
      const count = reader.readVarUint32('br_table label count');
      const labels = [];
      for (let i = 0; i < count; i++) {
        labels.push(reader.readVarUint32('br_table label'));
      }
      const defaultLabel = reader.readVarUint32('br_table default label');
      pushInsn(opOff, opHex, 'br_table', { labels, defaultLabel });
      continue;
    }

    if (op === 0x10 || op === 0x12) {
      const targetIndex = reader.readVarUint32('call target funcidx');
      const targetName = includeNames ? (funcNameMap.get(targetIndex) ?? null) : undefined;
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], { funcIndex: targetIndex }, targetName);
      continue;
    }

    if (op === 0x11 || op === 0x13) {
      const callTypeIndex = reader.readVarUint32('call_indirect typeidx');
      const tableIndex = reader.readVarUint32('call_indirect tableidx');
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], { typeIndex: callTypeIndex, tableIndex });
      continue;
    }

    if (op === 0x14 || op === 0x15) {
      const callTypeIndex = reader.readVarUint32(`${SINGLE_BYTE_MNEMONICS[op]} typeidx`);
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], { typeIndex: callTypeIndex });
      continue;
    }

    if (op === 0x07 || op === 0x08) {
      const tagIndex = reader.readVarUint32(`${SINGLE_BYTE_MNEMONICS[op]} tagidx`);
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], { tagIndex });
      continue;
    }

    if (op === 0x09) {
      const relativeDepth = reader.readVarUint32('rethrow depth');
      pushInsn(opOff, opHex, 'rethrow', { relativeDepth });
      continue;
    }

    if (op === 0x18) {
      const relativeDepth = reader.readVarUint32('delegate depth');
      pushInsn(opOff, opHex, 'delegate', { relativeDepth });
      if (depth === 0) {
        ended = true;
        break;
      }
      depth--;
      continue;
    }

    if (op === 0x1c) {
      const count = reader.readVarUint32('select valtype count');
      const types = [];
      for (let i = 0; i < count; i++) {
        types.push(reader.readValType('select valtype'));
      }
      pushInsn(opOff, opHex, 'select', { types });
      continue;
    }

    if (op === 0x1f) {
      const block = readBlockTypeInfo(reader);
      const catchCount = reader.readVarUint32('try_table catch count');
      const catches = [];
      for (let i = 0; i < catchCount; i++) {
        const kind = reader.readByte('catch clause kind');
        if (kind === 0x00 || kind === 0x01) {
          catches.push({
            kind,
            tagIndex: reader.readVarUint32('catch tagidx'),
            labelIndex: reader.readVarUint32('catch labelidx'),
          });
        } else if (kind === 0x02 || kind === 0x03) {
          catches.push({
            kind,
            labelIndex: reader.readVarUint32('catch_all labelidx'),
          });
        } else {
          throw new WasmParseError('INVALID_CATCH_KIND', `Unknown catch clause kind 0x${kind.toString(16)}`, opOff);
        }
      }
      pushInsn(opOff, opHex, 'try_table', { ...block, catches });
      depth++;
      continue;
    }

    if (op >= 0x20 && op <= 0x22) {
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], { localIndex: reader.readVarUint32('localidx') });
      continue;
    }
    if (op === 0x23 || op === 0x24) {
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], { globalIndex: reader.readVarUint32('globalidx') });
      continue;
    }
    if (op === 0x25 || op === 0x26) {
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], { tableIndex: reader.readVarUint32('tableidx') });
      continue;
    }

    if (op >= 0x28 && op <= 0x3e) {
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], readMemArgInfo(reader));
      continue;
    }
    if (op === 0x3f || op === 0x40) {
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], { memIndex: reader.readVarUint32('memidx') });
      continue;
    }

    if (op === 0x41) {
      pushInsn(opOff, opHex, 'i32.const', { value: reader.readVarInt32('i32.const') });
      continue;
    }
    if (op === 0x42) {
      pushInsn(opOff, opHex, 'i64.const', { value: reader.readVarInt64('i64.const').toString() });
      continue;
    }
    if (op === 0x43) {
      pushInsn(opOff, opHex, 'f32.const', { value: reader.readF32('f32.const') });
      continue;
    }
    if (op === 0x44) {
      pushInsn(opOff, opHex, 'f64.const', { value: reader.readF64('f64.const') });
      continue;
    }

    if (op >= 0x45 && op <= 0xc4) {
      pushInsn(opOff, opHex, SINGLE_BYTE_MNEMONICS[op], null);
      continue;
    }

    if (op === 0xd0) {
      pushInsn(opOff, opHex, 'ref.null', readBlockTypeInfo(reader));
      continue;
    }
    if (op === 0xd2) {
      const targetIndex = reader.readVarUint32('ref.func index');
      const targetName = includeNames ? (funcNameMap.get(targetIndex) ?? null) : undefined;
      pushInsn(opOff, opHex, 'ref.func', { funcIndex: targetIndex }, targetName);
      continue;
    }

    if (op === 0xfc) {
      const d = decodePrefixFC(reader, opOff);
      pushInsn(opOff, d.opcode, d.mnemonic, d.immediates);
      continue;
    }
    if (op === 0xfd) {
      const d = decodePrefixFD(reader, opOff);
      pushInsn(opOff, d.opcode, d.mnemonic, d.immediates);
      continue;
    }
    if (op === 0xfe) {
      const d = decodePrefixFE(reader, opOff);
      pushInsn(opOff, d.opcode, d.mnemonic, d.immediates);
      continue;
    }

    throw new WasmParseError('UNKNOWN_OPCODE', `Unsupported Wasm opcode 0x${op.toString(16)}`, opOff);
  }

  if (!ended) {
    throw new WasmParseError('UNTERMINATED_BODY', 'Function body ended without matching top-level end (0x0b)', body.offset + body.size);
  }
  reader.assertConsumed('function code body');

  const out = {
    funcIndex,
  };
  if (includeNames) {
    out.name = funcNameMap.get(funcIndex) ?? null;
  }
  out.typeIndex = typeIndex;
  out.type = typeEntry ? { params: [...typeEntry.params], results: [...typeEntry.results] } : null;
  out.locals = locals;
  out.bodyOffset = body.offset;
  out.bodyBytes = body.size;
  out.instructionCount = instructionCount;
  out.truncated = instructionCount > instructions.length;
  out.instructions = instructions;
  return out;
}
