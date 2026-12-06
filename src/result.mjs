import { createHash } from 'node:crypto';

export function sha256Bytes(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function toBytes(input) {
  if (input instanceof Uint8Array) return { ok: true, bytes: input };
  if (input instanceof ArrayBuffer) return { ok: true, bytes: new Uint8Array(input) };
  if (ArrayBuffer.isView(input)) return { ok: true, bytes: new Uint8Array(input.buffer, input.byteOffset, input.byteLength) };
  return { ok: false };
}

export function ensureBytes(input, ErrorCtor, label = 'bytes') {
  const converted = toBytes(input);
  if (converted.ok) return converted.bytes;
  throw new ErrorCtor('INVALID_INPUT', `${label} must be a Uint8Array, Buffer, or ArrayBuffer`);
}

export function bytesToHex(bytes, start = 0, end = bytes.length) {
  return Buffer.from(bytes.buffer, bytes.byteOffset + start, end - start).toString('hex');
}

export function bytesFromHex(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) return null;
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

export function successResult(value, byteLength, unconsumed = null) {
  const end = unconsumed && Number.isInteger(unconsumed.offset) && Number.isInteger(unconsumed.length)
    ? unconsumed
    : { offset: byteLength, length: 0 };
  return { ok: true, value, unconsumed: end };
}

export function errorResult(code, message, offset = null, facts = {}, byteLength = null, inputError = false) {
  return {
    ok: false,
    error: {
      kind: inputError ? 'invalid_input' : 'parse_error',
      code,
      message,
      offset,
      facts,
    },
    consumed: 0,
    unconsumed: {
      offset: 0,
      length: Number.isInteger(byteLength) ? byteLength : null,
    },
  };
}

export function normalizeParseError(err, fallbackCode, byteLength = null) {
  if (err && typeof err === 'object' && typeof err.code === 'string') {
    return errorResult(err.code, err.message, Number.isInteger(err.offset) ? err.offset : null, err.detail && typeof err.detail === 'object' ? err.detail : {}, byteLength);
  }
  return errorResult(fallbackCode, err instanceof Error ? err.message : String(err), null, {}, byteLength);
}

export function unwrapResult(value) {
  if (value && typeof value === 'object' && value.ok === true && value.value && typeof value.value === 'object') return value.value;
  return value;
}

export function concatBytes(parts) {
  return new Uint8Array(Buffer.concat(parts));
}
