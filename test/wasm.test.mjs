import test from 'node:test';
import assert from 'node:assert/strict';
import * as rewasmWasm from '../src/wasm.mjs';
import { bytesFromHex, bytesToHex, concatBytes, sha256Bytes } from '../src/result.mjs';
import {
  disassembleWasmFunction,
  extractWasmCalls,
  extractWasmSymbols,
  parseWasm,
} from '../src/index.mjs';

function u32Leb(value) {
  const out = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return Uint8Array.from(out);
}

function section(id, payload) {
  return concatBytes([Uint8Array.of(id), u32Leb(payload.length), payload]);
}

function buildMultiFuncWasm() {
  const enc = new TextEncoder();
  const typePayload = Uint8Array.of(1, 0x60, 0, 0);
  const funcPayload = Uint8Array.of(2, 0, 0);
  const tablePayload = Uint8Array.of(1, 0x70, 0x00, 2);

  const exp0 = enc.encode('alpha_helper');
  const exp1 = enc.encode('beta_driver');
  const expPayload = concatBytes([
    Uint8Array.of(2),
    Uint8Array.of(exp0.length), exp0, Uint8Array.of(0x00, 0),
    Uint8Array.of(exp1.length), exp1, Uint8Array.of(0x00, 1),
  ]);

  const body0 = Uint8Array.of(0x00, 0x0b);
  const body1 = Uint8Array.of(
    0x00,
    0x02, 0x40,
    0x10, 0x00,
    0x41, 0x00,
    0x11, 0x00, 0x00,
    0xfc, 0x0a, 0x00, 0x00,
    0x0b,
    0x0b,
  );
  const codePayload = concatBytes([
    Uint8Array.of(2),
    u32Leb(body0.length), body0,
    u32Leb(body1.length), body1,
  ]);

  const nameSub1 = concatBytes([
    Uint8Array.of(2),
    Uint8Array.of(0, 6), enc.encode('helper'),
    Uint8Array.of(1, 6), enc.encode('driver'),
  ]);
  const nameHeader = enc.encode('name');
  const namePayload = concatBytes([
    Uint8Array.of(nameHeader.length), nameHeader,
    Uint8Array.of(1), u32Leb(nameSub1.length), nameSub1,
  ]);

  return concatBytes([
    Uint8Array.of(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00),
    section(1, typePayload),
    section(3, funcPayload),
    section(4, tablePayload),
    section(7, expPayload),
    section(10, codePayload),
    section(0, namePayload),
  ]);
}

test('parseWasm omits fake raw bytes carrier and encodeWasm is removed', () => {
  const bytes = buildMultiFuncWasm();
  const parsed = parseWasm(bytes);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.value.raw, undefined);
  assert.equal('encodeWasm' in rewasmWasm, false);
});

test('extractWasmSymbols filters by namePrefix and contains', () => {
  const bytes = buildMultiFuncWasm();
  const all = extractWasmSymbols(bytes);
  assert.equal(all.counts.matchedFunctions, 2);

  const byContains = extractWasmSymbols(bytes, { contains: 'iver' });
  assert.deepEqual(byContains.functions.map((f) => f.debugName), ['driver']);

  const byPrefix = extractWasmSymbols(bytes, { namePrefix: 'beta_' });
  assert.deepEqual(byPrefix.functions.map((f) => f.exports), [['beta_driver']]);
});

test('shared instruction walker drives both extractWasmCalls and disassembleWasmFunction', () => {
  const bytes = buildMultiFuncWasm();
  const calls = extractWasmCalls(bytes, { funcIndices: [1] });
  assert.equal(calls.functions.length, 1);
  assert.deepEqual(calls.functions[0].directCalls, [{ targetIndex: 0, targetName: 'helper', count: 1 }]);
  assert.deepEqual(calls.functions[0].indirectCalls, [{ typeIndex: 0, tableIndex: 0, count: 1 }]);

  const dis = disassembleWasmFunction(bytes, { funcIndex: 1 });
  assert.equal(dis.name, 'driver');
  assert.equal(dis.instructions.some((i) => i.mnemonic === 'call' && i.targetName === 'helper'), true);
  assert.equal(dis.instructions.some((i) => i.mnemonic === 'memory.copy'), true);
});

test('result.mjs Buffer helpers roundtrip hex and sha256', () => {
  const buf = Uint8Array.of(0x00, 0xaf, 0x12);
  const hex = bytesToHex(buf);
  assert.equal(hex, '00af12');
  assert.deepEqual(bytesFromHex(hex), buf);
  assert.equal(sha256Bytes(buf).length, 64);
});
