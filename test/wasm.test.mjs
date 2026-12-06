import test from 'node:test';
import assert from 'node:assert/strict';
import * as rewasmWasm from '../src/wasm.mjs';
import { bytesFromHex, bytesToHex, concatBytes, sha256Bytes } from '../src/result.mjs';
import {
  SECTION_NAMES,
  CANONICAL_SECTION_ORDER,
  decodeNameSection,
  diffWasm,
  disassembleWasmFunction,
  extractWasmCalls,
  extractWasmDataStrings,
  extractWasmSymbols,
  parseWasm,
  summarizeWasm,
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

function buildExceptionHandlingWasm() {
  const enc = new TextEncoder();
  const typePayload = Uint8Array.of(
    2,
    0x60, 1, 0x7f, 0,
    0x60, 0, 1, 0x70,
  );
  const impMod = enc.encode('env');
  const impName = enc.encode('ext_tag');
  const importPayload = concatBytes([
    Uint8Array.of(1, impMod.length), impMod,
    Uint8Array.of(impName.length), impName,
    Uint8Array.of(0x04, 0x00, 0x00),
  ]);
  const funcPayload = Uint8Array.of(1, 0x01);
  const memoryPayload = Uint8Array.of(1, 0x00, 0x01);
  const tagPayload = Uint8Array.of(1, 0x00, 0x00);
  const globalPayload = Uint8Array.of(1, 0x70, 0x00, 0xd0, 0x70, 0x0b);
  const expName = enc.encode('local_tag');
  const exportPayload = concatBytes([
    Uint8Array.of(1, expName.length), expName,
    Uint8Array.of(0x04, 0x01),
  ]);
  const body = Uint8Array.of(
    0x00,
    0x06, 0x40,
    0x41, 0x2a,
    0x08, 0x01,
    0x07, 0x00,
    0x1a,
    0x19,
    0x0b,
    0xd0, 0x70,
    0x0b,
  );
  const codePayload = concatBytes([Uint8Array.of(1), u32Leb(body.length), body]);
  return concatBytes([
    Uint8Array.of(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00),
    section(1, typePayload),
    section(2, importPayload),
    section(3, funcPayload),
    section(5, memoryPayload),
    section(13, tagPayload),
    section(6, globalPayload),
    section(7, exportPayload),
    section(10, codePayload),
  ]);
}

test('parses WebAssembly Exception Handling section 13 (tag) and tag import/export kind 0x04', () => {
  assert.equal(SECTION_NAMES[13], 'tag');
  assert.ok(CANONICAL_SECTION_ORDER[13] > CANONICAL_SECTION_ORDER[5]);
  assert.ok(CANONICAL_SECTION_ORDER[13] < CANONICAL_SECTION_ORDER[6]);

  const bytes = buildExceptionHandlingWasm();
  const parsed = parseWasm(bytes);
  assert.equal(parsed.ok, true, parsed.error?.message);
  assert.equal(parsed.value.counts.importedTags, 1);
  assert.equal(parsed.value.counts.definedTags, 1);
  assert.equal(parsed.value.counts.totalTags, 2);
  assert.deepEqual(parsed.value.tags, [{ index: 0, attribute: 0, typeIndex: 0 }]);
  assert.deepEqual(parsed.value.imports[0].tag, { attribute: 0, typeIndex: 0 });
  assert.equal(parsed.value.imports[0].kind, 'tag');
  assert.equal(parsed.value.exports[0].kind, 'tag');
  assert.equal(parsed.value.exports[0].itemIndex, 1);

  const syms = extractWasmSymbols(parsed);
  assert.deepEqual(syms.imports[0].tag, { attribute: 0, typeIndex: 0 });
  assert.equal(syms.exports[0].kind, 'tag');

  const dis = disassembleWasmFunction(bytes, { funcIndex: 0 });
  assert.equal(dis.instructions.some((i) => i.mnemonic === 'try'), true);
  assert.equal(dis.instructions.some((i) => i.mnemonic === 'throw' && i.immediates?.tagIndex === 1), true);
  assert.equal(dis.instructions.some((i) => i.mnemonic === 'catch' && i.immediates?.tagIndex === 0), true);
  assert.equal(dis.instructions.some((i) => i.mnemonic === 'catch_all'), true);
});

test('ref.null decodes heaptype and rejects blocktype/valtype bytes', () => {
  const validBody = Uint8Array.of(
    0x00,
    0xd0, 0x70,
    0x1a,
    0xd0, 0x6f,
    0x1a,
    0xd0, 0x69,
    0x1a,
    0xd0, 0x00,
    0x1a,
    0x0b,
  );
  const validModule = concatBytes([
    Uint8Array.of(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00),
    section(1, Uint8Array.of(1, 0x60, 0, 0)),
    section(3, Uint8Array.of(1, 0)),
    section(10, concatBytes([Uint8Array.of(1), u32Leb(validBody.length), validBody])),
  ]);
  const dis = disassembleWasmFunction(validModule, { funcIndex: 0 });
  const refNulls = dis.instructions.filter((i) => i.mnemonic === 'ref.null').map((i) => i.immediates);
  assert.deepEqual(refNulls, [
    { refType: 'funcref' },
    { refType: 'externref' },
    { refType: 'exnref' },
    { refType: 'typeIndex', typeIndex: 0 },
  ]);

  for (const badByte of [0x40, 0x7f]) {
    const badBody = Uint8Array.of(0x00, 0xd0, badByte, 0x1a, 0x0b);
    const badModule = concatBytes([
      Uint8Array.of(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00),
      section(1, Uint8Array.of(1, 0x60, 0, 0)),
      section(3, Uint8Array.of(1, 0)),
      section(10, concatBytes([Uint8Array.of(1), u32Leb(badBody.length), badBody])),
    ]);
    assert.throws(() => disassembleWasmFunction(badModule, { funcIndex: 0 }), (err) => err.code === 'INVALID_HEAPTYPE');
  }
});

test('diffWasm compares exports, imports, names, custom sections, and counts', () => {
  const enc = new TextEncoder();
  const base = buildMultiFuncWasm();
  const modNameSub1 = concatBytes([
    Uint8Array.of(2),
    Uint8Array.of(1, 6), enc.encode('helper'),
    Uint8Array.of(2, 6), enc.encode('gammer'),
  ]);
  const modified = concatBytes([
    Uint8Array.of(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00),
    section(1, Uint8Array.of(1, 0x60, 0, 0)),
    section(2, concatBytes([
      Uint8Array.of(1, 3), enc.encode('env'), Uint8Array.of(3), enc.encode('log'), Uint8Array.of(0x00, 0),
    ])),
    section(3, Uint8Array.of(2, 0, 0)),
    section(4, Uint8Array.of(1, 0x70, 0x00, 2)),
    section(7, concatBytes([
      Uint8Array.of(2),
      Uint8Array.of(12), enc.encode('alpha_helper'), Uint8Array.of(0x00, 1),
      Uint8Array.of(11), enc.encode('gamma_entry'), Uint8Array.of(0x00, 2),
    ])),
    section(10, concatBytes([
      Uint8Array.of(2),
      Uint8Array.of(2, 0x00, 0x0b),
      Uint8Array.of(2, 0x00, 0x0b),
    ])),
    section(0, concatBytes([
      Uint8Array.of(4), enc.encode('name'),
      Uint8Array.of(1), u32Leb(modNameSub1.length), modNameSub1,
    ])),
  ]);

  const same = diffWasm(base, base);
  assert.equal(same.summary.identical, true);
  assert.equal(same.exports.addedCount, 0);

  const d = diffWasm(base, modified);
  assert.equal(d.summary.identical, false);
  assert.equal(d.counts.delta.importedFunctions, 1);
  assert.deepEqual(d.imports.added, [{ module: 'env', name: 'log', kind: 'func' }]);
  assert.deepEqual(d.exports.added.map((e) => e.name), ['gamma_entry']);
  assert.deepEqual(d.exports.removed.map((e) => e.name), ['beta_driver']);
  assert.deepEqual(d.names.added, ['gammer']);
  assert.deepEqual(d.names.removed, ['driver']);
});

test('summarizeWasm, decodeNameSection, extractWasmDataStrings, and parseWasm error paths', () => {
  const bytes = buildMultiFuncWasm();
  const sum = summarizeWasm(bytes);
  assert.equal(sum.counts.definedFunctions, 2);
  assert.equal(sum.custom[0].decoded.functionCount, 2);

  const enc = new TextEncoder();
  const namePayload = concatBytes([
    Uint8Array.of(0), u32Leb(4), Uint8Array.of(3), enc.encode('mod'),
    Uint8Array.of(1), u32Leb(5), Uint8Array.of(1, 0, 2), enc.encode('fn'),
  ]);
  const decodedName = decodeNameSection(namePayload);
  assert.equal(decodedName.ok, true);
  assert.equal(decodedName.value.moduleName, 'mod');
  assert.deepEqual(decodedName.value.functions, [{ index: 0, name: 'fn' }]);

  const dataModule = concatBytes([
    Uint8Array.of(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00),
    section(5, Uint8Array.of(1, 0x00, 0x01)),
    section(11, concatBytes([
      Uint8Array.of(1, 0x00, 0x41, 0x20, 0x0b),
      u32Leb(12),
      enc.encode('alpha\0bravo\0'),
    ])),
  ]);
  const strs = extractWasmDataStrings(dataModule, { contains: 'rav' });
  assert.equal(strs.matchedCount, 1);
  assert.equal(strs.items[0].text, 'bravo');
  assert.equal(strs.items[0].memoryOffset, 38);

  assert.equal(parseWasm(Uint8Array.of(1, 2, 3)).error.code, 'TRUNCATED_HEADER');
  assert.equal(parseWasm(Uint8Array.of(0, 0, 0, 0, 1, 0, 0, 0)).error.code, 'INVALID_MAGIC');
});
