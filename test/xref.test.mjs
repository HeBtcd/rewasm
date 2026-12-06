import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createWasmDataImage,
  indexDecompileStringRefs,
  extractDecompileFunctions,
  annotateDecompileText,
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

function s32Leb(value) {
  const out = [];
  let v = value | 0;
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    const signBit = (b & 0x40) !== 0;
    if ((v === 0 && !signBit) || (v === -1 && signBit)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return Uint8Array.from(out);
}

function makeDataModule(segments) {
  const enc = new TextEncoder();
  const parts = [Uint8Array.of(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01)];
  const body = [...u32Leb(segments.length)];
  for (const seg of segments) {
    const raw = typeof seg.data === 'string' ? enc.encode(seg.data) : seg.data;
    body.push(0x00, 0x41, ...s32Leb(seg.offset), 0x0b, ...u32Leb(raw.length), ...raw);
  }
  parts.push(Uint8Array.of(0x0b, ...u32Leb(body.length), ...body));
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

const wasm = makeDataModule([{ offset: 1024, data: 'hello\0' }]);

test('parses wasm and resolves data strings by memory address', () => {
  assert.equal(parseWasm(wasm).ok, true);
  const image = createWasmDataImage(wasm);
  assert.equal(image.segments.length, 1);
  assert.equal(image.printableStringAt(1024), 'hello');
  assert.deepEqual([...image.cstringAt(1024)], [...new TextEncoder().encode('hello')]);
});

test('indexes and annotates wasm-decompile output', () => {
  const image = createWasmDataImage(wasm);
  const text = 'function wasm_function_12() {\n  return wasm_function_3(1024);\n}\n';
  const refs = indexDecompileStringRefs(text, image);
  assert.deepEqual(refs, [{ address: 1024, string: 'hello', functions: [12] }]);
  const annotated = annotateDecompileText(text, { dataImage: image, names: { 3: 'target' } });
  assert.match(annotated, /wasm_function_3\(\/\*target\*\/1024\/\*"hello"\*\//);
});

test('handles overlapping data segments without breaking lookup', () => {
  const overlapping = makeDataModule([
    { offset: 1000, data: 'aaaaaaaaaaaaaaaaaaaa\0trailing\0' },
    { offset: 1005, data: 'inner\0' },
  ]);
  const image = createWasmDataImage(overlapping);
  assert.equal(image.segmentAt(1005).index, 1);
  assert.equal(image.printableStringAt(1005), 'inner');
  assert.equal(image.segmentAt(1021).index, 0);
  assert.equal(image.printableStringAt(1021), 'trailing');
});

test('indexes and annotates addresses < 1000 and named functions', () => {
  const lowAddrWasm = makeDataModule([
    { offset: 64, data: 'low_msg\0' },
    { offset: 512, data: 'mid_msg\0' },
  ]);
  const image = createWasmDataImage(lowAddrWasm);
  const decompile = [
    'function helper(x:int):int {',
    '  return log_msg(64);',
    '}',
    'export function driver():int {',
    '  return log_msg(0x200);',
    '}',
  ].join('\n');

  const refs = indexDecompileStringRefs(decompile, image);
  assert.deepEqual(refs, [
    { address: 64, string: 'low_msg', functions: ['helper'] },
    { address: 512, string: 'mid_msg', functions: ['driver'] },
  ]);

  const fns = extractDecompileFunctions(decompile);
  assert.equal(fns.length, 2);
  assert.equal(fns[0].name, 'helper');
  assert.equal(fns[0].index, null);
  assert.equal(fns[1].name, 'driver');

  const annotated = annotateDecompileText(decompile, { dataImage: image });
  assert.match(annotated, /64\/\*"low_msg"\*\//);
  assert.match(annotated, /0x200\/\*"mid_msg"\*\//);
});

test('createWasmDataImage handles non-Uint8Array views and strings() does not truncate at 200', () => {
  const padded = new Uint8Array(wasm.length + 4);
  padded.set(wasm, 2);
  const view = new DataView(padded.buffer, 2, wasm.length);
  const image = createWasmDataImage(view);
  assert.equal(image.printableStringAt(1024), 'hello');

  const manyStrings = Array.from({ length: 205 }, (_, i) => `s${String(i).padStart(3, '0')}\0`).join('');
  const manyWasm = makeDataModule([{ offset: 128, data: manyStrings }]);
  const manyImage = createWasmDataImage(manyWasm);
  assert.equal(manyImage.strings().length, 205);
});
