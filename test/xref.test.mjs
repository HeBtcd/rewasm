import test from 'node:test';
import assert from 'node:assert/strict';
import { createWasmDataImage, indexDecompileStringRefs, annotateDecompileText, parseWasm } from '../src/index.mjs';

const wasm = new Uint8Array([
  0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00,
  0x05,0x03,0x01,0x00,0x01,
  0x0b,0x0d,0x01,0x00,0x41,0x80,0x08,0x0b,0x06,0x68,0x65,0x6c,0x6c,0x6f,0x00
]);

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
