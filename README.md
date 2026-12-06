# rewasm

Zero-dependency Node.js ESM library for WebAssembly binary parsing, symbol/string/call extraction, diffing, single-function disassembly, and `wasm-decompile` cross-referencing.

## Requirements

- Node.js `>=22.11.0`

## Test

```sh
npm test
```

## Exports

- `.` (`./src/index.mjs`): re-exports `./wasm` and `./xref`.
- `./result` (`./src/result.mjs`): shared binary byte validation, hashing, hex/concat, and structured result envelopes.
- `./wasm` (`./src/wasm.mjs`): `parseWasm`, `extractWasmSymbols`, `extractWasmDataStrings`, `extractWasmCalls`, `diffWasm`, `disassembleWasmFunction`, `decodeNameSection`, `summarizeWasm`, `resolveDataSegmentMemoryOffset`.
- `./xref` (`./src/xref.mjs`): `createWasmDataImage`, `indexDecompileStringRefs`, `extractDecompileFunctions`, `annotateDecompileText`.
