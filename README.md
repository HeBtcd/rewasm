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
- `./wasm` (`./src/wasm.mjs`): `parseWasm`, `encodeWasm`, `extractWasmSymbols`, `extractWasmDataStrings`, `extractWasmCalls`, `diffWasm`, `disassembleWasmFunction`, `decodeNameSection`, `summarizeWasm`.
- `./xref` (`./src/xref.mjs`): `createWasmDataImage`, `indexDecompileStringRefs`, `extractDecompileFunctions`, `annotateDecompileText`.
