import { parseWasm, extractWasmDataStrings } from './wasm.mjs';

function requireParsed(bytes) {
  const result = parseWasm(bytes, { includeDetails: true, includeNameLocals: false });
  if (!result?.ok) throw new Error(result?.error?.message || 'WASM parse failed');
  return result.value;
}

function activeOffset(segment) {
  if (segment.mode !== 'active') return null;
  const insns = segment.offsetExpr?.instructions;
  if (!Array.isArray(insns) || insns.length !== 1) return null;
  const first = insns[0];
  if (first.op === 'i32.const' && typeof first.value === 'number') return first.value >>> 0;
  return null;
}

export function createWasmDataImage(inputBytes) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  const parsed = requireParsed(bytes);
  const segments = [];
  for (const seg of parsed.data ?? []) {
    const memoryOffset = activeOffset(seg);
    if (memoryOffset === null) continue;
    segments.push({
      index: seg.index,
      memoryOffset,
      fileOffset: seg.dataOffset,
      length: seg.dataLength,
      end: memoryOffset + seg.dataLength,
    });
  }
  segments.sort((a, b) => a.memoryOffset - b.memoryOffset);

  function segmentAt(address) {
    let lo = 0, hi = segments.length - 1, found = null;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (segments[mid].memoryOffset <= address) {
        found = segments[mid];
        lo = mid + 1;
      } else hi = mid - 1;
    }
    if (!found || address >= found.end) return null;
    return found;
  }

  function bytesAt(address, maxLength = 400) {
    const seg = segmentAt(address);
    if (!seg) return null;
    const start = seg.fileOffset + (address - seg.memoryOffset);
    const len = Math.min(maxLength, seg.end - address);
    return bytes.slice(start, start + len);
  }

  function cstringAt(address, maxLength = 2000) {
    const raw = bytesAt(address, maxLength);
    if (!raw) return null;
    const zero = raw.indexOf(0);
    return raw.slice(0, zero === -1 ? raw.length : zero);
  }

  function printableStringAt(address, { minLength = 4, maxLength = 400 } = {}) {
    const raw = cstringAt(address, maxLength);
    if (!raw || raw.length < minLength) return null;
    for (const byte of raw) {
      if (byte < 0x20 || byte > 0x7e) return null;
    }
    return new TextDecoder().decode(raw);
  }

  return {
    bytes,
    parsed,
    segments,
    segmentAt,
    bytesAt,
    cstringAt,
    printableStringAt,
    strings(options = {}) {
      return extractWasmDataStrings(bytes, options).items;
    },
  };
}

export function indexDecompileStringRefs(decompileText, dataImage, { minLength = 4 } = {}) {
  const refs = new Map();
  let currentFunction = null;
  for (const line of String(decompileText).split(/\r?\n/)) {
    const fn = line.match(/^function wasm_function_(\d+)/);
    if (fn) currentFunction = Number(fn[1]);
    if (currentFunction === null) continue;
    for (const match of line.matchAll(/\b(\d{4,})\b/g)) {
      const address = Number(match[1]);
      const string = dataImage.printableStringAt(address, { minLength });
      if (!string) continue;
      let ref = refs.get(address);
      if (!ref) {
        ref = { address, string, functions: new Set() };
        refs.set(address, ref);
      }
      ref.functions.add(currentFunction);
    }
  }
  return [...refs.values()]
    .map((ref) => ({ ...ref, functions: [...ref.functions].sort((a, b) => a - b) }))
    .sort((a, b) => a.address - b.address);
}

export function extractDecompileFunctions(decompileText) {
  const lines = String(decompileText).split(/\r?\n/);
  const functions = [];
  let current = null;
  for (let i = 0; i < lines.length; i++) {
    const fn = lines[i].match(/^function wasm_function_(\d+)/);
    if (fn) {
      if (current) {
        current.endLine = i;
        current.body = lines.slice(current.startLine, i).join('\n');
        functions.push(current);
      }
      current = { index: Number(fn[1]), startLine: i, endLine: null, body: null };
    }
  }
  if (current) {
    current.endLine = lines.length;
    current.body = lines.slice(current.startLine).join('\n');
    functions.push(current);
  }
  return functions;
}

export function annotateDecompileText(decompileText, { dataImage = null, names = {}, minLength = 4 } = {}) {
  const nameOf = names instanceof Map ? (i) => names.get(i) : (i) => names[i];
  return String(decompileText).split(/\r?\n/).map((line) => {
    let out = line.replace(/wasm_function_(\d+)\(/g, (match, index) => {
      const name = nameOf(Number(index));
      return name ? `wasm_function_${index}(/*${name}*/` : match;
    });
    if (dataImage) {
      out = out.replace(/\b(\d{4,})\b/g, (match) => {
        const string = dataImage.printableStringAt(Number(match), { minLength });
        return string ? `${match}/*${JSON.stringify(string)}*/` : match;
      });
    }
    return out;
  }).join('\n');
}
