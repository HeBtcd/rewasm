import { ensureBytes } from './result.mjs';
import { WasmParseError, parseWasm, extractWasmDataStrings, resolveDataSegmentMemoryOffset } from './wasm.mjs';

function requireParsed(bytes) {
  const result = parseWasm(bytes, { includeDetails: true, includeNameLocals: false });
  if (!result?.ok) throw new Error(result?.error?.message || 'WASM parse failed');
  return result.value;
}

function parseFunctionHeaderName(line) {
  const fn = line.match(/^(?:export\s+)?function\s+([^\s(]+)\s*\(/);
  if (!fn) return null;
  const name = fn[1];
  const wasmIdx = name.match(/^wasm_function_(\d+)$/);
  return {
    name,
    index: wasmIdx ? Number(wasmIdx[1]) : null,
  };
}

function compareFunctionRef(a, b) {
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (typeof a === 'number') return -1;
  if (typeof b === 'number') return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

const ADDRESS_LITERAL_RE = /(?<![.\w])(0x[0-9a-fA-F]+|\d+)(?![.\w])/g;

export function createWasmDataImage(inputBytes) {
  const bytes = ensureBytes(inputBytes, WasmParseError, 'inputBytes');
  const parsed = requireParsed(bytes);
  const segments = [];
  for (const seg of parsed.data ?? []) {
    const memoryOffset = resolveDataSegmentMemoryOffset(seg);
    if (typeof memoryOffset !== 'number') continue;
    segments.push({
      index: seg.index,
      memoryOffset,
      fileOffset: seg.dataOffset,
      length: seg.dataLength,
      end: memoryOffset + seg.dataLength,
    });
  }
  segments.sort((a, b) => (a.memoryOffset - b.memoryOffset) || (a.index - b.index));
  const prefixMaxEnd = new Array(segments.length);
  let maxEnd = -Infinity;
  for (let i = 0; i < segments.length; i++) {
    if (segments[i].end > maxEnd) maxEnd = segments[i].end;
    prefixMaxEnd[i] = maxEnd;
  }

  function segmentAt(address) {
    if (segments.length === 0) return null;
    let lo = 0, hi = segments.length - 1, hiIdx = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (segments[mid].memoryOffset <= address) {
        hiIdx = mid;
        lo = mid + 1;
      } else hi = mid - 1;
    }
    if (hiIdx < 0 || prefixMaxEnd[hiIdx] <= address) return null;
    let best = null;
    for (let i = hiIdx; i >= 0 && prefixMaxEnd[i] > address; i--) {
      const seg = segments[i];
      if (address < seg.end && (!best || seg.index > best.index)) {
        best = seg;
      }
    }
    return best;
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
      return extractWasmDataStrings(bytes, { limit: null, ...options }).items;
    },
  };
}

export function indexDecompileStringRefs(decompileText, dataImage, { minLength = 4 } = {}) {
  const refs = new Map();
  let currentFunction = null;
  for (const line of String(decompileText).split(/\r?\n/)) {
    const fn = parseFunctionHeaderName(line);
    if (fn) currentFunction = fn.index !== null ? fn.index : fn.name;
    if (currentFunction === null) continue;
    for (const match of line.matchAll(ADDRESS_LITERAL_RE)) {
      const address = Number(match[1]);
      if (!Number.isSafeInteger(address)) continue;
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
    .map((ref) => ({ ...ref, functions: [...ref.functions].sort(compareFunctionRef) }))
    .sort((a, b) => a.address - b.address);
}

export function extractDecompileFunctions(decompileText) {
  const lines = String(decompileText).split(/\r?\n/);
  const functions = [];
  let current = null;
  for (let i = 0; i < lines.length; i++) {
    const fn = parseFunctionHeaderName(lines[i]);
    if (fn) {
      if (current) {
        current.endLine = i;
        current.body = lines.slice(current.startLine, i).join('\n');
        functions.push(current);
      }
      current = { index: fn.index, name: fn.name, startLine: i, endLine: null, body: null };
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
      out = out.replace(ADDRESS_LITERAL_RE, (match) => {
        const address = Number(match);
        if (!Number.isSafeInteger(address)) return match;
        const string = dataImage.printableStringAt(address, { minLength });
        return string ? `${match}/*${JSON.stringify(string)}*/` : match;
      });
    }
    return out;
  }).join('\n');
}
