const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Loads the zero-dependency `riksu_wasm.wasm` compiler module in either
 * a browser (`URL` / `Response`) or Node.js (`BufferSource` / `Uint8Array`).
 */
export async function loadRiksuWasm(source = "./riksu_wasm.wasm") {
  let instance;

  if (typeof source === "string" || source instanceof URL) {
    const response = await fetch(source);
    if (!response.ok) {
      throw new Error(`Failed to fetch WASM binary: ${response.status} ${response.statusText}`);
    }
    if (typeof WebAssembly.instantiateStreaming === "function") {
      try {
        const result = await WebAssembly.instantiateStreaming(response.clone());
        instance = result.instance;
      } catch {
        const bytes = await response.arrayBuffer();
        const result = await WebAssembly.instantiate(bytes);
        instance = result.instance;
      }
    } else {
      const bytes = await response.arrayBuffer();
      const result = await WebAssembly.instantiate(bytes);
      instance = result.instance;
    }
  } else {
    const result = await WebAssembly.instantiate(source);
    instance = result.instance;
  }

  const exports = instance.exports;

  function invoke(fnName, sourceCode) {
    const inputBytes = encoder.encode(sourceCode);
    const inPtr = exports.alloc(inputBytes.length);
    try {
      new Uint8Array(exports.memory.buffer, inPtr, inputBytes.length).set(inputBytes);
      const packed = exports[fnName](inPtr, inputBytes.length);
      const outPtr = Number(packed >> 32n);
      const outLen = Number(packed & 0xffffffffn);
      try {
        const outBytes = new Uint8Array(exports.memory.buffer, outPtr, outLen);
        const jsonText = decoder.decode(outBytes);
        return JSON.parse(jsonText);
      } finally {
        exports.dealloc(outPtr, outLen);
      }
    } finally {
      exports.dealloc(inPtr, inputBytes.length);
    }
  }

  return {
    checkSource(sourceCode) {
      return invoke("wasm_check_source", sourceCode);
    },
    compileSource(sourceCode) {
      return invoke("wasm_compile_source", sourceCode);
    },
  };
}
