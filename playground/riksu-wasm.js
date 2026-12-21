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

  function freeIfNonZero(ptr, len) {
    if (ptr && ptr !== 0) {
      exports.dealloc(ptr, len);
    }
  }

  function allocBytes(bytes, label) {
    if (bytes.length === 0) {
      return 0;
    }
    const ptr = exports.alloc(bytes.length) >>> 0;
    if (!ptr || ptr === 0) {
      throw new RangeError(
        `WASM allocation failed for ${label} (${bytes.length} bytes): input exceeds WASM memory limit`,
      );
    }
    try {
      new Uint8Array(exports.memory.buffer, ptr, bytes.length).set(bytes);
    } catch (err) {
      freeIfNonZero(ptr, bytes.length);
      throw err;
    }
    return ptr;
  }

  function readAndFreeResult(packed) {
    const unsigned = BigInt.asUintN(64, packed);
    const outPtr = Number(unsigned >> 32n);
    const outLen = Number(unsigned & 0xffffffffn);
    try {
      if (outPtr === 0 && outLen > 0) {
        throw new RangeError(
          `WASM returned null pointer for non-empty result (${outLen} bytes)`,
        );
      }
      if (outLen === 0) {
        return JSON.parse("");
      }
      const outBytes = new Uint8Array(exports.memory.buffer, outPtr, outLen);
      const jsonText = decoder.decode(outBytes);
      return JSON.parse(jsonText);
    } finally {
      freeIfNonZero(outPtr, outLen);
    }
  }

  function invoke(fnName, sourceCode) {
    const inputBytes = encoder.encode(sourceCode);
    const inPtr = allocBytes(inputBytes, "source");
    try {
      const packed = exports[fnName](inPtr, inputBytes.length);
      return readAndFreeResult(packed);
    } finally {
      freeIfNonZero(inPtr, inputBytes.length);
    }
  }

  function invoke2(fnName, firstArg, secondArg) {
    const firstBytes = encoder.encode(firstArg);
    const secondBytes = encoder.encode(secondArg);
    const ptr1 = allocBytes(firstBytes, "source");
    try {
      const ptr2 = allocBytes(secondBytes, "lockfile");
      try {
        const packed = exports[fnName](ptr1, firstBytes.length, ptr2, secondBytes.length);
        return readAndFreeResult(packed);
      } finally {
        freeIfNonZero(ptr2, secondBytes.length);
      }
    } finally {
      freeIfNonZero(ptr1, firstBytes.length);
    }
  }

  return {
    checkSource(sourceCode) {
      return invoke("wasm_check_source", sourceCode);
    },
    compileSource(sourceCode) {
      return invoke("wasm_compile_source", sourceCode);
    },
    verifyMcpLock(sourceCode, lockJson) {
      return invoke2("wasm_verify_mcp_lock", sourceCode, lockJson);
    },
    inspectTaintGraph(sourceCode) {
      return invoke("wasm_inspect_taint_graph", sourceCode);
    },
  };
}
