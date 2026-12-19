import {
  DEFAULT_PRESET_ID,
  getPresetCode,
  isKnownPresetId,
  isToggleScenario,
  matchBuiltInPreset,
  normalizeNewlines,
} from "../data/presets";
import type { PlaygroundState, PresetId, TierId } from "../types";

const MAX_RAW_HASH_LEN = 32 * 1024;
const MAX_DECOMPRESSED_BYTES = 64 * 1024;

interface CompressedPayload {
  t?: TierId;
  p?: string;
  b?: number;
  s: string;
  l?: string;
}

export interface DecodedUrlState {
  state: PlaygroundState;
  notice: string | null;
}

function parseTier(raw: unknown): TierId {
  const normalized = typeof raw === "string" ? raw.trim() : raw;
  if (normalized === 2 || normalized === "2") return 2;
  if (normalized === 3 || normalized === "3") return 3;
  if (normalized === 4 || normalized === "4") return 4;
  return 1;
}

function defaultState(): PlaygroundState {
  return {
    tier: 1,
    presetId: DEFAULT_PRESET_ID,
    broken: true,
    source: getPresetCode(DEFAULT_PRESET_ID, true),
    lockJson: null,
  };
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(b64url: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9\-_]+$/.test(b64url)) {
    throw new Error("Invalid base64url characters.");
  }
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(b64url.length / 4) * 4, "=");
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function compressDeflateRaw(input: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const cs = new CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  const reader = cs.readable.getReader();

  // Write concurrently while draining readable side to avoid stream backpressure deadlock.
  const writePromise = (async () => {
    try {
      await writer.write(input);
      await writer.close();
    } catch (err) {
      await writer.abort(err).catch(() => undefined);
      throw err;
    }
  })();

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
    await writePromise;
  } catch (err) {
    void writePromise.catch(() => undefined);
    throw err;
  }

  const merged = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

async function decompressDeflateRawWithCap(
  input: Uint8Array<ArrayBuffer>,
  maxBytes: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  const writePromise = writer.write(input).then(() => writer.close());

  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("Exceeded maximum allowed decompressed size");
        throw new Error(`Shared URL exceeded ${Math.round(maxBytes / 1024)} KB safety limit.`);
      }
      chunks.push(value);
    }
    await writePromise;
  } catch (err) {
    void writePromise.catch(() => undefined);
    throw err;
  }

  const merged = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

export async function buildShareUrl(
  state: PlaygroundState,
  expectedLockfile?: string | null,
): Promise<{ url: string; mode: "preset" | "hash" }> {
  const base = `${window.location.origin}${window.location.pathname}`;
  const matched = matchBuiltInPreset(state.source);
  const hasCustomLock =
    state.lockJson !== null &&
    (expectedLockfile === null ||
      expectedLockfile === undefined ||
      normalizeNewlines(state.lockJson) !== normalizeNewlines(expectedLockfile));

  if (matched && !hasCustomLock) {
    const params = new URLSearchParams();
    params.set("preset", matched.presetId);
    if (isToggleScenario(matched.presetId)) {
      params.set("broken", matched.broken ? "1" : "0");
    }
    if (state.tier !== 1) {
      params.set("tier", String(state.tier));
    }
    return {
      url: `${base}?${params.toString()}`,
      mode: "preset",
    };
  }

  const payload: CompressedPayload = {
    p: state.presetId,
    b: state.broken ? 1 : 0,
    s: state.source,
  };
  if (state.tier !== 1) {
    payload.t = state.tier;
  }
  if (hasCustomLock && state.lockJson !== null) {
    payload.l = state.lockJson;
  }

  const encodedJson = new TextEncoder().encode(JSON.stringify(payload));
  if (encodedJson.byteLength > MAX_DECOMPRESSED_BYTES) {
    throw new Error("Source exceeds the 64 KB URL sharing limit.");
  }

  let encodedHash: string;
  if (typeof CompressionStream === "function") {
    try {
      const compressed = await compressDeflateRaw(encodedJson);
      encodedHash = `z:${bytesToBase64Url(compressed)}`;
    } catch {
      encodedHash = `u:${bytesToBase64Url(encodedJson)}`;
    }
  } else {
    encodedHash = `u:${bytesToBase64Url(encodedJson)}`;
  }

  if (encodedHash.length > MAX_RAW_HASH_LEN) {
    throw new Error("Encoded share link exceeds the 32 KB URL safety limit.");
  }

  return {
    url: `${base}#s=${encodedHash}`,
    mode: "hash",
  };
}

export async function loadInitialStateFromUrl(): Promise<DecodedUrlState> {
  const hash = window.location.hash;
  if (hash.startsWith("#s=")) {
    const raw = hash.slice(3);
    if (raw.length === 0 || raw.length > MAX_RAW_HASH_LEN) {
      return {
        state: defaultState(),
        notice: "Shared URL payload was empty or exceeded the 32 KB safety cap. Loaded the default scenario instead.",
      };
    }

    try {
      let jsonBytes: Uint8Array;
      if (raw.startsWith("z:")) {
        if (typeof DecompressionStream !== "function") {
          return {
            state: defaultState(),
            notice: "This browser does not support compressed share links (DecompressionStream missing). Loaded the default scenario.",
          };
        }
        const compressed = base64UrlToBytes(raw.slice(2));
        jsonBytes = await decompressDeflateRawWithCap(compressed, MAX_DECOMPRESSED_BYTES);
      } else if (raw.startsWith("u:")) {
        jsonBytes = base64UrlToBytes(raw.slice(2));
        if (jsonBytes.byteLength > MAX_DECOMPRESSED_BYTES) {
          throw new Error("Exceeded 64 KB limit.");
        }
      } else {
        throw new Error("Unknown encoding prefix.");
      }

      const decodedText = new TextDecoder("utf-8", { fatal: true }).decode(jsonBytes);
      const parsed = JSON.parse(decodedText) as Partial<CompressedPayload>;
      if (typeof parsed.s !== "string") {
        throw new Error("Invalid payload structure.");
      }

      const presetId: PresetId =
        typeof parsed.p === "string" && isKnownPresetId(parsed.p) ? parsed.p : DEFAULT_PRESET_ID;
      const broken = parsed.b === 1;
      const tier = parseTier(parsed.t);
      const lockJson = typeof parsed.l === "string" ? parsed.l : null;

      return {
        state: {
          tier,
          presetId,
          broken,
          source: parsed.s,
          lockJson,
        },
        notice: null,
      };
    } catch {
      return {
        state: defaultState(),
        notice: "Could not decode the shared URL hash (it may be truncated or corrupted). Loaded the default scenario instead.",
      };
    }
  }

  const params = new URLSearchParams(window.location.search);
  const tierParam = parseTier(params.get("tier"));
  const presetParam = params.get("preset");
  if (presetParam && isKnownPresetId(presetParam)) {
    const brokenParam = params.get("broken");
    const broken = isToggleScenario(presetParam) ? brokenParam !== "0" : false;
    return {
      state: {
        tier: tierParam,
        presetId: presetParam,
        broken,
        source: getPresetCode(presetParam, broken),
        lockJson: null,
      },
      notice: null,
    };
  }

  if (tierParam !== 1 || params.get("broken") === "0") {
    const broken = params.get("broken") !== "0";
    return {
      state: {
        ...defaultState(),
        tier: tierParam,
        broken,
        source: getPresetCode(DEFAULT_PRESET_ID, broken),
      },
      notice: null,
    };
  }

  return { state: defaultState(), notice: null };
}
