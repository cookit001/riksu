import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  RiksuError,
  alphanumeric_id,
  createSecret,
  finite_float,
  markUntrusted,
  non_empty_text,
  non_negative_int,
  positive_int,
  sanitize,
  sanitizeAsync,
  strip_tags,
  validators,
} from "../dist/index.js";
import { loadRiksuWasm } from "../../playground/riksu-wasm.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const runtimeRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(runtimeRoot, "..");

// ---------------------------------------------------------------------------
// 1. Mandatory sanitizer + Secret<T> enforcement in sanitize / sanitizeAsync
// ---------------------------------------------------------------------------
assert.throws(
  () => sanitize(markUntrusted("hello"), undefined),
  (err) => err instanceof RiksuError && err.code === "INVALID_SANITIZER",
);
assert.throws(
  () => sanitize("hello", "not_a_fn"),
  (err) => err instanceof RiksuError && err.code === "INVALID_SANITIZER",
);
await assert.rejects(
  () => sanitizeAsync("hello", null),
  (err) => err instanceof RiksuError && err.code === "INVALID_SANITIZER",
);

const secretVal = createSecret("sk-live-123");
let secretTransformCalled = false;
assert.throws(
  () =>
    sanitize(secretVal, () => {
      secretTransformCalled = true;
      return "nope";
    }),
  (err) => err instanceof RiksuError && err.code === "SECRET_SANITIZE_FORBIDDEN",
);
await assert.rejects(
  () =>
    sanitizeAsync(secretVal, async () => {
      secretTransformCalled = true;
      return "nope";
    }),
  (err) => err instanceof RiksuError && err.code === "SECRET_SANITIZE_FORBIDDEN",
);
assert.equal(secretTransformCalled, false, "Secret<T> check must run before transform");

// ---------------------------------------------------------------------------
// 2. Hardened fail-closed built-in validators
// ---------------------------------------------------------------------------
assert.equal(validators.strip_tags, strip_tags);
assert.equal(validators.non_empty_text, non_empty_text);
assert.equal(validators.alphanumeric_id, alphanumeric_id);
assert.equal(validators.positive_int, positive_int);
assert.equal(validators.non_negative_int, non_negative_int);
assert.equal(validators.finite_float, finite_float);

// strip_tags: fixed-point nested tag removal, raw angle brackets, control chars, type check
assert.equal(sanitize(markUntrusted("<scr<script>ipt>alert(1)</script>"), strip_tags), "alert(1)");
assert.equal(strip_tags("hello <b<script>>world</b>\x00\n\tok"), "hello world\n\tok");
assert.equal(strip_tags("a > b < c"), "a  b  c");
assert.equal(strip_tags("a < b > c"), "a  c");
for (const bad of [123, null, undefined, {}, true]) {
  assert.throws(
    () => strip_tags(bad),
    (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
  );
}

// non_empty_text
assert.equal(non_empty_text("  valid text  "), "valid text");
for (const bad of ["", "   \t\n ", "hello\x00world", 42, null]) {
  assert.throws(
    () => non_empty_text(bad),
    (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
  );
}

// alphanumeric_id
assert.equal(alphanumeric_id("  usr_123-ABC  "), "usr_123-ABC");
assert.equal(alphanumeric_id("a".repeat(128)), "a".repeat(128));
for (const bad of ["", "   ", "bad id", "bad/id", "a".repeat(129), "../etc", 99, null]) {
  assert.throws(
    () => alphanumeric_id(bad),
    (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
  );
}

// positive_int & non_negative_int
assert.equal(positive_int(42), 42);
assert.equal(positive_int(" 7 "), 7);
assert.equal(non_negative_int(0), 0);
assert.equal(non_negative_int("0"), 0);
assert.equal(Object.is(non_negative_int(-0), 0), true);
assert.equal(Object.is(non_negative_int("-0"), 0), true);

for (const bad of [
  0,
  -0,
  "-0",
  -1,
  "-5",
  "12abc",
  "0x10",
  "1.5",
  1.5,
  NaN,
  Infinity,
  -Infinity,
  "9007199254740993",
  Number.MAX_SAFE_INTEGER + 1,
  true,
  false,
  {},
  null,
  "",
]) {
  assert.throws(
    () => positive_int(bad),
    (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
    `positive_int should reject ${String(bad)}`,
  );
}

for (const bad of [
  -1,
  "-5",
  "12abc",
  "0x10",
  "1.5",
  1.5,
  NaN,
  Infinity,
  -Infinity,
  "9007199254740993",
  Number.MAX_SAFE_INTEGER + 1,
  true,
  false,
  {},
  null,
  "",
]) {
  assert.throws(
    () => non_negative_int(bad),
    (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
    `non_negative_int should reject ${String(bad)}`,
  );
}

// finite_float
assert.equal(finite_float(" -3.14e2 "), -314);
assert.equal(finite_float(".5"), 0.5);
assert.equal(finite_float("5."), 5);
assert.equal(Object.is(finite_float(-0), 0), true);
assert.equal(Object.is(finite_float("-0.0"), 0), true);
for (const bad of ["12abc", "0x10", "NaN", "Infinity", NaN, Infinity, -Infinity, true, {}, null, ""]) {
  assert.throws(
    () => finite_float(bad),
    (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
    `finite_float should reject ${String(bad)}`,
  );
}

// sanitizeAsync with pure async transform
const asyncClean = await sanitizeAsync(markUntrusted("<b>hi</b>"), async (raw) => strip_tags(raw));
assert.equal(asyncClean, "hi");

console.log("[Pass A - Runtime] Verified mandatory sanitizer, Secret guard, and 6 hardened validators");

// ---------------------------------------------------------------------------
// 3. Rebuilt WASM smoke tests for E402, E501, and valid sanitize
// ---------------------------------------------------------------------------
const wasmBytes = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
const wasm = await loadRiksuWasm(wasmBytes);

const validSanitizeSrc = await readFile(
  path.join(repoRoot, "tests", "valid", "sanitized_write.rk"),
  "utf8",
);
const validRes = wasm.compileSource(validSanitizeSrc);
assert.equal(validRes.ok, true);
assert.match(validRes.typescript, /sanitize\(raw_comment, strip_tags\)/);

for (const rel of [
  "law4_noop_sanitize.rk",
  "law4_variable_as_sanitizer.rk",
  "law4_impure_sanitizer.rk",
]) {
  const src = await readFile(path.join(repoRoot, "tests", "red_team", rel), "utf8");
  const res = wasm.compileSource(src);
  assert.equal(res.ok, false, `${rel} must fail compilation in WASM`);
  assert.ok(
    res.diagnostics.some((d) => d.code === "E402"),
    `${rel} must emit E402 in WASM`,
  );
}

const secretBypassSrc = await readFile(
  path.join(repoRoot, "tests", "red_team", "law5_secret_sanitize_bypass.rk"),
  "utf8",
);
const secretBypassRes = wasm.compileSource(secretBypassSrc);
assert.equal(secretBypassRes.ok, false);
assert.ok(
  secretBypassRes.diagnostics.some((d) => d.code === "E501"),
  "law5_secret_sanitize_bypass.rk must still emit E501 in WASM",
);

console.log("[Pass A - WASM] Verified rebuilt riksu_wasm.wasm enforces E402 and preserves E501");
