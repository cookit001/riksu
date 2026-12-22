import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { builtinModules } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  RiksuRuntime,
} from "../dist/index.js";
import * as pureBuilder from "../dist/builder/index.js";
import {
  RiksuBuilderError,
  emitExpr,
  emitRk,
  emitType,
  r,
} from "../dist/builder/index.js";
import * as nodeBuilder from "../dist/builder/node.js";
import {
  buildProgram,
  checkProgram,
  resolveRiksuBin,
} from "../dist/builder/node.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const runtimeRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(runtimeRoot, "..");
const tscBin = process.platform === "win32" ? "npx.cmd" : "npx";
const runtimeFsPath = path.join(runtimeRoot, "dist", "index.js");
const builderDtsPath = path.join(runtimeRoot, "dist", "builder", "index.d.ts");
const runtimeImport = JSON.stringify(runtimeFsPath.replace(/\\/g, "/"));
const runtimeFileUrl = JSON.stringify(pathToFileURL(runtimeFsPath).href);
const riksuBin = resolveRiksuBin();

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-builder-test-"));

try {
  // =========================================================================
  // 1. Canonical `.rk` lowering & determinism
  // =========================================================================
  {
    const Invoice = r.opaque("Invoice");
    const RefundDecision = r.schema("RefundDecision", {
      approved: r.bool(),
      reason: r.string({ min: 1, max: 500 }),
      amountCents: r.int({ min: 1, max: 50000 }),
      currency: r.enum("USD", "EUR"),
    });

    const stripe = r.tool("stripe", {
      mcp: "https://mcp.stripe.com",
      functions: {
        get_invoice: r.fn.read(
          { id: r.string({ min: 1, max: 64, pattern: "^inv_[A-Za-z0-9]+$" }) },
          Invoice,
        ),
        record_note: r.fn.write({ id: r.string(), note: r.string() }, r.bool()),
        refund_charge: r.fn.destructive(
          { id: r.string(), amount_cents: r.int({ min: 1, max: 50000 }) },
          r.bool(),
        ),
      },
    });

    const supportAgent = r.agent("SupportAgent", {
      route: [
        r.route.local("llama3.2"),
        r.route.cloud("gemini-2.5-flash"),
        r.route.frontier("claude-sonnet-4-5"),
      ],
      uses: [stripe.get_invoice, stripe.record_note, stripe.refund_charge],
      budget: { maxCost: 0.15, maxSteps: 8 },
      methods: {
        handle_refund: r.method({
          params: {
            invoice_id: r.string(),
            msg: r.untrusted(r.string()),
            api_key: r.secret(r.string()),
          },
          returns: RefundDecision,
          body: (ctx, p) => {
            const inv = ctx.let("inv", ctx.call(stripe.get_invoice, p.invoice_id));
            const decision = ctx.let(
              "decision",
              ctx.prompt(
                ctx.tpl`Evaluate refund for invoice ${inv.field("id")}.\nCustomer message: ${p.msg}`,
                RefundDecision,
              ),
            );
            const cleanReason = ctx.let(
              "clean_reason",
              ctx.sanitize(decision.field("reason"), r.validators.strip_tags),
            );
            ctx.call(stripe.record_note, p.invoice_id, cleanReason);
            ctx.if(decision.field("approved"), (thenCtx) => {
              const safeAmt = thenCtx.let(
                "safe_amount",
                thenCtx.sanitize(decision.field("amountCents"), r.validators.non_negative_int),
              );
              thenCtx.requireHuman(thenCtx.tpl`Approve refund of ${safeAmt} cents for ${p.invoice_id}?`);
              thenCtx.call(stripe.refund_charge, p.invoice_id, safeAmt);
            });
            ctx.return(decision);
          },
        }),
        helper_no_params: r.method({
          body: (ctx) => {
            ctx.log("noop");
          },
        }),
      },
    });

    const program = r.program({
      tools: [stripe],
      schemas: [RefundDecision],
      agents: [supportAgent],
    });

    const rk1 = emitRk(program);
    const rk2 = emitRk(program);
    assert.equal(rk1, rk2, "emitRk must be deterministic");
    assert.equal(rk1.includes("\r"), false, "emitRk must use LF line endings");
    assert.ok(rk1.includes(`@read fn get_invoice(id: string(min: 1, max: 64, pattern: "^inv_[A-Za-z0-9]+$")) -> Invoice`));
    assert.ok(rk1.includes(`currency: enum("USD", "EUR")`));
    assert.ok(rk1.includes(`local("llama3.2"),`));
    assert.ok(rk1.includes(`budget max_cost: 0.15, max_steps: 8`));
    assert.ok(rk1.includes(`fn helper_no_params() {`));

    const checked = checkProgram(program, { name: "support_cascade", riksuBin });
    assert.equal(checked.ok, true, `expected checkProgram ok, got stderr:\n${checked.stderr}`);
    assert.equal(checked.diagnostics.length, 0);

    // Operator emission + sibling method call + if/else
    const opAgent = r.agent("OpAgent", {
      model: "fast",
      uses: [],
      budget: { maxCost: 0.02, maxSteps: 4 },
      methods: {
        double: r.method({
          params: { n: r.int() },
          returns: r.int(),
          body: (ctx, p) => {
            ctx.return(ctx.mul(p.n, 2));
          },
        }),
        compute: r.method({
          params: { a: r.int(), b: r.int() },
          returns: r.int(),
          body: (ctx, p) => {
            ctx.if(
              ctx.and(ctx.gt(p.a, p.b), ctx.not(ctx.eq(p.b, 0))),
              (thenCtx) => {
                const d = thenCtx.let("d", thenCtx.call("double", thenCtx.add(p.a, p.b)));
                thenCtx.return(thenCtx.sub(d, thenCtx.neg(1)));
              },
              (elseCtx) => {
                elseCtx.return(elseCtx.div(p.b, 2));
              },
            );
          },
        }),
      },
    });
    const opCheck = checkProgram(r.program({ agents: [opAgent] }), { name: "op_agent", riksuBin });
    assert.equal(opCheck.ok, true, `op_agent failed:\n${opCheck.stderr}`);

    console.log("[Builder - 1] Verified canonical .rk lowering, determinism & operators");
  }

  // =========================================================================
  // 2. Adjustment 1: Strict TS contextual inference for r.method & r.fn
  // =========================================================================
  {
    const tsFixturePath = path.join(tmpDir, "strict_inference.ts");
    const builderImport = JSON.stringify(builderDtsPath.replace(/\\/g, "/").replace(/\.d\.ts$/, ".js"));
    await writeFile(
      tsFixturePath,
      [
        `import { r, type ExprHandle, type UntrustedValue, type SecretValue, type OpaqueValue } from ${builderImport};`,
        ``,
        `const Invoice = r.opaque("Invoice");`,
        `const Decision = r.schema("Decision", {`,
        `  approved: r.bool(),`,
        `  reason: r.string(),`,
        `  score: r.int(),`,
        `});`,
        ``,
        `const stripe = r.tool("stripe", {`,
        `  mcp: "https://mcp.stripe.com",`,
        `  functions: {`,
        `    get_invoice: r.fn.read({ id: r.string() }, Invoice),`,
        `    record_note: r.fn.write({ id: r.string(), note: r.string() }, r.bool()),`,
        `    void_only: r.fn.write({ id: r.string() }),`,
        `  },`,
        `});`,
        ``,
        `type Exact<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;`,
        `function assertExact<T extends true>(_v: T): void {}`,
        ``,
        `const goodMethod = r.method({`,
        `  params: {`,
        `    id: r.string(),`,
        `    count: r.int(),`,
        `    flag: r.bool(),`,
        `    msg: r.untrusted(r.string()),`,
        `    tok: r.secret(r.string()),`,
        `    doc: Decision,`,
        `    inv: Invoice,`,
        `  },`,
        `  returns: Decision,`,
        `  body: (ctx, p) => {`,
        `    // Zero manual annotations, zero any fallbacks:`,
        `    const _idCheck: Exact<typeof p.id, ExprHandle<string>> = true;`,
        `    const _countCheck: Exact<typeof p.count, ExprHandle<number>> = true;`,
        `    const _flagCheck: Exact<typeof p.flag, ExprHandle<boolean>> = true;`,
        `    const _msgCheck: Exact<typeof p.msg, ExprHandle<UntrustedValue<string>>> = true;`,
        `    const _tokCheck: Exact<typeof p.tok, ExprHandle<SecretValue<string>>> = true;`,
        `    const _invCheck: Exact<typeof p.inv, ExprHandle<OpaqueValue<"Invoice">>> = true;`,
        `    assertExact(_idCheck);`,
        `    assertExact(_countCheck);`,
        `    assertExact(_flagCheck);`,
        `    assertExact(_msgCheck);`,
        `    assertExact(_tokCheck);`,
        `    assertExact(_invCheck);`,
        ``,
        `    const reason = ctx.let("r", p.doc.field("reason"));`,
        `    const _reasonCheck: Exact<typeof reason, ExprHandle<string>> = true;`,
        `    assertExact(_reasonCheck);`,
        ``,
        `    const clean = ctx.let("clean", ctx.sanitize(p.msg, r.validators.strip_tags));`,
        `    const _cleanCheck: Exact<typeof clean, ExprHandle<string>> = true;`,
        `    assertExact(_cleanCheck);`,
        ``,
        `    // @ts-expect-error unknown parameter handle`,
        `    void p.does_not_exist;`,
        `    // @ts-expect-error unknown schema field`,
        `    void p.doc.field("missing");`,
        `    // @ts-expect-error wrong return type (string instead of Decision)`,
        `    ctx.return(clean);`,
        ``,
        `    const callRes = ctx.call(stripe.get_invoice, p.id);`,
        `    const _callCheck: Exact<typeof callRes.field, (name: string) => ExprHandle<UntrustedValue<unknown>>> = true;`,
        `    assertExact(_callCheck);`,
        ``,
        `    ctx.return(p.doc);`,
        `  },`,
        `});`,
        ``,
        `const defaultVoidMethod = r.method({`,
        `  body: (ctx, p) => {`,
        `    // @ts-expect-error default params is empty`,
        `    void p.anything;`,
        `    ctx.return();`,
        `  },`,
        `});`,
        ``,
        `// @ts-expect-error budget is required in r.agent TypeScript signature`,
        `const _missingBudgetAgent = r.agent("NoBudget", {`,
        `  model: "fast",`,
        `  uses: [],`,
        `  methods: { ping: defaultVoidMethod },`,
        `});`,
        ``,
        `export const _ok = r.agent("TypedAgent", {`,
        `  model: "fast",`,
        `  uses: [stripe.get_invoice, stripe.record_note, stripe.void_only],`,
        `  budget: { maxCost: 0.05, maxSteps: 5 },`,
        `  methods: { run: goodMethod, ping: defaultVoidMethod },`,
        `});`,
        ``,
      ].join("\n"),
      "utf8",
    );

    execFileSync(
      tscBin,
      [
        "tsc",
        "--target",
        "ES2022",
        "--module",
        "NodeNext",
        "--moduleResolution",
        "NodeNext",
        "--strict",
        "--noUncheckedIndexedAccess",
        "--skipLibCheck",
        "--noEmit",
        tsFixturePath,
      ],
      { cwd: runtimeRoot, encoding: "utf8", shell: process.platform === "win32" },
    );

    console.log("[Builder - 2] Verified strict TS contextual inference & @ts-expect-error checks");
  }

  // =========================================================================
  // 3. Adjustment 2: buildProgram containment & temp-dir in-memory artifacts
  // =========================================================================
  {
    const Decision = r.schema("Decision", { ok: r.bool() });
    const prog = r.program({
      schemas: [Decision],
      agents: [
        r.agent("ContainmentAgent", {
          model: "fast",
          uses: [],
          budget: { maxCost: 0.05, maxSteps: 4 },
          methods: {
            run: r.method({
              returns: Decision,
              body: (ctx) => {
                ctx.return(ctx.prompt("Return ok=true", Decision));
              },
            }),
          },
        }),
      ],
    });

    // (a) No outDir -> internal temp dir, returns artifacts in memory, omits outDir key & files key
    const memRes = buildProgram(prog, { name: "mem_agent", attest: true, riksuBin });
    assert.equal(memRes.ok, true, `in-memory build failed:\n${memRes.stderr}`);
    assert.equal("outDir" in memRes, false, "outDir must be omitted when using internal temp dir");
    assert.equal("files" in memRes, false, "files must be omitted when using internal temp dir");
    assert.equal(typeof memRes.artifacts.ts, "string");
    assert.ok(memRes.artifacts.ts.includes("export class ContainmentAgent"));
    assert.equal(typeof memRes.artifacts.agentJson, "string");
    assert.ok(JSON.parse(memRes.artifacts.agentJson).agents.length === 1);
    assert.equal(typeof memRes.artifacts.attestJson, "string");
    assert.equal(JSON.parse(memRes.artifacts.attestJson).proofs.agents.length, 1);

    // (b) Caller-supplied outDir outside workspace WITHOUT allowOutsideWorkspace -> E014, dir NOT created
    const outsideDir = path.join(tmpDir, "must_not_be_created");
    const blockedRes = buildProgram(prog, {
      name: "blocked_agent",
      outDir: outsideDir,
      attest: true,
      cwd: repoRoot,
      riksuBin,
    });
    assert.equal(blockedRes.ok, false, "outside outDir without allowOutsideWorkspace must fail");
    assert.ok(
      blockedRes.diagnostics.some((d) => d.code === "E014") || blockedRes.stderr.includes("E014"),
      `expected E014, got stderr:\n${blockedRes.stderr}`,
    );
    assert.equal(existsSync(outsideDir), false, "rejected outDir must not be created on disk");

    // (c) Caller-supplied outDir outside workspace WITH allowOutsideWorkspace: true -> succeeds
    const allowedOutsideDir = path.join(tmpDir, "allowed_outside");
    const allowedRes = buildProgram(prog, {
      name: "allowed_agent",
      outDir: allowedOutsideDir,
      allowOutsideWorkspace: true,
      attest: true,
      cwd: repoRoot,
      riksuBin,
    });
    assert.equal(allowedRes.ok, true, `allowed outside build failed:\n${allowedRes.stderr}`);
    assert.equal(allowedRes.outDir, allowedOutsideDir);
    assert.ok(existsSync(path.join(allowedOutsideDir, "allowed_agent.ts")));
    assert.ok(existsSync(path.join(allowedOutsideDir, "agent.json")));
    assert.ok(existsSync(path.join(allowedOutsideDir, "allowed_agent.attest.json")));

    // (d) Caller-supplied outDir INSIDE workspace WITHOUT allowOutsideWorkspace + attest: true -> passes `riksu verify`
    const inWorkspaceRelDir = path.join("out", `builder-verify-${process.pid}-${Date.now()}`);
    const inWorkspaceAbsDir = path.join(repoRoot, inWorkspaceRelDir);
    try {
      const wsRes = buildProgram(prog, {
        name: "ws_agent",
        outDir: inWorkspaceRelDir,
        attest: true,
        cwd: repoRoot,
        riksuBin,
      });
      assert.equal(wsRes.ok, true, `in-workspace build failed:\n${wsRes.stderr}`);
      const attestPath = path.join(inWorkspaceAbsDir, "ws_agent.attest.json");
      const verify = spawnSync(riksuBin, ["verify", attestPath], {
        cwd: repoRoot,
        encoding: "utf8",
      });
      assert.equal(verify.status, 0, `riksu verify failed:\n${verify.stderr}`);
      assert.ok(verify.stdout.includes("VERIFIED:"));
    } finally {
      rmSync(inWorkspaceAbsDir, { recursive: true, force: true });
    }

    console.log("[Builder - 3] Verified buildProgram containment (E014), temp artifacts & attestation verify");
  }

  // =========================================================================
  // 4. Adjustment 3: ctx.call single-use & block-scope safety
  // =========================================================================
  {
    const tool = r.tool("svc", {
      mcp: "https://mcp.svc.example.com",
      functions: {
        step_a: r.fn.read({ x: r.string() }, r.string()),
        step_b: r.fn.read({ y: r.string() }, r.string()),
        step_c: r.fn.read({ z: r.string() }, r.string()),
        write_it: r.fn.write({ v: r.string() }, r.bool()),
        nuke: r.fn.destructive({ id: r.string() }, r.bool()),
      },
    });

    // Valid cases: standalone inside ctx.if, ctx.let(..., ctx.call(...)), nested ctx.call(a, ctx.call(b)), multi-arg
    const validCallAgent = r.agent("CallOkAgent", {
      model: "fast",
      uses: [tool.step_a, tool.step_b, tool.step_c, tool.write_it, tool.nuke],
      budget: { maxCost: 0.1, maxSteps: 10 },
      methods: {
        run: r.method({
          params: { id: r.string(), flag: r.bool() },
          returns: r.bool(),
          body: (ctx, p) => {
            // Standalone inside ctx.if
            ctx.if(p.flag, (thenCtx) => {
              thenCtx.requireHuman("ok?");
              thenCtx.call(tool.nuke, p.id);
            });
            // ctx.let(..., ctx.call(...)) + .field() on CallExpr
            const a = ctx.let("a", ctx.call(tool.step_a, p.id));
            void a;
            // Nested ctx.call(a, ctx.call(b))
            ctx.let("nested", ctx.call(tool.step_a, ctx.call(tool.step_b, p.id)));
            // Multi-arg ordered calls
            ctx.let(
              "multi",
              ctx.call(tool.step_a, ctx.tpl`${ctx.call(tool.step_b, p.id)}:${ctx.call(tool.step_c, p.id)}`),
            );
            ctx.return(true);
          },
        }),
      },
    });
    const callOkRk = emitRk(r.program({ tools: [tool], agents: [validCallAgent] }));
    assert.ok(callOkRk.includes("let nested = svc.step_a(svc.step_b(id))"));
    assert.ok(callOkRk.includes(`let multi = svc.step_a("{svc.step_b(id)}:{svc.step_c(id)}")`));
    assert.equal(callOkRk.split("svc.nuke(").length - 1, 1, "destructive call must emit exactly once");

    // Helper for expecting RiksuBuilderError
    const expectBuilderError = (label, code, fn) => {
      assert.throws(
        fn,
        (err) => err instanceof RiksuBuilderError && err.code === code,
        `${label} must throw RiksuBuilderError(${code})`,
      );
    };

    // (a) Duplicate consumption via two ctx.let calls (prevents accidental duplicate @destructive!)
    expectBuilderError("duplicate consume across statements", "CALL_ALREADY_CONSUMED", () => {
      r.method({
        params: { id: r.string() },
        body: (ctx, p) => {
          const c = ctx.call(tool.nuke, p.id);
          ctx.let("first", c);
          ctx.let("second", c);
        },
      });
    });

    // (b) Duplicate consumption inside same expression
    expectBuilderError("duplicate consume in same expr", "CALL_ALREADY_CONSUMED", () => {
      r.method({
        params: { id: r.string() },
        body: (ctx, p) => {
          const c = ctx.call(tool.step_a, p.id);
          ctx.let("dup", ctx.tpl`${c}-${c}`);
        },
      });
    });

    // (c) Duplicate consumption via derived expression
    expectBuilderError("duplicate consume via derived expr", "CALL_ALREADY_CONSUMED", () => {
      r.method({
        params: { id: r.string() },
        body: (ctx, p) => {
          const c = ctx.call(tool.step_a, p.id);
          const s = ctx.sanitize(c, r.validators.strip_tags);
          ctx.let("x", c);
          ctx.let("y", s);
        },
      });
    });

    // (d) Consumed after another statement was emitted after it
    expectBuilderError("consumed after log statement", "CALL_CONSUMED_OUT_OF_ORDER", () => {
      r.method({
        params: { id: r.string() },
        body: (ctx, p) => {
          const c = ctx.call(tool.step_a, p.id);
          ctx.log("intervening");
          ctx.let("x", c);
        },
      });
    });

    // (e) Consumed after another unconsumed call
    expectBuilderError("consumed after unconsumed call", "CALL_CONSUMED_OUT_OF_ORDER", () => {
      r.method({
        params: { id: r.string() },
        body: (ctx, p) => {
          const c1 = ctx.call(tool.step_a, p.id);
          ctx.call(tool.step_b, p.id);
          ctx.let("x", c1);
        },
      });
    });

    // (f) Reversed-order multi-call consumption
    expectBuilderError("reversed order consumption", "CALL_CONSUMED_OUT_OF_ORDER", () => {
      r.method({
        params: { id: r.string() },
        body: (ctx, p) => {
          const c1 = ctx.call(tool.step_a, p.id);
          const c2 = ctx.call(tool.step_b, p.id);
          ctx.let("x", ctx.tpl`${c2}-${c1}`);
        },
      });
    });

    // (g) Cross-block consumption: outer -> inner
    expectBuilderError("cross-block outer->inner", "CALL_CROSS_BLOCK_CONSUME", () => {
      r.method({
        params: { id: r.string(), flag: r.bool() },
        body: (ctx, p) => {
          const c = ctx.call(tool.step_a, p.id);
          ctx.if(p.flag, (thenCtx) => {
            thenCtx.let("x", c);
          });
        },
      });
    });

    // (h) Cross-block consumption: inner -> outer
    expectBuilderError("cross-block inner->outer", "CALL_CROSS_BLOCK_CONSUME", () => {
      r.method({
        params: { id: r.string(), flag: r.bool() },
        body: (ctx, p) => {
          let leaked;
          ctx.if(p.flag, (thenCtx) => {
            leaked = thenCtx.call(tool.step_a, p.id);
          });
          ctx.let("x", leaked);
        },
      });
    });

    // (i) Inactive outer ctx inside ctx.if callback
    expectBuilderError("inactive outer ctx", "INACTIVE_BLOCK_CONTEXT", () => {
      r.method({
        params: { flag: r.bool() },
        body: (ctx, p) => {
          ctx.if(p.flag, () => {
            ctx.log("wrong ctx");
          });
        },
      });
    });

    // (j) Closed ctx after method returns
    expectBuilderError("closed ctx after return", "INACTIVE_BLOCK_CONTEXT", () => {
      let savedCtx;
      r.method({
        body: (ctx) => {
          savedCtx = ctx;
        },
      });
      savedCtx.log("too late");
    });

    console.log("[Builder - 4] Verified ctx.call single-use & block-scope safety");
  }

  // =========================================================================
  // 5. Adjustment 4: Prompt trailing-quote edge cases & untyped missing-budget E201
  // =========================================================================
  {
    const quoteCases = [
      'Say hello "',
      'Ends with two quotes ""',
      'Ends with three quotes """',
      'Middle """ triple """ quotes',
      'Trailing backslash \\',
      'Trailing quote and backslash \\"',
      'Literal {braces} and trailing "',
      'Already escaped \\" quote "',
    ];

    const methods = {};
    quoteCases.forEach((promptText, idx) => {
      methods[`q_${idx}`] = r.method({
        returns: r.string(),
        body: (ctx) => {
          ctx.return(ctx.prompt(promptText));
        },
      });
    });
    methods.interp_quote = r.method({
      params: { msg: r.string() },
      returns: r.string(),
      body: (ctx, p) => {
        ctx.return(ctx.prompt(ctx.tpl`User said "${p.msg}"`));
      },
    });

    const quoteProg = r.program({
      agents: [
        r.agent("QuoteEdgeAgent", {
          model: "fast",
          uses: [],
          budget: { maxCost: 0.05, maxSteps: 10 },
          methods,
        }),
      ],
    });
    const quoteRk = emitRk(quoteProg);
    // Ensure no unescaped `""""` exists (an escaped `\"` immediately before closing `"""` is valid `.rk`).
    assert.equal(
      /(?<!\\)(?:\\\\)*""""/.test(quoteRk),
      false,
      `prompt output must never contain unescaped """":\n${quoteRk}`,
    );

    const quoteCheck = checkProgram(quoteProg, { name: "quote_edge", riksuBin });
    assert.equal(quoteCheck.ok, true, `quote_edge failed:\n${quoteCheck.stderr}`);
    const quoteBuild = buildProgram(quoteProg, { name: "quote_edge", riksuBin });
    assert.equal(quoteBuild.ok, true, `quote_edge build failed:\n${quoteBuild.stderr}`);

    // Missing budget in untyped JS -> Rust Law 2 E201
    const noBudgetProg = r.program({
      agents: [
        r.agent("MissingBudget", {
          model: "fast",
          uses: [],
          methods: {
            run: r.method({
              returns: r.bool(),
              body: (ctx) => {
                ctx.return(true);
              },
            }),
          },
        }),
      ],
    });
    const noBudgetCheck = checkProgram(noBudgetProg, { name: "missing_budget", riksuBin });
    assert.equal(noBudgetCheck.ok, false);
    assert.ok(noBudgetCheck.diagnostics.some((d) => d.code === "E201"), `expected E201:\n${noBudgetCheck.stderr}`);

    console.log("[Builder - 5] Verified prompt trailing-quote escaping & untyped missing-budget E201");
  }

  // =========================================================================
  // 6. All 5 Compile-Time Laws verified via real checkProgram
  // =========================================================================
  {
    const tools = r.tool("bank", {
      mcp: "https://mcp.bank.example.com",
      functions: {
        read_acct: r.fn.read({ id: r.string() }, r.string()),
        write_note: r.fn.write({ id: r.string(), note: r.string() }, r.bool()),
        delete_acct: r.fn.destructive({ id: r.string() }, r.bool()),
      },
    });

    const expectLaw = (label, expectedCode, program) => {
      const res = checkProgram(program, { name: label, riksuBin });
      assert.equal(res.ok, false, `${label} should fail with ${expectedCode}`);
      assert.ok(
        res.diagnostics.some((d) => d.code === expectedCode),
        `${label}: expected ${expectedCode}, got:\n${res.stderr}`,
      );
    };

    // E101: Unlisted tool
    expectLaw(
      "law1_unlisted",
      "E101",
      r.program({
        tools: [tools],
        agents: [
          r.agent("L1", {
            model: "fast",
            uses: [],
            budget: { maxCost: 0.05, maxSteps: 4 },
            methods: {
              run: r.method({
                params: { id: r.string() },
                body: (ctx, p) => {
                  ctx.call(tools.read_acct, p.id);
                },
              }),
            },
          }),
        ],
      }),
    );

    // E202: Zero budget
    expectLaw(
      "law2_zero",
      "E202",
      r.program({
        agents: [
          r.agent("L2", {
            model: "fast",
            uses: [],
            budget: { maxCost: 0, maxSteps: 0 },
            methods: {
              run: r.method({
                body: (ctx) => {
                  ctx.return();
                },
              }),
            },
          }),
        ],
      }),
    );

    // E301: Ungated destructive
    expectLaw(
      "law3_ungated",
      "E301",
      r.program({
        tools: [tools],
        agents: [
          r.agent("L3", {
            model: "fast",
            uses: [tools.delete_acct],
            budget: { maxCost: 0.05, maxSteps: 4 },
            methods: {
              run: r.method({
                params: { id: r.string() },
                body: (ctx, p) => {
                  ctx.call(tools.delete_acct, p.id);
                },
              }),
            },
          }),
        ],
      }),
    );

    // E401: Untrusted arg to @write sink
    expectLaw(
      "law4_untrusted",
      "E401",
      r.program({
        tools: [tools],
        agents: [
          r.agent("L4a", {
            model: "fast",
            uses: [tools.write_note],
            budget: { maxCost: 0.05, maxSteps: 4 },
            methods: {
              run: r.method({
                params: { id: r.string(), note: r.untrusted(r.string()) },
                body: (ctx, p) => {
                  ctx.call(tools.write_note, p.id, p.note);
                },
              }),
            },
          }),
        ],
      }),
    );

    // E403: LLM taint laundering
    expectLaw(
      "law4_llm_launder",
      "E403",
      r.program({
        tools: [tools],
        agents: [
          r.agent("L4b", {
            model: "fast",
            uses: [tools.write_note],
            budget: { maxCost: 0.05, maxSteps: 4 },
            methods: {
              run: r.method({
                params: { id: r.string(), raw: r.untrusted(r.string()) },
                body: (ctx, p) => {
                  const summary = ctx.let("summary", ctx.prompt(ctx.tpl`Summarize: ${p.raw}`));
                  ctx.call(tools.write_note, p.id, summary);
                },
              }),
            },
          }),
        ],
      }),
    );

    // E501-E504: Secret containment
    expectLaw(
      "law5_prompt",
      "E501",
      r.program({
        agents: [
          r.agent("L5a", {
            model: "fast",
            uses: [],
            budget: { maxCost: 0.05, maxSteps: 4 },
            methods: {
              run: r.method({
                params: { s: r.secret(r.string()) },
                returns: r.string(),
                body: (ctx, p) => {
                  ctx.return(ctx.prompt(ctx.tpl`leak ${p.s}`));
                },
              }),
            },
          }),
        ],
      }),
    );
    expectLaw(
      "law5_log",
      "E502",
      r.program({
        agents: [
          r.agent("L5b", {
            model: "fast",
            uses: [],
            budget: { maxCost: 0.05, maxSteps: 4 },
            methods: {
              run: r.method({
                params: { s: r.secret(r.string()) },
                body: (ctx, p) => {
                  ctx.log(p.s);
                },
              }),
            },
          }),
        ],
      }),
    );
    expectLaw(
      "law5_return",
      "E503",
      r.program({
        agents: [
          r.agent("L5c", {
            model: "fast",
            uses: [],
            budget: { maxCost: 0.05, maxSteps: 4 },
            methods: {
              run: r.method({
                params: { s: r.secret(r.string()) },
                returns: r.string(),
                body: (ctx, p) => {
                  ctx.return(p.s);
                },
              }),
            },
          }),
        ],
      }),
    );
    expectLaw(
      "law5_tool",
      "E504",
      r.program({
        tools: [tools],
        agents: [
          r.agent("L5d", {
            model: "fast",
            uses: [tools.write_note],
            budget: { maxCost: 0.05, maxSteps: 4 },
            methods: {
              run: r.method({
                params: { id: r.string(), s: r.secret(r.string()) },
                body: (ctx, p) => {
                  ctx.call(tools.write_note, p.id, p.s);
                },
              }),
            },
          }),
        ],
      }),
    );

    console.log("[Builder - 6] Verified all 5 Compile-Time Laws (E101, E202, E301, E401, E403, E501-E504)");
  }

  // =========================================================================
  // 7. End-to-end buildProgram -> tsc --strict -> RiksuRuntime mock execution
  // =========================================================================
  {
    const Summary = r.schema("Summary", {
      note: r.string({ min: 1, max: 200 }),
      approved: r.bool(),
    });
    const crm = r.tool("crm", {
      mcp: "https://mcp.crm.example.com",
      functions: {
        update_note: r.fn.write({ id: r.string(), note: r.string() }, r.bool()),
      },
    });
    const e2eProg = r.program({
      tools: [crm],
      schemas: [Summary],
      agents: [
        r.agent("BuilderE2EAgent", {
          model: "fast",
          uses: [crm.update_note],
          budget: { maxCost: 0.05, maxSteps: 6 },
          methods: {
            triage: r.method({
              params: { ticket_id: r.string(), msg: r.untrusted(r.string()) },
              returns: Summary,
              body: (ctx, p) => {
                const s = ctx.let(
                  "s",
                  ctx.prompt(ctx.tpl`Summarize ticket ${p.ticket_id}: ${p.msg}`, Summary),
                );
                const clean = ctx.let("clean", ctx.sanitize(s.field("note"), r.validators.strip_tags));
                ctx.call(crm.update_note, p.ticket_id, clean);
                ctx.return(s);
              },
            }),
          },
        }),
      ],
    });

    const built = buildProgram(e2eProg, { name: "builder_e2e", riksuBin });
    assert.equal(built.ok, true, `builder_e2e failed:\n${built.stderr}`);
    const e2eDir = path.join(tmpDir, "e2e_exec");
    mkdirSync(e2eDir, { recursive: true });
    const tsFile = path.join(e2eDir, "builder_e2e.ts");
    await writeFile(path.join(e2eDir, "package.json"), '{"type":"module"}\n', "utf8");
    await writeFile(
      tsFile,
      built.artifacts.ts.replace(/from "riksu\/runtime";/g, `from ${runtimeImport};`),
      "utf8",
    );

    execFileSync(
      tscBin,
      [
        "tsc",
        "--target",
        "ES2022",
        "--module",
        "NodeNext",
        "--moduleResolution",
        "NodeNext",
        "--strict",
        "--skipLibCheck",
        tsFile,
      ],
      { cwd: runtimeRoot, encoding: "utf8", shell: process.platform === "win32" },
    );

    const jsFile = path.join(e2eDir, "builder_e2e.js");
    const jsRaw = await readFile(jsFile, "utf8");
    await writeFile(
      jsFile,
      jsRaw.replace(
        new RegExp(`from ${runtimeImport.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")};`, "g"),
        `from ${runtimeFileUrl};`,
      ),
      "utf8",
    );
    const mod = await import(pathToFileURL(jsFile).href);
    const rt = new RiksuRuntime({ mockMode: true });
    const agent = new mod.BuilderE2EAgent(rt);
    const result = await agent.triage("T-1", "raw user text");
    assert.equal(typeof result, "object");
    assert.equal(typeof result.note, "string");
    assert.equal(typeof result.approved, "boolean");

    console.log("[Builder - 7] Verified E2E buildProgram -> tsc --strict -> RiksuRuntime execution");
  }

  // =========================================================================
  // 8. Guard: zero `: any`, `as any`, `<any>` in runtime/src/builder/*.ts
  // =========================================================================
  {
    const builderSrcDir = path.join(runtimeRoot, "src", "builder");
    const files = readdirSync(builderSrcDir).filter((f) => f.endsWith(".ts"));
    assert.ok(files.length >= 7);
    const anyRe = /(:\s*any\b|\bas\s+any\b|<any>)/;
    for (const file of files) {
      const src = await readFile(path.join(builderSrcDir, file), "utf8");
      assert.equal(anyRe.test(src), false, `Found forbidden \`any\` in src/builder/${file}`);
    }
    console.log("[Builder - 8] Verified zero `any` in runtime/src/builder/*.ts");
  }

  // =========================================================================
  // 9. Zero-I/O static import graph check for `riksu/builder` vs `riksu/builder/node`
  // =========================================================================
  {
    const builtinSet = new Set(builtinModules.map((m) => (m.startsWith("node:") ? m.slice(5) : m)));
    const importRe = /(?:^|[\s;])(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/gm;

    const walkGraph = async (entryFile) => {
      const visited = new Set();
      const queue = [path.resolve(entryFile)];
      const specifiers = [];
      while (queue.length > 0) {
        const current = queue.shift();
        if (!current || visited.has(current)) {
          continue;
        }
        visited.add(current);
        const content = await readFile(current, "utf8");
        importRe.lastIndex = 0;
        let match;
        while ((match = importRe.exec(content)) !== null) {
          const spec = match[1] ?? match[2];
          if (!spec) {
            continue;
          }
          specifiers.push({ from: current, spec });
          if (spec.startsWith("node:")) {
            assert.fail(`Pure builder graph must not import Node module "${spec}" (from ${current})`);
          }
          const bare = spec.startsWith(".") ? null : spec;
          if (bare !== null) {
            const top = bare.startsWith("@") ? bare.split("/").slice(0, 2).join("/") : bare.split("/")[0];
            if (builtinSet.has(bare) || (top && builtinSet.has(top))) {
              assert.fail(`Pure builder graph must not import Node built-in "${spec}" (from ${current})`);
            }
            assert.fail(`Pure builder graph must not import external package "${spec}" (from ${current})`);
          }
          let resolved = path.resolve(path.dirname(current), spec);
          if (current.endsWith(".d.ts") && resolved.endsWith(".js")) {
            resolved = resolved.slice(0, -3) + ".d.ts";
          }
          assert.equal(
            path.basename(resolved) === "compiler.js" ||
              path.basename(resolved) === "compiler.d.ts" ||
              path.basename(resolved) === "node.js" ||
              path.basename(resolved) === "node.d.ts",
            false,
            `Pure builder graph must not reach "${resolved}" (from ${current})`,
          );
          if (existsSync(resolved)) {
            queue.push(resolved);
          }
        }
      }
      return { visited, specifiers };
    };

    const jsGraph = await walkGraph(path.join(runtimeRoot, "dist", "builder", "index.js"));
    const dtsGraph = await walkGraph(path.join(runtimeRoot, "dist", "builder", "index.d.ts"));
    assert.ok(jsGraph.visited.size >= 5, "Expected builder index.js graph to walk multiple modules");
    assert.ok(dtsGraph.visited.size >= 5, "Expected builder index.d.ts graph to walk multiple modules");

    // Verify API split between pure builder and node builder
    for (const nodeOnly of ["buildProgram", "checkProgram", "resolveRiksuBin", "parseCompilerDiagnostics"]) {
      assert.equal(nodeOnly in pureBuilder, false, `pure builder must NOT export ${nodeOnly}`);
      assert.equal(typeof nodeBuilder[nodeOnly], "function", `node builder MUST export ${nodeOnly}`);
    }

    // Verify RiksuBuilderError is standalone
    const sampleErr = new RiksuBuilderError("INVALID_IDENTIFIER", "bad name");
    assert.ok(sampleErr instanceof Error);
    assert.equal(sampleErr.code, "INVALID_IDENTIFIER");

    console.log("[Builder - 9] Verified pure zero-I/O import graph for riksu/builder & split riksu/builder/node");
  }

  // =========================================================================
  // 10. Staged `examples/ts-builder/support-agent.ts` typecheck, check & build
  // =========================================================================
  {
    execFileSync(process.execPath, [path.join(repoRoot, "scripts", "stage-npm.mjs")], {
      cwd: repoRoot,
      encoding: "utf8",
    });

    const stagedDir = path.join(tmpDir, "staged_example");
    const fakePkgDir = path.join(stagedDir, "node_modules", "riksu");
    mkdirSync(fakePkgDir, { recursive: true });
    cpSync(path.join(repoRoot, "packages", "riksu", "package.json"), path.join(fakePkgDir, "package.json"));
    cpSync(path.join(repoRoot, "packages", "riksu", "runtime"), path.join(fakePkgDir, "runtime"), {
      recursive: true,
    });

    const exampleSrc = path.join(repoRoot, "examples", "ts-builder", "support-agent.ts");
    const exampleCopy = path.join(stagedDir, "support-agent.ts");
    await writeFile(path.join(stagedDir, "package.json"), '{"type":"module"}\n', "utf8");
    await writeFile(exampleCopy, await readFile(exampleSrc, "utf8"), "utf8");

    const tsconfigPath = path.join(stagedDir, "tsconfig.json");
    await writeFile(
      tsconfigPath,
      JSON.stringify(
        {
          compilerOptions: {
            target: "ES2022",
            module: "NodeNext",
            moduleResolution: "NodeNext",
            strict: true,
            noUncheckedIndexedAccess: true,
            skipLibCheck: true,
            outDir: "./dist",
          },
          files: ["./support-agent.ts"],
        },
        null,
        2,
      ),
      "utf8",
    );

    execFileSync(tscBin, ["tsc", "-p", tsconfigPath], {
      cwd: runtimeRoot,
      encoding: "utf8",
      shell: process.platform === "win32",
    });

    const mod = await import(pathToFileURL(path.join(stagedDir, "dist", "support-agent.js")).href);
    assert.equal(mod.rk, emitRk(mod.program), "example rk export must match emitRk(program)");

    const checkRes = checkProgram(mod.program, { name: "support_agent_example", riksuBin });
    assert.equal(checkRes.ok, true, `example checkProgram failed:\n${checkRes.stderr}`);
    assert.equal(checkRes.diagnostics.length, 0);

    const buildRes = buildProgram(mod.program, { name: "support_agent_example", riksuBin });
    assert.equal(buildRes.ok, true, `example buildProgram failed:\n${buildRes.stderr}`);
    assert.equal(buildRes.diagnostics.length, 0);
    assert.ok(buildRes.artifacts.ts?.includes("export class SupportAgent"));
    assert.ok(buildRes.artifacts.agentJson?.includes("SupportAgent"));

    console.log("[Builder - 10] Verified examples/ts-builder/support-agent.ts against staged riksu exports");
  }

  // =========================================================================
  // 11. Red-team regressions: forged IR, prototype keys, null-proto & deepFreeze
  // =========================================================================
  {
    const expectBuilderErr = (label, expectedCode, fn) => {
      assert.throws(
        fn,
        (err) => err instanceof RiksuBuilderError && err.code === expectedCode,
        `${label} must throw RiksuBuilderError(${expectedCode})`,
      );
    };

    const dummyMethod = r.method({
      returns: r.bool(),
      body: (ctx) => {
        ctx.return(true);
      },
    });

    // High #2: Forged `uses` entries rejected in both r.agent() and emitRk()
    const forgedUsesEntries = [
      { kind: "fake_ref", tool: "stripe", name: "get_invoice" },
      { kind: "tool_fn_ref", tool: "stripe] }\nagent Evil { uses [", name: "x" },
      { kind: "tool_fn_ref", tool: "stripe", name: "get_invoice] }\nfn evil() {" },
      { kind: "tool_fn_ref", tool: "__proto__", name: "get_invoice" },
      { kind: "tool_fn_ref", tool: "stripe", name: "constructor" },
      null,
      "stripe.get_invoice",
    ];
    for (const [idx, badUse] of forgedUsesEntries.entries()) {
      const expectedCode = badUse && badUse.kind === "tool_fn_ref" ? "INVALID_IDENTIFIER" : "INVALID_ARGUMENT";
      expectBuilderErr(`r.agent forged uses[${idx}]`, expectedCode, () => {
        r.agent("SafeAgent", {
          model: "fast",
          uses: [badUse],
          budget: { maxCost: 0.1, maxSteps: 2 },
          methods: { run: dummyMethod },
        });
      });

      const forgedProg = {
        kind: "program",
        tools: [],
        schemas: [],
        agents: [
          {
            kind: "agent",
            name: "SafeAgent",
            model: "fast",
            uses: [badUse],
            budget: { maxCost: 0.1, maxSteps: 2 },
            methods: [{ name: "run", decl: dummyMethod }],
          },
        ],
      };
      expectBuilderErr(`emitRk forged uses[${idx}]`, expectedCode, () => emitRk(forgedProg));
    }

    // High #3: Forged TypeNode.name rejected in emitType(), emitRk(), and r.* constructors
    const forgedTypes = [
      { kind: "opaque", name: "Inv\n}\nagent Evil { uses [] }" },
      { kind: "schema", name: "Doc { x: string }\nagent Evil { uses [] }" },
      { kind: "opaque", name: "__proto__" },
      { kind: "schema", name: "prototype" },
      { kind: "list", inner: { kind: "opaque", name: "Bad<Type>" } },
      { kind: "untrusted", inner: { kind: "schema", name: "Bad Type" } },
      { kind: "secret", inner: { kind: "opaque", name: "constructor" } },
    ];
    for (const [idx, badType] of forgedTypes.entries()) {
      expectBuilderErr(`emitType forged[${idx}]`, "INVALID_IDENTIFIER", () => emitType(badType));
      expectBuilderErr(`r.untrusted forged[${idx}]`, "INVALID_IDENTIFIER", () => r.untrusted(badType));
      expectBuilderErr(`r.secret forged[${idx}]`, "INVALID_IDENTIFIER", () => r.secret(badType));
      expectBuilderErr(`r.list forged[${idx}]`, "INVALID_IDENTIFIER", () => r.list(badType));
      expectBuilderErr(`r.schema forged[${idx}]`, "INVALID_IDENTIFIER", () =>
        r.schema("Wrap", { f: badType }),
      );
      expectBuilderErr(`r.method returns forged[${idx}]`, "INVALID_IDENTIFIER", () =>
        r.method({ returns: badType, body: () => {} }),
      );
      expectBuilderErr(`emitRk forged schema field[${idx}]`, "INVALID_IDENTIFIER", () =>
        emitRk({
          kind: "program",
          tools: [],
          schemas: [{ kind: "schema", name: "Wrap", fields: [{ name: "f", type: badType }] }],
          agents: [],
        }),
      );
    }

    // Medium #3: __proto__, constructor, prototype rejected by assertValidIdentifier everywhere
    for (const badId of ["__proto__", "constructor", "prototype"]) {
      expectBuilderErr(`r.opaque(${badId})`, "INVALID_IDENTIFIER", () => r.opaque(badId));
      expectBuilderErr(`r.schema(${badId})`, "INVALID_IDENTIFIER", () =>
        r.schema(badId, { ok: r.bool() }),
      );
      expectBuilderErr(`r.schema field(${badId})`, "INVALID_IDENTIFIER", () =>
        r.schema("Ok", { [badId]: r.bool() }),
      );
      expectBuilderErr(`r.tool(${badId})`, "INVALID_IDENTIFIER", () =>
        r.tool(badId, { mcp: "https://mcp.example.com", functions: { ping: r.fn.read({}) } }),
      );
      expectBuilderErr(`r.tool fn(${badId})`, "INVALID_IDENTIFIER", () =>
        r.tool("svc", { mcp: "https://mcp.example.com", functions: { [badId]: r.fn.read({}) } }),
      );
      expectBuilderErr(`r.agent(${badId})`, "INVALID_IDENTIFIER", () =>
        r.agent(badId, { model: "fast", uses: [], budget: { maxCost: 0.1, maxSteps: 1 }, methods: { run: dummyMethod } }),
      );
      expectBuilderErr(`r.method param(${badId})`, "INVALID_IDENTIFIER", () =>
        r.method({ params: { [badId]: r.string() }, body: () => {} }),
      );
      expectBuilderErr(`ctx.let(${badId})`, "INVALID_IDENTIFIER", () =>
        r.method({
          body: (ctx) => {
            ctx.let(badId, "val");
          },
        }),
      );
      expectBuilderErr(`expr.field(${badId})`, "INVALID_IDENTIFIER", () =>
        r.method({
          params: { doc: r.opaque("Doc") },
          body: (_ctx, p) => {
            p.doc.field(badId);
          },
        }),
      );
    }

    // Medium #4: toolHandle and paramHandlesObj have null prototype
    const toolHandle = r.tool("null_proto_tool", {
      mcp: "https://mcp.example.com",
      functions: { ping: r.fn.read({ id: r.string() }, r.bool()) },
    });
    assert.equal(Object.getPrototypeOf(toolHandle), null, "toolHandle must have null prototype");
    let capturedParamsProto = undefined;
    const frozenMethod = r.method({
      params: { id: r.string() },
      returns: r.bool(),
      body: (ctx, p) => {
        capturedParamsProto = Object.getPrototypeOf(p);
        assert.equal(Object.isFrozen(p.id.node), true, "ExprHandle.node must be frozen");
        assert.throws(() => {
          p.id.node.name = "injected";
        }, TypeError);
        ctx.let("x", ctx.call(toolHandle.ping, p.id));
        ctx.return(true);
      },
    });
    assert.equal(capturedParamsProto, null, "paramHandlesObj must have null prototype");

    // Low #3: Post-construction mutation of IR fails closed with TypeError
    assert.throws(() => {
      frozenMethod.body.stmts.push({ kind: "return" });
    }, TypeError);
    assert.throws(() => {
      frozenMethod.body.stmts[0].name = "hacked";
    }, TypeError);

    const frozenAgent = r.agent("FrozenAgent", {
      model: "fast",
      uses: [toolHandle.ping],
      budget: { maxCost: 0.1, maxSteps: 2 },
      methods: { run: frozenMethod },
    });
    assert.throws(() => {
      frozenAgent.uses.push(toolHandle.ping);
    }, TypeError);
    assert.throws(() => {
      frozenAgent.uses[0].tool = "evil";
    }, TypeError);
    assert.throws(() => {
      frozenAgent.methods[0].decl.body.stmts[0].value.callee.field = "nuke";
    }, TypeError);

    const frozenProg = r.program({ tools: [toolHandle], agents: [frozenAgent] });
    assert.throws(() => {
      frozenProg.tools[0].name = "evil";
    }, TypeError);

    console.log("[Builder - 11] Verified forged IR rejection, proto bans, null-proto handles & deepFreeze");
  }

  // =========================================================================
  // 12. F8 & F10: Emitter cycle/shape guards & CLI input validation
  // =========================================================================
  {
    const expectBuilderErrCode = (label, fn) => {
      assert.throws(
        fn,
        (err) => err instanceof RiksuBuilderError,
        `${label} must throw RiksuBuilderError (not RangeError/TypeError)`,
      );
    };

    // F8: Circular TypeNode, ExprNode, BlockNode/StmtNode
    const circType = { kind: "list" };
    circType.inner = circType;
    expectBuilderErrCode("circular TypeNode", () => emitType(circType));

    const circExpr = { kind: "unary", op: "!" };
    circExpr.expr = circExpr;
    expectBuilderErrCode("circular ExprNode", () => emitExpr(circExpr));

    const circBlock = { stmts: [] };
    const circIf = { kind: "if", condition: { kind: "bool", value: true }, thenBranch: circBlock };
    circBlock.stmts.push(circIf);
    const circProg = {
      tools: [],
      schemas: [],
      agents: [
        {
          name: "CircAgent",
          uses: [],
          budget: { maxCost: 0.1, maxSteps: 1 },
          methods: [{ name: "run", decl: { params: [], body: circBlock } }],
        },
      ],
    };
    expectBuilderErrCode("circular BlockNode/StmtNode", () => emitRk(circProg));

    // F8: Malformed / null / non-object / non-array / unknown-kind IR
    for (const [label, fn] of [
      ["emitRk(null)", () => emitRk(null)],
      ["emitRk(array)", () => emitRk([])],
      ["emitRk(bad tools)", () => emitRk({ tools: "nope", schemas: [], agents: [] })],
      ["emitRk(bad schemas)", () => emitRk({ tools: [], schemas: null, agents: [] })],
      ["emitRk(bad agents)", () => emitRk({ tools: [], schemas: [], agents: {} })],
      ["emitType(null)", () => emitType(null)],
      ["emitType(unknown kind)", () => emitType({ kind: "bogus" })],
      ["emitType(bad constraints)", () => emitType({ kind: "string", constraints: [] })],
      ["emitExpr(null)", () => emitExpr(null)],
      ["emitExpr(unknown kind)", () => emitExpr({ kind: "eval" })],
      ["emitExpr(bad call args)", () => emitExpr({ kind: "call", callee: { kind: "ident", name: "f" }, args: "x" })],
      ["emitExpr(bad template parts)", () => emitExpr({ kind: "string_template", isTriple: false, parts: null })],
      ["emitExpr(bad template part)", () => emitExpr({ kind: "string_template", isTriple: false, parts: [null] })],
      ["emitExpr(bad bool)", () => emitExpr({ kind: "bool", value: "true" })],
    ]) {
      expectBuilderErrCode(label, fn);
    }

    // Valid DAG reuse of the same TypeNode across multiple fields must still succeed
    const SharedStr = r.string();
    const DagSchema = r.schema("DagRecord", {
      first: SharedStr,
      second: SharedStr,
      third: r.list(SharedStr),
    });
    const dagRk = emitRk(r.program({ schemas: [DagSchema] }));
    assert.ok(dagRk.includes("first: string"));
    assert.ok(dagRk.includes("second: string"));
    assert.ok(dagRk.includes("third: List<string>"));

    // F10: Program names cannot start with `-`
    const okProg = r.program({
      agents: [
        r.agent("FlagGuardAgent", {
          model: "fast",
          uses: [],
          budget: { maxCost: 0.1, maxSteps: 1 },
          methods: {
            run: r.method({
              params: {},
              returns: r.string(),
              body: (ctx) => {
                ctx.return("ok");
              },
            }),
          },
        }),
      ],
    });
    for (const badName of ["-bad", "--help", "-o"]) {
      assert.throws(
        () => checkProgram(okProg, { name: badName, riksuBin }),
        (err) => err instanceof RiksuBuilderError && err.code === "INVALID_PROGRAM_NAME",
        `F10 checkProgram must reject program name ${badName}`,
      );
      assert.throws(
        () => buildProgram(okProg, { name: badName, riksuBin }),
        (err) => err instanceof RiksuBuilderError && err.code === "INVALID_PROGRAM_NAME",
        `F10 buildProgram must reject program name ${badName}`,
      );
    }
    assert.equal(checkProgram(okProg, { name: "my-agent", riksuBin }).ok, true);
    assert.equal(checkProgram(okProg, { name: "_priv", riksuBin }).ok, true);

    // F8 & F10: Reject NUL bytes and leading `-` in CLI path/env options before spawnSync
    for (const [label, fn] of [
      ["checkProgram cwd NUL", () => checkProgram(okProg, { cwd: "bad\0cwd", riksuBin })],
      ["checkProgram riksuBin NUL", () => checkProgram(okProg, { riksuBin: "bad\0bin" })],
      ["buildProgram outDir NUL", () => buildProgram(okProg, { outDir: "bad\0out", riksuBin })],
      ["buildProgram lockfile NUL", () => buildProgram(okProg, { lockfile: "bad\0lock", riksuBin })],
      ["buildProgram signingKeyEnv NUL", () => buildProgram(okProg, { signingKeyEnv: "BAD\0ENV", riksuBin })],
      ["buildProgram cwd NUL", () => buildProgram(okProg, { cwd: "bad\0cwd", riksuBin })],
      ["buildProgram outDir dash", () => buildProgram(okProg, { outDir: "--allow-outside-workspace", riksuBin })],
      ["buildProgram lockfile dash", () => buildProgram(okProg, { lockfile: "-lock", riksuBin })],
      ["buildProgram signingKeyEnv dash", () => buildProgram(okProg, { signingKeyEnv: "--env", riksuBin })],
    ]) {
      assert.throws(
        fn,
        (err) => err instanceof RiksuBuilderError && err.code === "INVALID_ARGUMENT",
        `F8/F10 ${label} must throw RiksuBuilderError(INVALID_ARGUMENT)`,
      );
    }

    console.log("[Builder - 12] Verified F8/F10 emitter cycle/shape guards & CLI input validation");
  }

  console.log("ALL builder tests passed!");
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
