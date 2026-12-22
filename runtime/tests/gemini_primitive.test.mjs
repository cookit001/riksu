import assert from "node:assert/strict";
import http from "node:http";
import {
  GeminiProvider,
  OllamaProvider,
  OpenAiProvider,
  RiksuRuntime,
  buildRetryPrompt,
  classifyZodRootKind,
  zodToGeminiResponseSchema,
  z,
} from "../dist/index.js";

function readReqBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((res) => server.close(res)),
      });
    });
  });
}

async function main() {
  // 1. Direct unit checks for classifyZodRootKind and zodToGeminiResponseSchema
  assert.equal(classifyZodRootKind(z.string()), "string");
  assert.equal(classifyZodRootKind(z.number()), "number");
  assert.equal(classifyZodRootKind(z.number().int()), "integer");
  assert.equal(classifyZodRootKind(z.boolean()), "boolean");
  assert.equal(classifyZodRootKind(z.enum(["USD", "EUR"])), "string");
  assert.equal(classifyZodRootKind(z.literal("ok")), "string");
  assert.equal(classifyZodRootKind(z.literal(7)), "integer");
  assert.equal(classifyZodRootKind(z.literal(3.5)), "number");
  assert.equal(classifyZodRootKind(z.literal(true)), "boolean");
  assert.equal(classifyZodRootKind(z.array(z.string())), "array");
  assert.equal(classifyZodRootKind(z.object({ a: z.string() })), "object");
  assert.equal(classifyZodRootKind(z.record(z.string(), z.unknown())), "object");
  assert.equal(classifyZodRootKind(z.string().optional()), "string");
  assert.equal(classifyZodRootKind(z.string().nullable()), "string");
  assert.equal(classifyZodRootKind(undefined), "other");

  assert.deepEqual(zodToGeminiResponseSchema(z.string()), { type: "STRING" });
  assert.deepEqual(zodToGeminiResponseSchema(z.number()), { type: "NUMBER" });
  assert.deepEqual(zodToGeminiResponseSchema(z.number().int()), { type: "INTEGER" });
  assert.deepEqual(zodToGeminiResponseSchema(z.boolean()), { type: "BOOLEAN" });
  assert.deepEqual(zodToGeminiResponseSchema(z.string().nullable()), {
    type: "STRING",
    nullable: true,
  });
  assert.deepEqual(zodToGeminiResponseSchema(z.enum(["USD", "EUR"])), {
    type: "STRING",
    enum: ["USD", "EUR"],
  });
  assert.deepEqual(
    zodToGeminiResponseSchema(z.object({ approved: z.boolean(), note: z.string().optional() })),
    {
      type: "OBJECT",
      properties: {
        approved: { type: "BOOLEAN" },
        note: { type: "STRING" },
      },
      required: ["approved"],
    },
  );
  assert.deepEqual(zodToGeminiResponseSchema(z.array(z.number().int())), {
    type: "ARRAY",
    items: { type: "INTEGER" },
  });
  assert.equal(zodToGeminiResponseSchema(z.record(z.string(), z.unknown())), undefined);
  assert.equal(zodToGeminiResponseSchema(z.object({})), undefined);
  assert.equal(
    zodToGeminiResponseSchema(z.object({ meta: z.record(z.string(), z.unknown()) })),
    undefined,
  );

  // 2. Direct unit checks for buildRetryPrompt
  const errs = ["Attempt 1 schema validation errors: <root>: expected string, received object"];
  assert.equal(buildRetryPrompt("Say hi", [], z.string()), "Say hi");
  assert.match(
    buildRetryPrompt("Say hi", errs, z.string()),
    /bare JSON string literal[\s\S]*NOT wrapped in a JSON object/,
  );
  assert.match(
    buildRetryPrompt("Give score", errs, z.number()),
    /bare JSON number literal[\s\S]*3\.14[\s\S]*NOT wrapped in a JSON object/,
  );
  assert.match(
    buildRetryPrompt("Give count", errs, z.number().int()),
    /bare JSON integer literal[\s\S]*42[\s\S]*NOT wrapped in a JSON object/,
  );
  assert.match(
    buildRetryPrompt("Is safe?", errs, z.boolean()),
    /bare JSON boolean literal \(true or false\)[\s\S]*NOT wrapped in a JSON object/,
  );
  assert.match(
    buildRetryPrompt("List items", errs, z.array(z.string())),
    /bare JSON array[\s\S]*NOT wrapped in a JSON object/,
  );
  assert.match(
    buildRetryPrompt("Return obj", errs, z.object({ a: z.string() })),
    /ONLY valid JSON matching the required schema/,
  );
  assert.match(
    buildRetryPrompt("Return any", errs),
    /ONLY valid JSON matching the required schema/,
  );

  // 3. Local HTTP stub server capturing requests for GeminiProvider, OpenAiProvider, OllamaProvider
  const captured = [];
  const queue = [];

  const server = await startServer(async (req, res) => {
    const rawBody = await readReqBody(req);
    captured.push({ url: req.url, body: JSON.parse(rawBody) });
    const next = queue.shift();
    res.writeHead(200, { "content-type": "application/json" });
    if (req.url?.includes(":generateContent")) {
      res.end(
        JSON.stringify({
          candidates: [{ content: { parts: [{ text: next }] } }],
          usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5 },
        }),
      );
    } else if (req.url?.includes("/chat/completions")) {
      res.end(
        JSON.stringify({
          choices: [{ message: { content: next } }],
          usage: { prompt_tokens: 10, completion_tokens: 5 },
        }),
      );
    } else if (req.url?.includes("/api/chat")) {
      res.end(
        JSON.stringify({
          message: { content: next },
          prompt_eval_count: 10,
          eval_count: 5,
        }),
      );
    } else {
      res.writeHead(404);
      res.end("{}");
    }
  });

  try {
    const gemini = new GeminiProvider({
      model: "gemini-3.5-flash-lite",
      baseUrl: server.baseUrl,
      apiKey: "test-key",
      httpRetries: 0,
    });
    const rt = new RiksuRuntime({ llm: gemini, model: "gemini-3.5-flash-lite" });

    // z.string()
    queue.push('"hello riksu"');
    const strOut = await rt.prompt("Say hello riksu", z.string());
    assert.equal(strOut, "hello riksu");
    assert.equal(captured.at(-1).body.generationConfig.responseMimeType, "application/json");
    assert.deepEqual(captured.at(-1).body.generationConfig.responseSchema, { type: "STRING" });

    // z.number()
    queue.push("3.14");
    const numOut = await rt.prompt("Return pi approx", z.number());
    assert.equal(numOut, 3.14);
    assert.deepEqual(captured.at(-1).body.generationConfig.responseSchema, { type: "NUMBER" });

    // z.number().int()
    queue.push("42");
    const intOut = await rt.prompt("Return answer", z.number().int());
    assert.equal(intOut, 42);
    assert.deepEqual(captured.at(-1).body.generationConfig.responseSchema, { type: "INTEGER" });

    // z.boolean()
    queue.push("true");
    const boolOut = await rt.prompt("Is valid?", z.boolean());
    assert.equal(boolOut, true);
    assert.deepEqual(captured.at(-1).body.generationConfig.responseSchema, { type: "BOOLEAN" });

    // z.enum(["USD", "EUR"])
    queue.push('"USD"');
    const enumOut = await rt.prompt("Pick currency", z.enum(["USD", "EUR"]));
    assert.equal(enumOut, "USD");
    assert.deepEqual(captured.at(-1).body.generationConfig.responseSchema, {
      type: "STRING",
      enum: ["USD", "EUR"],
    });

    // z.object({ approved: z.boolean(), note: z.string().optional() })
    queue.push('{"approved":true}');
    const objOut = await rt.prompt(
      "Decide",
      z.object({ approved: z.boolean(), note: z.string().optional() }),
    );
    assert.deepEqual(objOut, { approved: true });
    assert.deepEqual(captured.at(-1).body.generationConfig.responseSchema, {
      type: "OBJECT",
      properties: {
        approved: { type: "BOOLEAN" },
        note: { type: "STRING" },
      },
      required: ["approved"],
    });

    // z.record(...) and z.object({}) omit responseSchema
    queue.push('{"k":"v"}');
    const recOut = await rt.prompt("Return map", z.record(z.string(), z.unknown()));
    assert.deepEqual(recOut, { k: "v" });
    assert.equal(captured.at(-1).body.generationConfig.responseMimeType, "application/json");
    assert.equal(captured.at(-1).body.generationConfig.responseSchema, undefined);

    queue.push("{}");
    const emptyOut = await rt.prompt("Return empty", z.object({}));
    assert.deepEqual(emptyOut, {});
    assert.equal(captured.at(-1).body.generationConfig.responseMimeType, "application/json");
    assert.equal(captured.at(-1).body.generationConfig.responseSchema, undefined);

    // Retry recovery: object-wrapped string on attempt 1 -> bare JSON string on attempt 2
    const retryStartIdx = captured.length;
    queue.push('{"response": "hello riksu"}', '"hello riksu"');
    const recovered = await rt.prompt("Say hello riksu", z.string());
    assert.equal(recovered, "hello riksu");
    assert.equal(captured.length - retryStartIdx, 2);
    const attempt2Prompt = captured[retryStartIdx + 1].body.contents[0].parts[0].text;
    assert.match(attempt2Prompt, /NOT wrapped in a JSON object/);
    assert.match(attempt2Prompt, /bare JSON string literal/);

    // OpenAiProvider omits response_format for primitives, preserves for objects and schema-less
    const openai = new OpenAiProvider({
      model: "gpt-4o-mini",
      baseUrl: server.baseUrl,
      apiKey: "test-key",
      httpRetries: 0,
    });
    for (const [schema, payload] of [
      [z.string(), '"ok"'],
      [z.number(), "2.5"],
      [z.boolean(), "false"],
    ]) {
      queue.push(payload);
      await openai.complete({ model: "gpt-4o-mini", prompt: "hi", attempt: 1, schema });
      assert.equal(
        Object.prototype.hasOwnProperty.call(captured.at(-1).body, "response_format"),
        false,
      );
    }
    queue.push('{"ok":true}');
    await openai.complete({
      model: "gpt-4o-mini",
      prompt: "hi",
      attempt: 1,
      schema: z.object({ ok: z.boolean() }),
    });
    assert.deepEqual(captured.at(-1).body.response_format, { type: "json_object" });

    queue.push('{"ok":true}');
    await openai.complete({ model: "gpt-4o-mini", prompt: "hi", attempt: 1 });
    assert.deepEqual(captured.at(-1).body.response_format, { type: "json_object" });

    // OllamaProvider omits format for primitives, preserves for objects and schema-less
    const ollama = new OllamaProvider({
      model: "llama3.2",
      baseUrl: server.baseUrl,
      httpRetries: 0,
    });
    for (const [schema, payload] of [
      [z.string(), '"ok"'],
      [z.number(), "2.5"],
      [z.boolean(), "true"],
    ]) {
      queue.push(payload);
      await ollama.complete({ model: "llama3.2", prompt: "hi", attempt: 1, schema });
      assert.equal(Object.prototype.hasOwnProperty.call(captured.at(-1).body, "format"), false);
    }
    queue.push('{"ok":true}');
    await ollama.complete({
      model: "llama3.2",
      prompt: "hi",
      attempt: 1,
      schema: z.object({ ok: z.boolean() }),
    });
    assert.equal(captured.at(-1).body.format, "json");

    queue.push('{"ok":true}');
    await ollama.complete({ model: "llama3.2", prompt: "hi", attempt: 1 });
    assert.equal(captured.at(-1).body.format, "json");
  } finally {
    await server.close();
  }

  console.log(
    "[gemini_primitive] Verified Gemini responseSchema, primitive retry guidance, and OpenAI/Ollama JSON-mode guards",
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
