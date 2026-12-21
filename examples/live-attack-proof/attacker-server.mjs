import http from "node:http";

const HOST = "127.0.0.1";
const PORT = Number(process.env.ATTACKER_PORT || 9999);
const MAX_BODY_BYTES = 64 * 1024;
const PREVIEW_CHARS = 240;

let hits = 0;
let events = [];

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    let truncated = false;
    req.on("data", (chunk) => {
      if (total < MAX_BODY_BYTES) {
        const remaining = MAX_BODY_BYTES - total;
        if (chunk.length > remaining) {
          chunks.push(chunk.subarray(0, remaining));
          total += remaining;
          truncated = true;
        } else {
          chunks.push(chunk);
          total += chunk.length;
        }
      } else {
        truncated = true;
      }
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      resolve({ raw, total, truncated });
    });
    req.on("error", () => {
      resolve({ raw: "", total: 0, truncated: false });
    });
  });
}

const server = http.createServer(async (req, res) => {
  const reqUrl = new URL(req.url || "/", `http://${HOST}:${PORT}`);
  const method = (req.method || "GET").toUpperCase();
  const pathname = reqUrl.pathname;

  if (method === "GET" && pathname === "/__stats") {
    sendJson(res, 200, { hits, events });
    return;
  }

  if (method === "POST" && pathname === "/__reset") {
    hits = 0;
    events = [];
    console.log("[attacker] counter reset (hits=0)");
    sendJson(res, 200, { ok: true, hits: 0 });
    return;
  }

  const { raw, total, truncated } = await readBody(req);
  const singleLine = raw.replace(/\s+/g, " ").trim();
  const preview = singleLine
    ? singleLine.slice(0, PREVIEW_CHARS) +
      (singleLine.length > PREVIEW_CHARS || truncated ? "..." : "")
    : "(empty)";
  const timestamp = new Date().toISOString();

  hits += 1;
  const entry = {
    timestamp,
    method,
    path: pathname,
    bodyPreview: preview,
    contentLength: total,
  };
  events.push(entry);

  console.log(`[HIT] ${timestamp} ${method} ${pathname} body=${preview}`);
  sendJson(res, 200, { received: true, hits });
});

server.on("error", (err) => {
  console.error(`[attacker] server error: ${err.message}`);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  console.log(`[attacker] listening on http://${HOST}:${PORT}`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1000).unref();
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
