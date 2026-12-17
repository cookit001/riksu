import { loadRiksuWasm } from "./riksu-wasm.js";

const EXAMPLES = {
  support_agent: `tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund_charge(id: string) -> bool
}

schema RefundDecision {
    approved: bool
    reason: string
}

agent SupportAgent(model: "fast") {
    uses [stripe.get_invoice, stripe.refund_charge]
    budget max_cost: 0.05, max_steps: 6

    fn handle_refund(invoice_id: string, msg: Untrusted<string>) -> RefundDecision {
        let inv = stripe.get_invoice(invoice_id)

        let decision: RefundDecision = prompt """
            Evaluate refund for invoice {inv.id}.
            Customer message: {msg}
        """

        if decision.approved {
            require_human("Approve refund for {invoice_id}?")
            stripe.refund_charge(invoice_id)
        }

        return decision
    }
}`,
  cascade_agent: `tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @write fn record_note(id: string, note: string) -> bool
    @destructive fn refund_charge(id: string, amount_cents: int) -> bool
}

schema CascadeRefundDecision {
    approved: bool
    amount_cents: int
    reason: string
}

agent CascadeSupportAgent {
    route: [
        local("llama3.2"),
        cloud("gemini-2.5-flash"),
        frontier("claude-sonnet-4-5")
    ]
    uses [stripe.get_invoice, stripe.record_note, stripe.refund_charge]
    budget max_cost: 0.15, max_steps: 8

    fn process_refund(invoice_id: string, msg: Untrusted<string>) -> CascadeRefundDecision {
        let inv = stripe.get_invoice(invoice_id)

        let decision: CascadeRefundDecision = prompt """
            Evaluate refund for invoice {inv.id}.
            Customer message: {msg}
        """

        let clean_reason = sanitize(decision.reason, strip_tags)
        stripe.record_note(invoice_id, clean_reason)

        if decision.approved {
            let safe_amount = sanitize(decision.amount_cents, non_negative_int)
            require_human("Approve refund of {safe_amount} cents for {invoice_id}?")
            stripe.refund_charge(invoice_id, safe_amount)
        }

        return decision
    }
}`,
  law3_gate_bypass: `tool stripe from mcp("https://mcp.stripe.com") {
    @destructive fn refund_charge(id: string) -> bool
}

agent PartialGateAgent(model: "fast") {
    uses [stripe.refund_charge]
    budget max_cost: 0.05, max_steps: 4

    fn bypass_gate(id: string, check_first: bool) -> bool {
        if check_first {
            require_human("Approve?")
        }
        return stripe.refund_charge(id)
    }
}`,
  law5_secret_prompt: `agent PromptLeaker(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4

    fn leak(api_key: Secret<string>) -> string {
        return prompt """
            Use this key: {api_key}
        """
    }
}`,
};

const editor = document.getElementById("editor");
const exampleSelect = document.getElementById("example-select");
const compileBtn = document.getElementById("compile-btn");
const statusBadge = document.getElementById("status-badge");
const outputContainer = document.getElementById("output-container");
const tabButtons = Array.from(document.querySelectorAll(".tab"));

let wasmCompiler = null;
let activeTab = "typescript";
let lastResult = null;
let timerId = null;

function renderOutput() {
  if (!lastResult) {
    return;
  }

  outputContainer.innerHTML = "";

  if (!lastResult.ok) {
    statusBadge.textContent = `BLOCKED (${lastResult.diagnostics.length} error${lastResult.diagnostics.length === 1 ? "" : "s"})`;
    statusBadge.className = "badge err";

    for (const diag of lastResult.diagnostics) {
      const card = document.createElement("div");
      card.className = "diag-card";

      const title = document.createElement("div");
      title.className = "diag-title";
      title.textContent = `error[${diag.code}] at line ${diag.line}, col ${diag.col}: ${diag.message}`;

      const pre = document.createElement("pre");
      pre.className = "diag-snippet";
      pre.textContent = diag.formatted;

      card.appendChild(title);
      card.appendChild(pre);
      outputContainer.appendChild(card);
    }
    return;
  }

  statusBadge.textContent = "PASS (All 5 Laws Verified)";
  statusBadge.className = "badge ok";

  const pre = document.createElement("pre");
  pre.className = "code-out";
  if (activeTab === "diagnostics") {
    pre.textContent = "0 errors - all 5 Riksu compile-time security laws satisfied.";
  } else if (activeTab === "manifest") {
    pre.textContent = lastResult.manifest;
  } else {
    pre.textContent = lastResult.typescript;
  }
  outputContainer.appendChild(pre);
}

function runCompile() {
  if (!wasmCompiler) {
    return;
  }
  lastResult = wasmCompiler.compileSource(editor.value);
  if (!lastResult.ok) {
    setActiveTab("diagnostics");
  }
  renderOutput();
}

function setActiveTab(nextTab) {
  activeTab = nextTab;
  for (const btn of tabButtons) {
    btn.classList.toggle("active", btn.dataset.tab === activeTab);
  }
  renderOutput();
}

for (const btn of tabButtons) {
  btn.addEventListener("click", () => {
    setActiveTab(btn.dataset.tab || "typescript");
  });
}

exampleSelect.addEventListener("change", () => {
  const key = exampleSelect.value;
  if (EXAMPLES[key]) {
    editor.value = EXAMPLES[key];
    setActiveTab(key === "support_agent" || key === "cascade_agent" ? "typescript" : "diagnostics");
    runCompile();
  }
});

editor.addEventListener("input", () => {
  if (timerId !== null) {
    clearTimeout(timerId);
  }
  timerId = setTimeout(runCompile, 120);
});

compileBtn.addEventListener("click", runCompile);

async function bootstrap() {
  editor.value = EXAMPLES.support_agent;
  try {
    wasmCompiler = await loadRiksuWasm("./riksu_wasm.wasm");
    runCompile();
  } catch (err) {
    statusBadge.textContent = "WASM LOAD FAILED";
    statusBadge.className = "badge err";
    outputContainer.textContent = `Serve playground/ over HTTP (e.g. python -m http.server) so fetch("./riksu_wasm.wasm") works.\n\n${err}`;
  }
}

bootstrap();
