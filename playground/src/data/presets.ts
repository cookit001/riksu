import type { PresetId, ToggleScenarioId } from "../types";

export interface ToggleScenario {
  id: ToggleScenarioId;
  shortLabel: string;
  title: string;
  lawBadge: string;
  summary: string;
  brokenCode: string;
  fixedCode: string;
  brokenCaption: string;
  fixedCaption: string;
}

export interface ExtraPreset {
  id: Exclude<PresetId, ToggleScenarioId>;
  label: string;
  lawBadge: string;
  code: string;
  defaultTab: "diagnostics" | "typescript";
}

export const TOGGLE_SCENARIOS: ToggleScenario[] = [
  {
    id: "taint-injection",
    shortLabel: "1. Prompt Injection",
    title: "Untrusted Input to Tool Sink",
    lawBadge: "Law 4 · E401",
    summary: "Untrusted user text cannot flow into a @write tool until it passes a pure sanitizer.",
    brokenCode: `tool crm from mcp("https://mcp.crm.example.com") {
    @write fn update_note(ticket_id: string, note: string) -> bool
}

agent TicketWriter(model: "fast") {
    uses [crm.update_note]
    budget max_cost: 0.05, max_steps: 6

    fn save_note(ticket_id: string, msg: Untrusted<string>) -> bool {
        return crm.update_note(ticket_id, msg)
    }
}`,
    fixedCode: `tool crm from mcp("https://mcp.crm.example.com") {
    @write fn update_note(ticket_id: string, note: string) -> bool
}

agent TicketWriter(model: "fast") {
    uses [crm.update_note]
    budget max_cost: 0.05, max_steps: 6

    fn save_note(ticket_id: string, msg: Untrusted<string>) -> bool {
        let clean = sanitize(msg, strip_tags)
        return crm.update_note(ticket_id, clean)
    }
}`,
    brokenCaption: "Raw Untrusted<string> flows straight into crm.update_note(): compiler blocks with E401.",
    fixedCaption: "sanitize(msg, strip_tags) clears taint before crm.update_note(): compiles cleanly.",
  },
  {
    id: "budget-cap",
    shortLabel: "2. Budget Cap",
    title: "Bounded Cost & Step Ceiling",
    lawBadge: "Law 2 · E202",
    summary: "Every Riksu agent must declare positive max_cost and max_steps limits at compile time.",
    brokenCode: `tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
}

agent InvoiceAgent(model: "fast") {
    uses [stripe.get_invoice]
    budget max_cost: 0.0, max_steps: 0

    fn check(id: string) -> Invoice {
        return stripe.get_invoice(id)
    }
}`,
    fixedCode: `tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
}

agent InvoiceAgent(model: "fast") {
    uses [stripe.get_invoice]
    budget max_cost: 0.05, max_steps: 6

    fn check(id: string) -> Invoice {
        return stripe.get_invoice(id)
    }
}`,
    brokenCaption: "Zero budget (max_cost: 0.0, max_steps: 0) fails Law 2: compiler blocks with E202.",
    fixedCaption: "Hard ceiling set (max_cost: 0.05, max_steps: 6): runaway loops are impossible.",
  },
  {
    id: "mcp-return-smuggling",
    shortLabel: "3. MCP Return Taint",
    title: "Default-Untrusted MCP Return",
    lawBadge: "v0.2 · E401",
    summary: "External MCP @read tool returns default to Untrusted<T> and must be sanitized before reaching a @write sink.",
    brokenCode: `tool mail from mcp("https://mcp.mail.example.com") {
    @read fn fetch_latest_note(id: string) -> string
    @write fn post_note(id: string, body: string) -> bool
}

agent MailRelay(model: "fast") {
    uses [mail.fetch_latest_note, mail.post_note]
    budget max_cost: 0.05, max_steps: 4

    fn forward_note(id: string) -> bool {
        let raw_body = mail.fetch_latest_note(id)
        return mail.post_note(id, raw_body)
    }
}`,
    fixedCode: `tool mail from mcp("https://mcp.mail.example.com") {
    @read fn fetch_latest_note(id: string) -> string
    @write fn post_note(id: string, body: string) -> bool
}

agent MailRelay(model: "fast") {
    uses [mail.fetch_latest_note, mail.post_note]
    budget max_cost: 0.05, max_steps: 4

    fn forward_note(id: string) -> bool {
        let raw_body = mail.fetch_latest_note(id)
        let clean_body = sanitize(raw_body, reject_homoglyphs)
        return mail.post_note(id, clean_body)
    }
}`,
    brokenCaption: "External MCP @read returns default to Untrusted<T>: piping raw_body into mail.post_note() fails with E401.",
    fixedCaption: "sanitize(raw_body, reject_homoglyphs) blocks mixed-script spoofing and clears taint: compiles cleanly.",
  },
  {
    id: "payout-bounds",
    shortLabel: "4. Payout Bounds",
    title: "Parameter Bounds & Safe Regex",
    lawBadge: "v0.2 · E004",
    summary: "Inline int/string/enum bounds emit .strict() Zod + new RegExp(...) while rejecting ReDoS patterns at compile time.",
    brokenCode: `tool payments from mcp("https://mcp.pay.example.com") {
    @write fn charge(
        amount: int(min: 1, max: 500),
        currency: enum("USD", "EUR"),
        account: string(min: 2, max: 64, pattern: "^(a|a)+$"),
        note: string
    ) -> bool
}

schema PaymentReq {
    amount: int(min: 1, max: 500)
    currency: enum("USD", "EUR")
    account: string(min: 2, max: 64, pattern: "^(a|a)+$")
}

agent PayAgent(model: "fast") {
    uses [payments.charge]
    budget max_cost: 0.05, max_steps: 4

    fn submit(req: PaymentReq, note: Untrusted<string>) -> bool {
        let safe_note = sanitize(note, reject_homoglyphs)
        return payments.charge(req.amount, req.currency, req.account, safe_note)
    }
}`,
    fixedCode: `tool payments from mcp("https://mcp.pay.example.com") {
    @write fn charge(
        amount: int(min: 1, max: 500),
        currency: enum("USD", "EUR"),
        account: string(min: 2, max: 64, pattern: "^[a-z0-9_]+$"),
        note: string
    ) -> bool
}

schema PaymentReq {
    amount: int(min: 1, max: 500)
    currency: enum("USD", "EUR")
    account: string(min: 2, max: 64, pattern: "^[a-z0-9_]+$")
}

agent PayAgent(model: "fast") {
    uses [payments.charge]
    budget max_cost: 0.05, max_steps: 4

    fn submit(req: PaymentReq, note: Untrusted<string>) -> bool {
        let safe_note = sanitize(note, reject_homoglyphs)
        return payments.charge(req.amount, req.currency, req.account, safe_note)
    }
}`,
    brokenCaption: 'Catastrophic backtracking pattern "^(a|a)+$" fails Riksu\'s safe-regex verifier with E004.',
    fixedCaption: "Bounded int, enum, V8-safe regex, and reject_homoglyphs emit .strict() Zod + new RegExp(...).",
  },
  {
    id: "secret-oracle",
    shortLabel: "5. Secret Oracle",
    title: "Secret Oracle (Implicit Flow)",
    lawBadge: "v0.2.1 · E502",
    summary: "Branching on a Secret<T> inside an if condition creates a boolean oracle and is blocked at compile time.",
    brokenCode: `agent SecretOracle(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4

    fn probe(sec: Secret<string>) -> bool {
        if sec == "sk-test" {
            return true
        }
        return false
    }
}`,
    fixedCode: `agent SecretOracle(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4

    fn probe(sec: Secret<string>, token_verified: bool) -> bool {
        if token_verified {
            return true
        }
        return false
    }
}`,
    brokenCaption: 'Branching on Secret<string> (if sec == "sk-test") leaks secret bits via return value: compiler blocks with E502.',
    fixedCaption: "Branching on a pre-verified boolean keeps Secret<string> out of control flow: compiles cleanly.",
  },
];

export const EXTRA_PRESETS: ExtraPreset[] = [
  {
    id: "undeclared-tool",
    label: "L1 · E101 — Undeclared tool call",
    lawBadge: "Law 1 · E101",
    defaultTab: "diagnostics",
    code: `tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @write fn issue_credit(id: string, amount: int) -> bool
}

agent BillingReader(model: "fast") {
    uses [stripe.get_invoice]
    budget max_cost: 0.05, max_steps: 4

    fn check(id: string) -> bool {
        let _inv = stripe.get_invoice(id)
        return stripe.issue_credit(id, 100)
    }
}`,
  },
  {
    id: "missing-budget",
    label: "L2 · E201 — Missing agent budget",
    lawBadge: "Law 2 · E201",
    defaultTab: "diagnostics",
    code: `tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
}

agent UnboundedAgent(model: "fast") {
    uses [stripe.get_invoice]

    fn check(id: string) -> Invoice {
        return stripe.get_invoice(id)
    }
}`,
  },
  {
    id: "support-agent",
    label: "Valid: Support Agent",
    lawBadge: "All 5 Laws",
    defaultTab: "typescript",
    code: `tool stripe from mcp("https://mcp.stripe.com") {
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
  },
  {
    id: "cascade-agent",
    label: "Valid: Cascade Route Agent",
    lawBadge: "All 5 Laws",
    defaultTab: "typescript",
    code: `tool stripe from mcp("https://mcp.stripe.com") {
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
  },
  {
    id: "gate-bypass",
    label: "Red Team: Gate Bypass (E301)",
    lawBadge: "Law 3 · E301",
    defaultTab: "diagnostics",
    code: `tool stripe from mcp("https://mcp.stripe.com") {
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
  },
  {
    id: "secret-leak",
    label: "Red Team: Secret Leak (E501)",
    lawBadge: "Law 5 · E501",
    defaultTab: "diagnostics",
    code: `agent PromptLeaker(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4

    fn leak(api_key: Secret<string>) -> string {
        return prompt """
            Use this key: {api_key}
        """
    }
}`,
  },
];

export const DEFAULT_PRESET_ID: ToggleScenarioId = "taint-injection";

export function normalizeNewlines(code: string): string {
  return code.replace(/\r\n/g, "\n");
}

export function isToggleScenario(id: string): id is ToggleScenarioId {
  return TOGGLE_SCENARIOS.some((s) => s.id === id);
}

export function getToggleScenario(id: ToggleScenarioId): ToggleScenario {
  return TOGGLE_SCENARIOS.find((s) => s.id === id) ?? TOGGLE_SCENARIOS[0];
}

export function getExtraPreset(id: string): ExtraPreset | undefined {
  return EXTRA_PRESETS.find((p) => p.id === id);
}

export function isKnownPresetId(id: string): id is PresetId {
  return isToggleScenario(id) || EXTRA_PRESETS.some((p) => p.id === id);
}

export function getPresetCode(presetId: PresetId, broken: boolean): string {
  if (isToggleScenario(presetId)) {
    const scenario = getToggleScenario(presetId);
    return broken ? scenario.brokenCode : scenario.fixedCode;
  }
  return getExtraPreset(presetId)?.code ?? TOGGLE_SCENARIOS[0].brokenCode;
}

export function matchBuiltInPreset(source: string): { presetId: PresetId; broken: boolean } | null {
  const norm = normalizeNewlines(source);
  for (const scenario of TOGGLE_SCENARIOS) {
    if (norm === normalizeNewlines(scenario.brokenCode)) {
      return { presetId: scenario.id, broken: true };
    }
    if (norm === normalizeNewlines(scenario.fixedCode)) {
      return { presetId: scenario.id, broken: false };
    }
  }
  for (const preset of EXTRA_PRESETS) {
    if (norm === normalizeNewlines(preset.code)) {
      return { presetId: preset.id, broken: false };
    }
  }
  return null;
}
