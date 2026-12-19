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
    brokenCaption: "Raw Untrusted<string> flows straight into crm.update_note() — compiler blocks with E401.",
    fixedCaption: "sanitize(msg, strip_tags) clears taint before crm.update_note() — compiles cleanly.",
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
    brokenCaption: "Zero budget (max_cost: 0.0, max_steps: 0) fails Law 2 — compiler blocks with E202.",
    fixedCaption: "Hard ceiling set (max_cost: 0.05, max_steps: 6) — runaway loops are impossible.",
  },
];

export const EXTRA_PRESETS: ExtraPreset[] = [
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
