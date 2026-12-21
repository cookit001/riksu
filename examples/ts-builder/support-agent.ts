import { emitRk, r } from "riksu/builder";

const Invoice = r.opaque("Invoice");

const RefundDecision = r.schema("RefundDecision", {
  approved: r.bool(),
  reason: r.string({ min: 1, max: 500 }),
  amount_cents: r.int({ min: 1, max: 50000 }),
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
  model: "fast",
  uses: [stripe.get_invoice, stripe.record_note, stripe.refund_charge],
  budget: { maxCost: 0.05, maxSteps: 6 },
  methods: {
    handle_refund: r.method({
      params: {
        invoice_id: r.string(),
        msg: r.untrusted(r.string()),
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
          const safeAmount = thenCtx.let(
            "safe_amount",
            thenCtx.sanitize(decision.field("amount_cents"), r.validators.non_negative_int),
          );
          thenCtx.requireHuman(
            thenCtx.tpl`Approve refund of ${safeAmount} cents for ${p.invoice_id}?`,
          );
          thenCtx.call(stripe.refund_charge, p.invoice_id, safeAmount);
        });

        ctx.return(decision);
      },
    }),
  },
});

export const program = r.program({
  tools: [stripe],
  schemas: [RefundDecision],
  agents: [supportAgent],
});

export const rk = emitRk(program);
