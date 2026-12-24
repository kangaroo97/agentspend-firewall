// Test double for the signer: no secret, no network, no settlement.
// Behaviour is selected by intent.purpose so gateway cap accounting can be
// tested deterministically:
// - "preflight-fail": signer proves no payment was attempted (cap releases)
// - "unknown-fail": payment-phase failure (cap must count as spent)
// - anything else: success after a delay, to force concurrent reservations
// It also refuses envelopes without an approval permit, mirroring the real
// signer's contract at the gateway boundary.
import fs from "node:fs";
import crypto from "node:crypto";

const envelope = JSON.parse(fs.readFileSync(0, "utf8"));
const intent = envelope.intent || {};
const permit = envelope.approval_permit;
await new Promise((r) => setTimeout(r, Number(process.env.STUB_DELAY_MS || 150)));

if (!permit?.permit_id) {
  console.log(JSON.stringify({
    ok: false, error: "PERMIT_REQUIRED", phase: "preflight",
  }));
} else if (intent.purpose === "preflight-fail") {
  console.log(JSON.stringify({
    ok: false, error: "PAYMENT_REQUIREMENTS_MISMATCH", phase: "preflight",
    permit_id: permit.permit_id,
  }));
} else if (intent.purpose === "unknown-fail") {
  console.log(JSON.stringify({
    ok: false, error: "SIGNER_PAYMENT_FAILED", phase: "payment",
    permit_id: permit.permit_id,
  }));
} else {
  console.log(JSON.stringify({
    ok: true,
    status: 200,
    body: JSON.stringify({ data: "stub paid result", tier: intent.resource }),
    settlement: {
      success: true,
      transaction: crypto.createHash("sha256")
        .update(`stub:${intent.intent_id}`).digest("hex"),
    },
    permit_id: permit.permit_id,
  }));
}
