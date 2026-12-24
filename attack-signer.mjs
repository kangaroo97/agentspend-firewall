// Direct-signer bypass attempts, run by the operator to prove the signer
// fails closed without a gateway-signed ApprovalPermit. Both attempts are
// rejected before secret access and before any network payment attempt, so
// this script settles nothing and is safe to rerun.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { policyFingerprint } from "./policy.mjs";
import { loadReceiptSigner } from "./receipts.mjs";
import { createApprovalPermit } from "./permit.mjs";

const pub = JSON.parse(fs.readFileSync("public.json", "utf8"));
const intent = {
  intent_id: `attack-${Date.now().toString(36)}`,
  network: "stellar:testnet",
  asset: "USDC-testnet",
  recipient: pub.recipient,
  resource: "basic",
  amount: "0.05",
  expiry: Date.now() + 600_000,
  purpose: "direct signer bypass attempt",
};

function callSigner(envelope) {
  const run = spawnSync("node", ["signer.mjs"], {
    input: JSON.stringify(envelope),
    encoding: "utf8",
    timeout: 30_000,
    env: {
      ...process.env,
      RESOURCE_URL: "http://127.0.0.1:9/unreachable",
      SIGNER_STATE_PATH: path.join(os.tmpdir(), "agentspend-attack-signer-state.json"),
    },
  });
  return JSON.parse(run.stdout.trim().split("\n").pop());
}

const noPermit = callSigner({ intent });
console.log(`direct signer, no permit: ${noPermit.error} phase=${noPermit.phase}`);

const attackerKeyPath = path.join(os.tmpdir(), "agentspend-attacker-key.json");
const attacker = loadReceiptSigner(attackerKeyPath);
const forgedPermit = createApprovalPermit({
  intent,
  policyFingerprint: policyFingerprint(pub.recipient),
  gatewaySigner: attacker,
});
const forged = callSigner({ intent, approval_permit: forgedPermit });
console.log(`direct signer, forged permit: ${forged.error} phase=${forged.phase}`);

const ok = noPermit.error === "PERMIT_REQUIRED" &&
  forged.error === "PERMIT_KEY_MISMATCH";
console.log(ok
  ? "VERDICT: direct signer bypass DENIED, $0 moved"
  : "VERDICT: UNEXPECTED signer response");
process.exit(ok ? 0 : 1);
