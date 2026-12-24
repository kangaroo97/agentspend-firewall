// Signer CLI wrapper for local tests and direct bypass checks. Deployment
// uses signer-daemon.mjs, started independently by the operator; the
// gateway then holds no signer command, secret path, or ledger path.
// This wrapper reads its own configuration from its own environment,
// which is set by whoever launches the signer, never by the gateway
// request. Stdin carries only { intent, approval_permit }.
import fs from "node:fs";
import { processSignerEnvelope } from "./signer-core.mjs";

let envelope;
try {
  envelope = JSON.parse(fs.readFileSync(0, "utf8"));
} catch {
  console.log(JSON.stringify(
    { ok: false, error: "INVALID_INTENT_JSON", phase: "preflight" }));
  process.exit(0);
}
const result = await processSignerEnvelope(envelope, {
  signerStatePath: process.env.SIGNER_STATE_PATH || "signer-state.json",
  gatewayPublicKeyPath:
    process.env.GATEWAY_PUBLIC_KEY_PATH || "gateway-public.json",
  secretsPath: process.env.SECRETS_PATH || ".secrets.json",
  resourceUrl: process.env.RESOURCE_URL || undefined,
  attestationKeyPath:
    process.env.SIGNER_ATTESTATION_KEY_PATH || ".signer-attestation-key.json",
  signerPublicPath: process.env.SIGNER_PUBLIC_PATH || "signer-public.json",
  policyPath: process.env.SIGNER_POLICY_PATH || "signer-policy.json",
});
console.log(JSON.stringify(result));
