// Gateway-signed one-time ApprovalPermit.
//
// The signer does not trust a bare intent. After the gateway validates an
// intent and reserves daily-cap budget, it signs a short-lived permit bound
// to the exact intent hash, amount, recipient, resource, expiry, and policy
// fingerprint. The signer verifies the permit against a pinned gateway
// public key before it reads the payer secret, then burns the permit ID in
// its own state. Calling the signer directly with no permit, a forged
// permit, an altered intent, or a replayed permit fails closed.
//
// The gateway approval key is the same Ed25519 key that signs receipts,
// with strict domain separation between permit and receipt messages. The
// signer only needs the public half, pinned in gateway-public.json by the
// deployment. A caller-supplied public key is never accepted.
import crypto from "node:crypto";
import { canonicalJson, sanitizeIntent } from "./receipts.mjs";

export const PERMIT_VERSION = 1;
export const PERMIT_TTL_MS = 60_000;
const DOMAIN = "agentspend-firewall:approval-permit:v1";

export function intentHash(intent) {
  return crypto.createHash("sha256")
    .update(`agentspend-firewall:intent:v1\n${canonicalJson(sanitizeIntent(intent))}`)
    .digest("hex");
}

function permitMessage(core) {
  return `${DOMAIN}\n${canonicalJson(core)}`;
}

export function createApprovalPermit({
  intent, policyFingerprint, gatewaySigner, now = Date.now(),
}) {
  const core = {
    version: PERMIT_VERSION,
    type: "ApprovalPermit",
    permit_id: crypto.randomUUID(),
    intent_id: intent.intent_id,
    intent_hash: intentHash(intent),
    network: intent.network,
    asset: intent.asset,
    recipient: intent.recipient,
    resource: intent.resource,
    amount: intent.amount,
    intent_expiry: intent.expiry,
    policy_fingerprint: policyFingerprint,
    gateway_key_id: gatewaySigner.keyId,
    issued_at: now,
    permit_expiry: Math.min(intent.expiry, now + PERMIT_TTL_MS),
  };
  const signature = crypto.sign(
    null, Buffer.from(permitMessage(core), "utf8"), gatewaySigner.privateKey);
  return { ...core, signature: signature.toString("base64") };
}

export function verifyApprovalPermit(permit, intent, {
  gatewayPublicKey, gatewayKeyId, policyFingerprint, now = Date.now(),
} = {}) {
  const fail = (reason, detail = "") => ({ ok: false, reason, detail });
  if (!permit || typeof permit !== "object" || Array.isArray(permit)) {
    return fail("PERMIT_REQUIRED");
  }
  if (!gatewayPublicKey || !gatewayKeyId) return fail("PERMIT_KEY_UNPINNED");
  const { signature, ...core } = permit;
  if (core.version !== PERMIT_VERSION || core.type !== "ApprovalPermit") {
    return fail("PERMIT_INVALID");
  }
  if (typeof core.permit_id !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(core.permit_id)) {
    return fail("PERMIT_INVALID", "bad permit_id");
  }
  if (core.gateway_key_id !== gatewayKeyId) {
    return fail("PERMIT_KEY_MISMATCH");
  }
  if (core.policy_fingerprint !== policyFingerprint) {
    return fail("PERMIT_POLICY_MISMATCH");
  }
  if (!Number.isSafeInteger(core.issued_at) ||
      !Number.isSafeInteger(core.permit_expiry) ||
      core.permit_expiry <= core.issued_at ||
      core.permit_expiry - core.issued_at > PERMIT_TTL_MS) {
    return fail("PERMIT_INVALID", "bad permit lifetime");
  }
  if (core.issued_at > now + 5_000) return fail("PERMIT_NOT_YET_VALID");
  if (core.permit_expiry <= now) return fail("PERMIT_EXPIRED");
  const binding = {
    intent_id: intent.intent_id,
    intent_hash: intentHash(intent),
    network: intent.network,
    asset: intent.asset,
    recipient: intent.recipient,
    resource: intent.resource,
    amount: intent.amount,
    intent_expiry: intent.expiry,
  };
  for (const [field, expected] of Object.entries(binding)) {
    if (core[field] !== expected) {
      return fail("PERMIT_BINDING_MISMATCH", field);
    }
  }
  if (core.permit_expiry > intent.expiry) {
    return fail("PERMIT_BINDING_MISMATCH", "permit outlives intent");
  }
  let valid = false;
  try {
    valid = typeof signature === "string" && crypto.verify(
      null,
      Buffer.from(permitMessage(core), "utf8"),
      gatewayPublicKey,
      Buffer.from(signature, "base64"),
    );
  } catch {
    valid = false;
  }
  if (!valid) return fail("PERMIT_INVALID_SIGNATURE");
  return { ok: true, permitId: core.permit_id };
}
