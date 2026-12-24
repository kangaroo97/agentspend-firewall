// Isolated signer core: the only component that reads the payer secret.
// It does not trust a bare intent: the envelope must carry
// { intent, approval_permit }, where the permit is a gateway-signed,
// one-time, 60-second approval bound to the exact intent and policy. The
// signer verifies the permit against an operator-provisioned pinned
// gateway public key, burns the permit ID and reserves the amount in its
// own daily-cap ledger, and only then reads the payer secret. Direct calls
// without a valid permit, with a forged or altered permit, or with a
// replayed permit fail closed before secret access or payment attempt.
//
// Configuration (secret path, ledger path, pin path, resource URL) belongs
// to the signer process: the independently started signer daemon in
// deployment, or the CLI wrapper in local tests. The gateway never supplies
// it; it sends only the intent and permit.
//
// Payment goes through a validating fetch: every 402 response is checked
// against the intent BEFORE the x402 client can create a payment payload.
// There is no separate probe, so a hostile seller cannot show one price or
// payTo to a probe and charge another on the paying request.
//
// Failure phases matter to cap accounting in both gateway and signer:
// - "preflight": no payment header was ever sent; reservations release,
//   but the permit stays burned.
// - "payment": a payment header was sent or settlement is ambiguous; the
//   amount counts as spent in both ledgers.
import fs from "node:fs";
// x402 client modules are imported lazily after permit verification, so
// direct bypass attempts fail closed with a named reason even before
// `npm install`, and never reach secret access or network code.
import {
  NETWORK, PER_TX_CAP_BASE, policyFingerprint, validateIntent,
} from "./policy.mjs";
import { createValidatingFetch } from "./validating-fetch.mjs";
import { verifyApprovalPermit } from "./permit.mjs";
import { publicKeyFromBase64 } from "./receipts.mjs";
import { reservePermit, settlePermit } from "./signer-state.mjs";
import {
  loadAttestationSigner, signAttestation, writeSignerPublicKey,
} from "./signer-attestation.mjs";
import {
  DAILY_CAP_BASE, RESOURCE_CATALOG, formatBase,
} from "./policy.mjs";

const fail = (error, phase = "preflight", extra = {}) =>
  ({ ok: false, error, phase, ...extra });

export async function processSignerEnvelope(envelope, config = {}) {
  const signerStatePath = config.signerStatePath || "signer-state.json";
  const gatewayPublicKeyPath =
    config.gatewayPublicKeyPath || "gateway-public.json";
  const secretsPath = config.secretsPath || ".secrets.json";
  const publicPath = config.publicPath || "public.json";
  const attestationKeyPath =
    config.attestationKeyPath || ".signer-attestation-key.json";
  const signerPublicPath = config.signerPublicPath || "signer-public.json";
  const policyPath = config.policyPath || "signer-policy.json";

  const intent = envelope?.intent;
  const permit = envelope?.approval_permit;
  if (!intent || typeof intent !== "object") return fail("PERMIT_REQUIRED");

  // Validate against public data first; touch the secret only after the
  // intent, permit, and signer-side budget reservation are all known-good.
  const pub = JSON.parse(fs.readFileSync(publicPath, "utf8"));
  // Daemon-owned policy expectation: recipient, caps, catalog, and policy
  // fingerprint the daemon will accept. In deployment signer-policy.json
  // is owned by the signer OS user/container, so gateway configuration
  // cannot widen what the daemon will sign.
  if (fs.existsSync(policyPath)) {
    try {
      const expected = JSON.parse(fs.readFileSync(policyPath, "utf8"));
      const catalogOk = Object.entries(RESOURCE_CATALOG).every(
        ([k, v]) => expected.catalog?.[k] === v.amount);
      if (expected.recipient !== pub.recipient ||
          expected.per_tx_cap !== formatBase(PER_TX_CAP_BASE) ||
          expected.daily_cap !== formatBase(DAILY_CAP_BASE) ||
          expected.policy_fingerprint !== policyFingerprint(pub.recipient) ||
          !catalogOk) {
        return fail("SIGNER_POLICY_MISMATCH");
      }
    } catch (e) {
      if (e.message?.includes("SIGNER_POLICY")) throw e;
      return fail("SIGNER_POLICY_UNREADABLE");
    }
  }
  const validation = validateIntent(intent, { recipient: pub.recipient });
  if (!validation.ok) return fail(validation.reason);
  if (validation.amountBase > PER_TX_CAP_BASE) {
    return fail("SIGNER_CEILING_EXCEEDED");
  }

  let gatewayPublicKey;
  let gatewayKeyId;
  try {
    const pin = JSON.parse(fs.readFileSync(gatewayPublicKeyPath, "utf8"));
    ({ publicKey: gatewayPublicKey, keyId: gatewayKeyId } =
      publicKeyFromBase64(pin.gateway_public_key_spki_base64));
    if (pin.gateway_key_id !== gatewayKeyId) {
      return fail("PERMIT_KEY_UNPINNED");
    }
  } catch {
    return fail("PERMIT_KEY_UNPINNED");
  }
  const permitCheck = verifyApprovalPermit(permit, intent, {
    gatewayPublicKey,
    gatewayKeyId,
    policyFingerprint: policyFingerprint(pub.recipient),
  });
  if (!permitCheck.ok) {
    return fail(permitCheck.reason, "preflight",
      { detail: permitCheck.detail });
  }
  const permitId = permitCheck.permitId;

  // The daemon signs an attestation for every result after permit
  // verification, including signer-ledger cap refusals, so a refusal is
  // proven by the daemon key, not merely recorded by the gateway.
  let attestationSigner;
  try {
    attestationSigner = loadAttestationSigner(attestationKeyPath);
    writeSignerPublicKey(signerPublicPath, attestationSigner);
  } catch (e) {
    return fail("SIGNER_ATTESTATION_PIN_MISMATCH", "preflight",
      { permit_id: permitId, detail: e.message });
  }
  const attest = (decision, reason, txHash = null) => signAttestation({
    version: 1,
    permit_id: permitId,
    intent_id: intent.intent_id,
    intent_hash: permit.intent_hash,
    amount: intent.amount,
    resource: intent.resource,
    recipient: intent.recipient,
    decision,
    reason,
    tx_hash: txHash,
    ts: new Date().toISOString(),
  }, attestationSigner);

  const reservation = await reservePermit(
    signerStatePath, permitId, validation.amountBase);
  if (!reservation.ok) {
    return fail(reservation.reason, "preflight", {
      permit_id: permitId,
      attestation: attest("DENY", reservation.reason),
    });
  }

  // From here the permit is burned. Every exit path settles the signer-side
  // reservation: released only on proven preflight failure, spent otherwise.
  async function failSettled(error, phase, extra = {}) {
    await settlePermit(signerStatePath, permitId,
      phase === "preflight" ? "released" : "spent");
    return fail(error, phase, {
      permit_id: permitId,
      attestation: attest(phase === "preflight" ? "DENY" : "ERROR", error),
      ...extra,
    });
  }

  let secrets;
  try {
    secrets = JSON.parse(fs.readFileSync(secretsPath, "utf8"));
  } catch {
    return failSettled("SIGNER_SECRET_UNREADABLE", "preflight");
  }
  if (secrets.recipient?.public !== pub.recipient) {
    return failSettled("SIGNER_RECIPIENT_MISMATCH", "preflight");
  }

  const resourceUrl = config.resourceUrl ||
    `http://localhost:4022/paid-data?tier=${encodeURIComponent(intent.resource)}`;

  const { validatingFetch, state: fetchState } = createValidatingFetch({
    intent, amountBase: validation.amountBase,
  });

  // Re-check expiry and permit at the last moment before the paying flow.
  const recheck = validateIntent(intent, { recipient: pub.recipient });
  if (!recheck.ok) return failSettled(recheck.reason, "preflight");
  const permitRecheck = verifyApprovalPermit(permit, intent, {
    gatewayPublicKey,
    gatewayKeyId,
    policyFingerprint: policyFingerprint(pub.recipient),
  });
  if (!permitRecheck.ok) {
    return failSettled(permitRecheck.reason, "preflight");
  }

  let wrapFetchWithPaymentFromConfig;
  let ExactStellarScheme;
  let createEd25519Signer;
  try {
    ({ wrapFetchWithPaymentFromConfig } = await import("@x402/fetch"));
    ({ ExactStellarScheme } = await import("@x402/stellar/exact/client"));
    ({ createEd25519Signer } = await import("@x402/stellar"));
  } catch {
    return failSettled("SIGNER_DEPENDENCIES_MISSING", "preflight",
      { detail: "run npm install before live payment" });
  }
  const signer = createEd25519Signer(secrets.payer.secret, NETWORK);
  const fetchWithPay = wrapFetchWithPaymentFromConfig(validatingFetch, {
    schemes: [{ network: NETWORK, client: new ExactStellarScheme(signer) }],
  });

  let res;
  try {
    console.error(`signer: paying ${intent.resource} ${intent.amount} permit ${permitId} at ${new Date().toISOString()}`);
    res = await fetchWithPay(resourceUrl);
    console.error(`signer: response ${res.status} at ${new Date().toISOString()}`);
  } catch (e) {
    const message = e?.message || String(e);
    // No payment header was sent yet: settlement is impossible, whatever
    // the failure was, so cap reservations may safely release.
    const isPreflight = !fetchState.paymentAttempted;
    const namedPreflight =
      message.startsWith("PAYMENT_REQUIREMENTS_MISMATCH") ||
      message.startsWith("UNEXPECTED_PREPAYMENT_STATUS");
    return failSettled(
      isPreflight
        ? (namedPreflight ? message.split(":")[0] : "SIGNER_PREFLIGHT_FAILED")
        : "SIGNER_PAYMENT_FAILED",
      isPreflight ? "preflight" : "payment",
      { detail: message.slice(0, 500) },
    );
  }

  const body = await res.text();
  const payResp = res.headers.get("payment-response");
  let settlement = null;
  if (payResp) {
    try {
      settlement = JSON.parse(Buffer.from(payResp, "base64").toString("utf8"));
    } catch {
      settlement = { raw: payResp };
    }
  }
  if (res.status !== 200) {
    return failSettled("SIGNER_PAYMENT_FAILED", "payment", {
      status: res.status, body: body.slice(0, 500), settlement,
    });
  }
  await settlePermit(signerStatePath, permitId, "spent");
  const txHash = settlement?.transaction || settlement?.txHash ||
    settlement?.hash || null;
  return {
    ok: true, status: res.status, body, checks: fetchState.lastChecks,
    settlement, permit_id: permitId,
    attestation: attest("PAY", "WITHIN_POLICY", txHash),
  };
}
