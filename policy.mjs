// Shared policy primitives for gateway, signer, paid API, and tests.
// All money is handled as BigInt base units (USDC has 7 decimals on Stellar).
// No floating point is ever used for an amount decision.
import crypto from "node:crypto";

export const NETWORK = "stellar:testnet";
export const ASSET_LABEL = "USDC-testnet";
export const USDC_TESTNET_CONTRACT =
  "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
export const USDC_TESTNET_ISSUER =
  "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
export const PER_TX_CAP_BASE = 10_000_000n; // 1.00 USDC
export const DAILY_CAP_BASE = 20_000_000n; // 2.00 USDC
export const MAX_EXPIRY_WINDOW_MS = 15 * 60 * 1000;

// The merchant catalog binds every intent to a priced resource. An agent
// cannot invent an amount: it must name a resource and pay exactly its price.
// "enterprise" is deliberately priced above the policy cap so the over-cap
// DENY path is demonstrable against a real price, not a malformed amount.
export const RESOURCE_CATALOG = Object.freeze({
  basic: Object.freeze({ amount: "0.05", amountBase: 500_000n, label: "Basic data" }),
  pro: Object.freeze({ amount: "0.10", amountBase: 1_000_000n, label: "Pro data" }),
  report: Object.freeze({ amount: "1.00", amountBase: 10_000_000n, label: "Full report" }),
  enterprise: Object.freeze({ amount: "5.00", amountBase: 50_000_000n, label: "Enterprise feed" }),
});

// One canonical policy object shared by gateway and signer. The signer
// recomputes this fingerprint itself and rejects approval permits issued
// for any other policy, so a gateway cannot quietly widen the rules.
export function buildPolicy(recipient) {
  return {
    version: "slice-v4-permit",
    network: NETWORK,
    asset: ASSET_LABEL,
    allowlist: [recipient],
    perTxCap: formatBase(PER_TX_CAP_BASE),
    dailyCap: formatBase(DAILY_CAP_BASE),
    catalog: Object.fromEntries(
      Object.entries(RESOURCE_CATALOG).map(([name, r]) => [name, r.amount]),
    ),
    approvalPermit: "gateway-signed-one-time",
    signerDailyCap: formatBase(DAILY_CAP_BASE),
  };
}

export function policyFingerprint(recipient) {
  const policy = buildPolicy(recipient);
  const canonical = JSON.stringify(policy, Object.keys(policy).sort());
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

const DECIMAL_RE = /^(0|[1-9]\d*)(\.\d{1,7})?$/;
const INTENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/;

export function parseDecimalToBase(value, { allowZero = false } = {}) {
  if (typeof value !== "string" || !DECIMAL_RE.test(value)) return null;
  const [whole, fraction = ""] = value.split(".");
  const base = BigInt(whole) * 10_000_000n + BigInt(fraction.padEnd(7, "0") || "0");
  if (base === 0n && !allowZero) return null;
  return base;
}

export function formatBase(base) {
  const negative = base < 0n;
  const abs = negative ? -base : base;
  const whole = abs / 10_000_000n;
  const fraction = (abs % 10_000_000n).toString().padStart(7, "0").replace(/0+$/, "");
  return `${negative ? "-" : ""}${whole.toString()}${fraction ? `.${fraction}` : ""}`;
}

export function isValidIntentId(value) {
  return typeof value === "string" && INTENT_ID_RE.test(value);
}

// Validates everything about an intent except replay, caps that need state,
// and the signer's immutable ceiling. Returns a stable machine-readable
// reason for every DENY so receipts and tests can assert on it.
export function validateIntent(intent, { recipient, now = Date.now() } = {}) {
  if (!intent || typeof intent !== "object" || Array.isArray(intent)) {
    return { ok: false, reason: "INVALID_INTENT" };
  }
  if (!isValidIntentId(intent.intent_id)) return { ok: false, reason: "INVALID_INTENT_ID" };
  if (intent.network !== NETWORK) return { ok: false, reason: "NETWORK_MISMATCH" };
  if (intent.asset !== ASSET_LABEL) return { ok: false, reason: "ASSET_MISMATCH" };
  if (intent.recipient !== recipient) return { ok: false, reason: "RECIPIENT_NOT_ALLOWLISTED" };
  if (typeof intent.resource !== "string" || !Object.hasOwn(RESOURCE_CATALOG, intent.resource)) {
    return { ok: false, reason: "RESOURCE_UNKNOWN" };
  }
  const amountBase = parseDecimalToBase(intent.amount);
  if (amountBase === null) return { ok: false, reason: "INVALID_AMOUNT" };
  const resource = RESOURCE_CATALOG[intent.resource];
  if (amountBase !== resource.amountBase) {
    return { ok: false, reason: "AMOUNT_RESOURCE_MISMATCH" };
  }
  if (!Number.isSafeInteger(intent.expiry)) return { ok: false, reason: "EXPIRY_REQUIRED" };
  if (intent.expiry <= now) return { ok: false, reason: "EXPIRED" };
  if (intent.expiry > now + MAX_EXPIRY_WINDOW_MS) return { ok: false, reason: "EXPIRY_TOO_FAR" };
  if (intent.purpose !== undefined &&
      (typeof intent.purpose !== "string" || intent.purpose.length > 200)) {
    return { ok: false, reason: "INVALID_PURPOSE" };
  }
  return { ok: true, amountBase, resource };
}

// The signer signs only if the server's payment requirements are exactly the
// approved intent: one accept option, exact scheme, network, asset contract,
// payee, and amount in base units. Anything else is a mismatch, including a
// second accept option the x402 client might otherwise select.
export function validatePaymentRequired(requirements, intent, amountBase) {
  const mismatch = (detail) => ({ ok: false, reason: "PAYMENT_REQUIREMENTS_MISMATCH", detail });
  if (!requirements || typeof requirements !== "object") return mismatch("missing requirements");
  if (!Array.isArray(requirements.accepts) || requirements.accepts.length !== 1) {
    return mismatch("expected exactly one accept option");
  }
  const accept = requirements.accepts[0] || {};
  if (accept.scheme !== "exact") return mismatch(`scheme ${accept.scheme}`);
  if (accept.network !== NETWORK) return mismatch(`network ${accept.network}`);
  if (accept.asset !== USDC_TESTNET_CONTRACT) return mismatch(`asset ${accept.asset}`);
  if (accept.payTo !== intent.recipient) return mismatch("payTo does not match intent recipient");
  if (typeof accept.amount !== "string" || !/^\d+$/.test(accept.amount)) {
    return mismatch("amount is not an integer string");
  }
  if (BigInt(accept.amount) !== amountBase) {
    return mismatch(`amount ${accept.amount} != intent ${amountBase.toString()}`);
  }
  return { ok: true, accept };
}

export function validatePaymentRequiredHeader(header, intent, amountBase) {
  if (!header) {
    return { ok: false, reason: "PAYMENT_REQUIREMENTS_MISMATCH", detail: "missing PAYMENT-REQUIRED header" };
  }
  let requirements;
  try {
    requirements = JSON.parse(Buffer.from(header, "base64").toString("utf8"));
  } catch {
    return { ok: false, reason: "PAYMENT_REQUIREMENTS_MISMATCH", detail: "unparseable PAYMENT-REQUIRED header" };
  }
  return validatePaymentRequired(requirements, intent, amountBase);
}
