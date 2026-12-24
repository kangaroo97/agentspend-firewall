// Tamper-evident decision receipts.
//
// Every gateway decision (PAY, DENY, ERROR) becomes one receipt in an
// append-only hash chain:
// - each receipt commits to the previous receipt hash, so editing, dropping,
//   or reordering a receipt breaks every later link;
// - each receipt is signed with a dedicated Ed25519 receipt key held by the
//   gateway (separate from the payer secret, which the gateway never sees),
//   so a rewritten chain cannot be re-signed without that key;
// - the chain head can be anchored in a Stellar testnet transaction memo
//   (anchor-head.mjs), giving anyone an external timestamped commitment to
//   compare against.
//
// Honest limit: this proves receipts were issued by the gateway key holder
// and have not changed since. It does not prove the gateway's decision was
// correct. PAY receipts therefore carry the settlement tx hash so a verifier
// can cross-check amount and recipient on Horizon (verify-receipts.mjs).
import fs from "node:fs";
import crypto from "node:crypto";

export const RECEIPT_VERSION = 1;
const DOMAIN = "agentspend-firewall:receipt:v1";
export const GENESIS_HASH = crypto.createHash("sha256")
  .update(`${DOMAIN}:genesis`).digest("hex");

// Deterministic JSON: object keys sorted recursively, arrays preserved.
// Only JSON values are allowed; anything else throws instead of being
// silently dropped, because a dropped field would not be committed to.
export function canonicalJson(value) {
  if (value === null) return "null";
  if (typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non-finite number in receipt");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  throw new Error(`unsupported receipt value type: ${typeof value}`);
}

export function receiptMessage(core) {
  return `${DOMAIN}\n${canonicalJson(core)}`;
}

export function receiptHash(core) {
  return crypto.createHash("sha256").update(receiptMessage(core)).digest("hex");
}

function keyIdFromPublicDer(der) {
  return crypto.createHash("sha256").update(der).digest("hex");
}

// Loads the gateway's receipt-signing key, generating it on first use.
// The private key file is chmod 600 and is never printed or exported;
// only the public key and its fingerprint leave this module.
export function loadReceiptSigner(keyPath) {
  let privateKey;
  if (fs.existsSync(keyPath)) {
    const stored = JSON.parse(fs.readFileSync(keyPath, "utf8"));
    privateKey = crypto.createPrivateKey({
      key: Buffer.from(stored.private_key_pkcs8_base64, "base64"),
      format: "der",
      type: "pkcs8",
    });
  } else {
    ({ privateKey } = crypto.generateKeyPairSync("ed25519"));
    const der = privateKey.export({ format: "der", type: "pkcs8" });
    fs.writeFileSync(
      keyPath,
      JSON.stringify({ private_key_pkcs8_base64: der.toString("base64") }, null, 2),
      { mode: 0o600 },
    );
    fs.chmodSync(keyPath, 0o600);
  }
  const publicKey = crypto.createPublicKey(privateKey);
  const publicDer = publicKey.export({ format: "der", type: "spki" });
  return {
    privateKey,
    publicKey,
    publicKeyBase64: publicDer.toString("base64"),
    keyId: keyIdFromPublicDer(publicDer),
  };
}

export function publicKeyFromBase64(base64) {
  const der = Buffer.from(base64, "base64");
  return {
    publicKey: crypto.createPublicKey({ key: der, format: "der", type: "spki" }),
    keyId: keyIdFromPublicDer(der),
  };
}

export function signReceiptCore(core, signer) {
  const hash = receiptHash(core);
  const signature = crypto.sign(null, Buffer.from(receiptMessage(core), "utf8"),
    signer.privateKey);
  return {
    ...core,
    receipt_hash: hash,
    signer_key_id: signer.keyId,
    signature: signature.toString("base64"),
  };
}

export function verifyReceiptSignature(receipt, publicKey) {
  const { receipt_hash, signer_key_id, signature, ...core } = receipt;
  if (receiptHash(core) !== receipt_hash) return false;
  try {
    return crypto.verify(
      null,
      Buffer.from(receiptMessage(core), "utf8"),
      publicKey,
      Buffer.from(signature, "base64"),
    );
  } catch {
    return false;
  }
}

// Receipts bind exactly what was requested, sanitized to primitives so a
// hostile intent cannot smuggle nested objects or huge strings into the log.
export function sanitizeIntent(intent) {
  const str = (v) => (typeof v === "string" ? v.slice(0, 256) : null);
  const source = intent && typeof intent === "object" ? intent : {};
  return {
    intent_id: str(source.intent_id),
    network: str(source.network),
    asset: str(source.asset),
    recipient: str(source.recipient),
    resource: str(source.resource),
    amount: str(source.amount),
    expiry: Number.isSafeInteger(source.expiry) ? source.expiry : null,
    purpose: str(source.purpose),
  };
}

// Append-only JSONL chain. Appends are synchronous: in the gateway's single
// event loop there is no await between reading the head and writing the next
// receipt, so concurrent intents cannot fork the chain.
export class ReceiptChain {
  constructor({ path, signer, policyFingerprint }) {
    this.path = path;
    this.signer = signer;
    this.policyFingerprint = policyFingerprint;
    this.receipts = [];
    if (fs.existsSync(path)) {
      const lines = fs.readFileSync(path, "utf8").split("\n").filter(Boolean);
      this.receipts = lines.map((line) => JSON.parse(line));
      const check = verifyChain(this.receipts, signer.publicKey, signer.keyId);
      if (!check.ok) {
        // Refuse to extend a broken chain: appending would launder tampering
        // into a longer, apparently valid history.
        throw new Error(`existing receipt chain invalid: ${check.errors.join("; ")}`);
      }
    }
  }

  get count() {
    return this.receipts.length;
  }

  get headHash() {
    return this.receipts.length
      ? this.receipts[this.receipts.length - 1].receipt_hash
      : GENESIS_HASH;
  }

  append({ intent, decision, reason, txHash, settlementSuccess, spentToday, reserved, permitId = null, signerAttestation = null }) {
    const core = {
      version: RECEIPT_VERSION,
      seq: this.receipts.length + 1,
      ts: new Date().toISOString(),
      intent: sanitizeIntent(intent),
      policy_fingerprint: this.policyFingerprint,
      decision,
      reason,
      tx_hash: txHash ?? null,
      settlement_success: settlementSuccess ?? null,
      spent_today: spentToday ?? null,
      reserved: reserved ?? null,
      permit_id: typeof permitId === "string" ? permitId : null,
      signer_attestation:
        signerAttestation && typeof signerAttestation === "object"
          ? signerAttestation : null,
      prev_hash: this.headHash,
    };
    const receipt = signReceiptCore(core, this.signer);
    fs.appendFileSync(this.path, `${JSON.stringify(receipt)}\n`, { mode: 0o600 });
    this.receipts.push(receipt);
    return receipt;
  }

  bundle() {
    let daemonPublic = {};
    try {
      const record = JSON.parse(fs.readFileSync(
        process.env.SIGNER_PUBLIC_PATH || "signer-public.json", "utf8"));
      daemonPublic = {
        signer_attestation_public_key_spki_base64:
          record.signer_attestation_public_key_spki_base64,
        signer_attestation_key_id: record.signer_attestation_key_id,
      };
    } catch { /* no daemon attestation key provisioned yet */ }
    return {
      ...daemonPublic,
      version: RECEIPT_VERSION,
      exported_at: new Date().toISOString(),
      policy_fingerprint: this.policyFingerprint,
      signer_public_key_spki_base64: this.signer.publicKeyBase64,
      signer_key_id: this.signer.keyId,
      genesis_hash: GENESIS_HASH,
      head_hash: this.headHash,
      count: this.count,
      receipts: this.receipts,
    };
  }
}

// Structural verification shared by chain loading and the standalone
// verifier: sequence, links, hashes, signatures, and decision invariants.
export function verifyChain(receipts, publicKey, expectedKeyId = null) {
  const errors = [];
  if (!Array.isArray(receipts)) return { ok: false, errors: ["receipts is not an array"] };
  let prevHash = GENESIS_HASH;
  let policyFingerprint = null;
  const seenIntentIds = new Set();
  receipts.forEach((receipt, index) => {
    const at = `receipt[${index}] seq=${receipt?.seq}`;
    if (!receipt || typeof receipt !== "object") {
      errors.push(`${at}: not an object`);
      return;
    }
    if (receipt.version !== RECEIPT_VERSION) errors.push(`${at}: bad version`);
    if (receipt.seq !== index + 1) errors.push(`${at}: seq out of order`);
    if (receipt.prev_hash !== prevHash) errors.push(`${at}: prev_hash link broken`);
    if (expectedKeyId && receipt.signer_key_id !== expectedKeyId) {
      errors.push(`${at}: signer_key_id mismatch`);
    }
    if (!verifyReceiptSignature(receipt, publicKey)) {
      errors.push(`${at}: hash or signature invalid`);
    }
    if (policyFingerprint === null) policyFingerprint = receipt.policy_fingerprint;
    if (receipt.policy_fingerprint !== policyFingerprint) {
      errors.push(`${at}: policy_fingerprint changed mid-chain`);
    }
    if (!["PAY", "DENY", "ERROR"].includes(receipt.decision)) {
      errors.push(`${at}: unknown decision ${receipt.decision}`);
    }
    if (receipt.decision === "PAY" && !/^[0-9a-f]{64}$/.test(receipt.tx_hash || "")) {
      errors.push(`${at}: PAY without a valid tx_hash`);
    }
    if (receipt.decision === "DENY" && receipt.tx_hash !== null) {
      errors.push(`${at}: DENY carries a tx_hash`);
    }
    if (Number.isNaN(Date.parse(receipt.ts))) errors.push(`${at}: unparseable ts`);
    const intentId = receipt.intent?.intent_id;
    if (typeof intentId === "string" && /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(intentId)) {
      if (seenIntentIds.has(intentId) &&
          !(receipt.decision === "DENY" && receipt.reason === "REPLAY_OR_MISSING_NONCE")) {
        errors.push(`${at}: duplicate intent_id not denied as replay`);
      }
      seenIntentIds.add(intentId);
    }
    prevHash = receipt.receipt_hash;
  });
  return {
    ok: errors.length === 0,
    errors,
    count: receipts.length,
    headHash: receipts.length ? receipts[receipts.length - 1].receipt_hash : GENESIS_HASH,
    policyFingerprint,
  };
}
