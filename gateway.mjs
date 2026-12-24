// Policy gateway: validates intents, fail closed, spawns isolated signer.
// Holds no payment secret; its only key is the dedicated receipt-signing
// key. When the signer runs under a separate OS user or container that owns
// the payer secret and its ledger, the agent and gateway together cannot
// move funds without a policy-approved permit.
// Policy versioned + fingerprinted; state persistent; every decision is
// appended to the signed receipt hash chain before the response is sent.
//
// Daily-cap safety: an approved amount is RESERVED synchronously, before the
// signer is spawned, so concurrent intents cannot each pass the cap check.
// The reservation is released only when the signer proves it failed before
// any payment attempt (phase "preflight"). A payment-phase failure, timeout,
// or unparseable signer output is treated as possibly settled: the reserved
// amount counts as spent. Fail closed, never double-spend the cap.
import express from "express";
import fs from "node:fs";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import {
  PER_TX_CAP_BASE, DAILY_CAP_BASE, buildPolicy, policyFingerprint,
  parseDecimalToBase, formatBase, isValidIntentId, validateIntent,
} from "./policy.mjs";
import { ReceiptChain, loadReceiptSigner } from "./receipts.mjs";
import { createApprovalPermit } from "./permit.mjs";
import { buildSignerEnv } from "./signer-env.mjs";

const PORT = Number(process.env.PORT || 4021);
const STATE_PATH = process.env.STATE_PATH || "state.json";
const SIGNER_PATH = process.env.SIGNER_PATH || "signer.mjs";
const RECEIPTS_PATH = process.env.RECEIPTS_PATH || "receipts.jsonl";
const RECEIPT_KEY_PATH = process.env.RECEIPT_KEY_PATH || ".receipt-key.json";
const GATEWAY_PUBLIC_KEY_PATH =
  process.env.GATEWAY_PUBLIC_KEY_PATH || "gateway-public.json";
const GATEWAY_API_KEY = process.env.GATEWAY_API_KEY || null;
const ALLOW_UNAUTHENTICATED_LOCAL =
  process.env.ALLOW_UNAUTHENTICATED_LOCAL === "1";
if (!GATEWAY_API_KEY && !ALLOW_UNAUTHENTICATED_LOCAL) {
  throw new Error(
    "GATEWAY_API_KEY is required; set ALLOW_UNAUTHENTICATED_LOCAL=1 only " +
    "for an explicitly local test/demo gateway");
}
const SIGNER_TIMEOUT_MS = 60_000;

const recipient = JSON.parse(fs.readFileSync("public.json", "utf8")).recipient;
const policy = buildPolicy(recipient);
const fingerprint = policyFingerprint(recipient);

// Loading verifies any existing chain; a tampered receipts file stops the
// gateway from starting rather than extending a broken history.
const receiptSigner = loadReceiptSigner(RECEIPT_KEY_PATH);
// The gateway public-key pin is provisioned by the operator with
// `npm run provision:pin`, never written by the gateway itself. The signer
// reads only that deployment file, never a caller-supplied key. If the pin
// is missing or names a different key, refuse to start: rotation is a
// deliberate operator action (provision-pin.mjs --rotate), not a silent
// swap. ALLOW_GATEWAY_WRITE_PIN=1 exists only for explicitly local tests.
{
  if (fs.existsSync(GATEWAY_PUBLIC_KEY_PATH)) {
    const existing = JSON.parse(fs.readFileSync(GATEWAY_PUBLIC_KEY_PATH, "utf8"));
    if (existing.gateway_key_id !== receiptSigner.keyId) {
      throw new Error(
        `gateway public key pin mismatch: ${GATEWAY_PUBLIC_KEY_PATH} names ` +
        `${existing.gateway_key_id}, receipt key is ${receiptSigner.keyId}; ` +
        "rotate deliberately with: node provision-pin.mjs --rotate");
    }
  } else if (process.env.ALLOW_GATEWAY_WRITE_PIN === "1") {
    fs.writeFileSync(GATEWAY_PUBLIC_KEY_PATH, JSON.stringify({
      gateway_public_key_spki_base64: receiptSigner.publicKeyBase64,
      gateway_key_id: receiptSigner.keyId,
      policy_fingerprint: fingerprint,
    }, null, 2));
  } else {
    throw new Error(
      `gateway public key pin missing: ${GATEWAY_PUBLIC_KEY_PATH}; ` +
      "provision it as the operator first: npm run provision:pin");
  }
}
const receiptChain = new ReceiptChain({
  path: RECEIPTS_PATH,
  signer: receiptSigner,
  policyFingerprint: fingerprint,
});

const todayUtc = () => new Date().toISOString().slice(0, 10);

function loadState() {
  const today = todayUtc();
  let raw = {};
  if (fs.existsSync(STATE_PATH)) {
    raw = JSON.parse(fs.readFileSync(STATE_PATH, "utf8"));
  }
  // Migrate the v1 state shape ({ spentToday: "0.0500000", day }) in place.
  let spentTodayBase = 0n;
  if (typeof raw.spentTodayBase === "string" && /^\d+$/.test(raw.spentTodayBase)) {
    spentTodayBase = BigInt(raw.spentTodayBase);
  } else if (raw.day === today && typeof raw.spentToday === "string") {
    spentTodayBase = parseDecimalToBase(raw.spentToday, { allowZero: true }) ?? 0n;
  }
  const reservedBase =
    typeof raw.reservedBase === "string" && /^\d+$/.test(raw.reservedBase)
      ? BigInt(raw.reservedBase)
      : 0n;
  return {
    seen: new Set(Array.isArray(raw.seen) ? raw.seen.filter(isValidIntentId) : []),
    // A new UTC day resets spent. Reservations survive rollover and keep
    // counting against the cap until their outcome is known.
    day: today,
    spentTodayBase: raw.day === today ? spentTodayBase : 0n,
    reservedBase,
    reservations:
      raw.reservations && typeof raw.reservations === "object" ? raw.reservations : {},
  };
}

const state = loadState();

function save() {
  const serializable = {
    seen: [...state.seen],
    day: state.day,
    spentTodayBase: state.spentTodayBase.toString(),
    reservedBase: state.reservedBase.toString(),
    reservations: state.reservations,
  };
  const tmp = `${STATE_PATH}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(serializable, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, STATE_PATH);
}

function rolloverIfNeeded() {
  const today = todayUtc();
  if (state.day !== today) {
    state.day = today;
    state.spentTodayBase = 0n;
    save();
  }
}

// Synchronous check-and-reserve: no await between the cap check and the
// reservation, so parallel requests serialize through this function.
function reserve(intentId, amountBase) {
  rolloverIfNeeded();
  if (state.spentTodayBase + state.reservedBase + amountBase > DAILY_CAP_BASE) {
    return false;
  }
  state.reservedBase += amountBase;
  state.reservations[intentId] = {
    amountBase: amountBase.toString(),
    day: state.day,
    ts: new Date().toISOString(),
  };
  save();
  return true;
}

// outcome "spent": settlement happened or cannot be ruled out.
// outcome "released": signer proved no payment was attempted.
function settleReservation(intentId, outcome) {
  const reservation = state.reservations[intentId];
  if (!reservation) return;
  const amountBase = BigInt(reservation.amountBase);
  state.reservedBase = state.reservedBase > amountBase
    ? state.reservedBase - amountBase
    : 0n;
  delete state.reservations[intentId];
  rolloverIfNeeded();
  if (outcome === "spent" && reservation.day === state.day) {
    state.spentTodayBase += amountBase;
  }
  save();
}

async function runSignerDaemon(intent, permit) {
  // Deployment mode: the signer daemon was started independently by the
  // operator and owns its secret, ledger, pin, and resource config. The
  // gateway knows only SIGNER_URL and the daemon token, and sends only
  // the intent and permit. It holds no signer command or state path.
  try {
    const res = await fetch(process.env.SIGNER_URL, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(process.env.SIGNER_DAEMON_TOKEN
          ? { "x-signer-token": process.env.SIGNER_DAEMON_TOKEN } : {}),
      },
      body: JSON.stringify({ intent, approval_permit: permit }),
      signal: AbortSignal.timeout(SIGNER_TIMEOUT_MS),
    });
    const text = await res.text();
    return { code: res.status, out: text, err: "", timedOut: false };
  } catch (e) {
    const timedOut = e.name === "TimeoutError" || e.name === "AbortError";
    return { spawnError: e.message, out: "", err: e.message, timedOut };
  }
}

function runSigner(intent, permit) {
  if (process.env.SIGNER_URL) return runSignerDaemon(intent, permit);
  return new Promise((resolve) => {
    // Local-test spawn mode only. Deployment uses SIGNER_URL with the
    // independently started signer daemon, so gateway configuration never
    // chooses the signer command or ledger path.
    let command = ["node", SIGNER_PATH];
    if (process.env.SIGNER_COMMAND_JSON) {
      command = JSON.parse(process.env.SIGNER_COMMAND_JSON);
      if (!Array.isArray(command) || command.length === 0 ||
          command.some((part) => typeof part !== "string")) {
        return resolve({ spawnError: "invalid SIGNER_COMMAND_JSON", out: "", err: "" });
      }
    }
    const signer = spawn(command[0], command.slice(1), {
      stdio: ["pipe", "pipe", "pipe"],
      // Allowlisted environment only. Signer-owned paths and resource URL
      // are set by the signer wrapper/user/container, not inherited from
      // the gateway, so the gateway cannot reset the signer ledger.
      env: buildSignerEnv(process.env, GATEWAY_PUBLIC_KEY_PATH),
    });
    let out = "";
    let err = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      signer.kill("SIGKILL");
    }, SIGNER_TIMEOUT_MS);
    signer.stdout.on("data", (d) => { out += d; });
    signer.stderr.on("data", (d) => { err += d; });
    signer.on("error", (e) => {
      clearTimeout(timer);
      resolve({ spawnError: e.message, out, err, timedOut });
    });
    signer.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, out, err, timedOut });
    });
    signer.stdin.end(JSON.stringify({ intent, approval_permit: permit }));
  });
}

// Every decision is chained and signed before the response leaves. If the
// receipt cannot be written, the caller gets an explicit ERROR instead of
// an unrecorded decision; a settled PAY still reports its tx hash.
function decisionResponse(res, intent, decision, reason,
  { txHash = null, settlementSuccess = null, permitId = null,
    signerAttestation = null, extra = {} } = {}) {
  let receipt;
  try {
    receipt = receiptChain.append({
      intent,
      decision,
      reason,
      txHash,
      settlementSuccess,
      spentToday: formatBase(state.spentTodayBase),
      reserved: formatBase(state.reservedBase),
      permitId,
      signerAttestation,
    });
  } catch (e) {
    return res.status(500).json({
      decision: "ERROR", reason: "RECEIPT_WRITE_FAILED",
      detail: e.message, tx_hash: txHash, ...extra,
    });
  }
  return res.json({
    intent_id: receipt.intent.intent_id,
    policy_fingerprint: fingerprint,
    ts: receipt.ts,
    decision,
    reason,
    tx_hash: txHash,
    spent_today: receipt.spent_today,
    permit_id: receipt.permit_id,
    receipt_seq: receipt.seq,
    receipt_hash: receipt.receipt_hash,
    prev_hash: receipt.prev_hash,
    receipt,
    ...extra,
  });
}

const app = express();
app.use(express.json());
app.use((err, req, res, next) => {
  if (err?.type === "entity.parse.failed" || err instanceof SyntaxError) {
    return decisionResponse(res, null, "DENY", "INVALID_JSON");
  }
  return next(err);
});

app.get("/health", (req, res) => {
  rolloverIfNeeded();
  res.json({
    ok: true,
    policy_fingerprint: fingerprint,
    day: state.day,
    spent_today: formatBase(state.spentTodayBase),
    reserved: formatBase(state.reservedBase),
    daily_cap: formatBase(DAILY_CAP_BASE),
    per_tx_cap: formatBase(PER_TX_CAP_BASE),
    catalog: policy.catalog,
    receipt_count: receiptChain.count,
    receipt_head_hash: receiptChain.headHash,
    receipt_signer_key_id: receiptSigner.keyId,
    receipt_signer_public_key: receiptSigner.publicKeyBase64,
    approval_permit_required: true,
    signer_mode: process.env.SIGNER_URL ? "daemon" : "spawn-local-test",
    gateway_key_id: receiptSigner.keyId,
    intent_auth_required: Boolean(GATEWAY_API_KEY) || !ALLOW_UNAUTHENTICATED_LOCAL,
  });
});

app.get("/receipts", (req, res) => res.json(receiptChain.bundle()));
app.get("/receipts/head", (req, res) => res.json({
  count: receiptChain.count,
  head_hash: receiptChain.headHash,
  signer_key_id: receiptSigner.keyId,
  policy_fingerprint: fingerprint,
}));

// Shared-secret auth for the intent API, required by default at startup.
// ALLOW_UNAUTHENTICATED_LOCAL=1 is an explicit local test/demo override.
// The compromised-agent threat model assumes the agent holds this key;
// policy and permits are what bound it. A simple per-IP rate limit keeps
// floods from filling the receipt chain.
const intentHits = new Map();
app.use("/intent", (req, res, next) => {
  const now = Date.now();
  const hits = (intentHits.get(req.ip) || []).filter((t) => now - t < 60_000);
  hits.push(now);
  intentHits.set(req.ip, hits);
  if (hits.length > 120) {
    return res.status(429).json({ decision: "DENY", reason: "RATE_LIMITED" });
  }
  if (GATEWAY_API_KEY) {
    const presented = req.get("x-agentspend-key") || "";
    const a = Buffer.from(presented);
    const b = Buffer.from(GATEWAY_API_KEY);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(401).json({ decision: "DENY", reason: "UNAUTHORIZED" });
    }
  }
  return next();
});

app.post("/intent", async (req, res) => {
  const intent = req.body || {};
  const deny = (reason) => decisionResponse(res, intent, "DENY", reason);
  let reservedIntentId = null;
  try {
    rolloverIfNeeded();
    if (!isValidIntentId(intent.intent_id)) return deny("INVALID_INTENT_ID");
    if (state.seen.has(intent.intent_id)) return deny("REPLAY_OR_MISSING_NONCE");
    // Burn the nonce before any further check: a rejected intent_id can
    // never be retried with different fields.
    state.seen.add(intent.intent_id);
    save();

    const validation = validateIntent(intent, { recipient });
    if (!validation.ok) return deny(validation.reason);
    if (validation.amountBase > PER_TX_CAP_BASE) return deny("PER_TX_CAP_EXCEEDED");
    if (!reserve(intent.intent_id, validation.amountBase)) {
      return deny("DAILY_CAP_EXCEEDED");
    }
    reservedIntentId = intent.intent_id;
    const permit = createApprovalPermit({
      intent, policyFingerprint: fingerprint, gatewaySigner: receiptSigner,
    });

    const run = await runSigner(intent, permit);
    let result = null;
    try {
      result = JSON.parse(run.out.trim().split("\n").pop());
    } catch { /* handled below as unknown settlement */ }

    if (!result || typeof result.ok !== "boolean") {
      settleReservation(reservedIntentId, "spent");
      return decisionResponse(res, intent, "ERROR", "SETTLEMENT_UNKNOWN", {
        permitId: permit.permit_id,
        extra: {
          detail: run.timedOut
            ? `signer timed out; stderr tail: ${run.err.slice(-500)}`
            : (run.out + run.err).slice(0, 500),
        },
      });
    }
    if (result.ok) {
      settleReservation(reservedIntentId, "spent");
      const tx = result.settlement?.transaction ||
        result.settlement?.txHash || result.settlement?.hash || null;
      return decisionResponse(res, intent, "PAY", "WITHIN_POLICY", {
        permitId: permit.permit_id,
        signerAttestation: result.attestation || null,
        txHash: tx,
        settlementSuccess: result.settlement?.success === true,
        extra: { settlement: result.settlement, resource: result.body },
      });
    }
    if (result.phase === "preflight" && !result.settlement) {
      // Signer proved it never attempted payment: safe to release the cap.
      settleReservation(reservedIntentId, "released");
      return decisionResponse(
        res, intent, "DENY", result.error || "SIGNER_PREFLIGHT_DENY",
        { permitId: permit.permit_id,
          signerAttestation: result.attestation || null });
    }
    settleReservation(reservedIntentId, "spent");
    return decisionResponse(
      res, intent, "ERROR", result.error || "SIGNER_PAYMENT_FAILED",
      { permitId: permit.permit_id,
        signerAttestation: result.attestation || null,
        extra: { settlement_unknown: true, detail: result } },
    );
  } catch (e) {
    if (reservedIntentId) settleReservation(reservedIntentId, "spent");
    return decisionResponse(res, intent, "DENY", "FAIL_CLOSED", {
      extra: { detail: e.message },
    });
  }
});

app.listen(PORT, () => console.log(
  `gateway on ${PORT} policy ${fingerprint} ` +
  `receipts ${receiptChain.count} head ${receiptChain.headHash}`,
));
