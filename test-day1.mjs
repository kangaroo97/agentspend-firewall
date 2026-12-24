// Policy acceptance tests for audit findings 1, 2, 3, 4, 5, 6.
// No testnet settlement happens here: gateway tests use stub-signer.mjs and
// signer tests use a local mock resource server. Live settlement is verified
// separately so this suite stays deterministic and free to rerun.
import fs from "node:fs";
import http from "node:http";
import { spawn } from "node:child_process";
import {
  USDC_TESTNET_CONTRACT, parseDecimalToBase, validateIntent,
  validatePaymentRequired,
} from "./policy.mjs";
import { createValidatingFetch } from "./validating-fetch.mjs";
import { policyFingerprint } from "./policy.mjs";
import { loadReceiptSigner } from "./receipts.mjs";
import { createApprovalPermit } from "./permit.mjs";
import * as StellarSdk from "@stellar/stellar-sdk";

const recipient = JSON.parse(fs.readFileSync("public.json", "utf8")).recipient;
let passed = 0;
let failed = 0;
function check(name, condition, detail = "") {
  if (condition) {
    passed += 1;
    console.log(`PASS ${name}`);
  } else {
    failed += 1;
    console.log(`FAIL ${name}${detail ? ` :: ${detail}` : ""}`);
  }
}

const baseIntent = (overrides = {}) => ({
  intent_id: `test-${Math.random().toString(36).slice(2, 10)}`,
  network: "stellar:testnet",
  asset: "USDC-testnet",
  recipient,
  resource: "basic",
  amount: "0.05",
  expiry: Date.now() + 600_000,
  purpose: "day1 test",
  ...overrides,
});

// --- Finding 4: strict amount parsing, no floats ---
for (const bad of ["0.05abc", "1e0", "-0.05", "0.00000001", "", "0", "0.0000000",
                   " 0.05", "0.05 ", ".05", "00.05", 0.05, null, undefined]) {
  check(`parser rejects ${JSON.stringify(bad)}`, parseDecimalToBase(bad) === null);
}
check("parser 0.05 = 500000 base", parseDecimalToBase("0.05") === 500_000n);
check("parser 1.00 = 10000000 base", parseDecimalToBase("1.00") === 10_000_000n);
check("parser 0.0000001 = 1 base", parseDecimalToBase("0.0000001") === 1n);

// --- Findings 1 + 5: catalog binding and mandatory expiry ---
check("valid basic intent", validateIntent(baseIntent(), { recipient }).ok);
check("valid pro intent",
  validateIntent(baseIntent({ resource: "pro", amount: "0.10" }), { recipient }).ok);
check("valid report intent",
  validateIntent(baseIntent({ resource: "report", amount: "1.00" }), { recipient }).ok);
check("enterprise priced above cap still validates as a real price",
  validateIntent(baseIntent({ resource: "enterprise", amount: "5.00" }), { recipient }).ok);
check("amount/resource mismatch denied",
  validateIntent(baseIntent({ resource: "report", amount: "1.01" }), { recipient }).reason ===
    "AMOUNT_RESOURCE_MISMATCH");
check("unknown resource denied",
  validateIntent(baseIntent({ resource: "everything" }), { recipient }).reason ===
    "RESOURCE_UNKNOWN");
const noExpiry = baseIntent();
delete noExpiry.expiry;
check("missing expiry denied",
  validateIntent(noExpiry, { recipient }).reason === "EXPIRY_REQUIRED");
check("expired intent denied",
  validateIntent(baseIntent({ expiry: Date.now() - 1 }), { recipient }).reason === "EXPIRED");
check("expiry too far denied",
  validateIntent(baseIntent({ expiry: Date.now() + 3_600_000 }), { recipient }).reason ===
    "EXPIRY_TOO_FAR");

// --- Finding 3 (unit): payment requirements must match intent exactly ---
const exactAccept = {
  scheme: "exact", network: "stellar:testnet", asset: USDC_TESTNET_CONTRACT,
  payTo: recipient, amount: "500000", maxTimeoutSeconds: 300,
  extra: { areFeesSponsored: true },
};
const intent = baseIntent();
check("exact requirements accepted",
  validatePaymentRequired({ accepts: [exactAccept] }, intent, 500_000n).ok);
check("flipped amount rejected",
  !validatePaymentRequired(
    { accepts: [{ ...exactAccept, amount: "1000000" }] }, intent, 500_000n).ok);
check("flipped payTo rejected",
  !validatePaymentRequired(
    { accepts: [{ ...exactAccept, payTo: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF" }] },
    intent, 500_000n).ok);
check("second accept option rejected",
  !validatePaymentRequired({ accepts: [exactAccept, exactAccept] }, intent, 500_000n).ok);
check("wrong scheme rejected",
  !validatePaymentRequired(
    { accepts: [{ ...exactAccept, scheme: "upto" }] }, intent, 500_000n).ok);

// --- Gateway integration with stub signer ---
const children = [];
async function startGateway(port, statePath) {
  const receiptsPath = `/tmp/agentspend-day1-${process.pid}-${port}-receipts.jsonl`;
  const receiptKeyPath = `/tmp/agentspend-day1-${process.pid}-${port}-receipt-key.json`;
  fs.rmSync(receiptsPath, { force: true });
  fs.rmSync(receiptKeyPath, { force: true });
  // Operator-provisioned pin, as deployment requires: gateway never writes it.
  const pinSigner = loadReceiptSigner(receiptKeyPath);
  fs.writeFileSync(`${receiptsPath}.gateway-public.json`, JSON.stringify({
    gateway_public_key_spki_base64: pinSigner.publicKeyBase64,
    gateway_key_id: pinSigner.keyId,
    policy_fingerprint: policyFingerprint(recipient),
  }));
  const child = spawn("node", ["gateway.mjs"], {
    env: {
      ...process.env, PORT: String(port), STATE_PATH: statePath,
      SIGNER_PATH: "stub-signer.mjs", RECEIPTS_PATH: receiptsPath,
      RECEIPT_KEY_PATH: receiptKeyPath,
      GATEWAY_PUBLIC_KEY_PATH: `${receiptsPath}.gateway-public.json`,
      ALLOW_UNAUTHENTICATED_LOCAL: "1",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  for (let i = 0; i < 50; i += 1) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/health`);
      if (r.ok) return child;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`gateway on ${port} did not start`);
}
async function postIntent(port, body) {
  const r = await fetch(`http://127.0.0.1:${port}/intent`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return r.json();
}
async function health(port) {
  return (await fetch(`http://127.0.0.1:${port}/health`)).json();
}
const tmpState = (name) => {
  const path = `/tmp/agentspend-day1-${process.pid}-${name}.json`;
  fs.rmSync(path, { force: true });
  return path;
};

try {
  // Findings 2, 4, 5, 6 through the real gateway HTTP surface.
  await startGateway(4121, tmpState("main"));
  for (const badAmount of ["0.05abc", "1e0", "-0.05", "0.00000001", ""]) {
    const r = await postIntent(4121, baseIntent({ amount: badAmount }));
    check(`gateway DENY invalid amount ${JSON.stringify(badAmount)}`,
      r.decision === "DENY" && r.reason === "INVALID_AMOUNT", JSON.stringify(r));
  }
  const missingExpiry = baseIntent();
  delete missingExpiry.expiry;
  const rExpiry = await postIntent(4121, missingExpiry);
  check("gateway DENY missing expiry",
    rExpiry.decision === "DENY" && rExpiry.reason === "EXPIRY_REQUIRED", JSON.stringify(rExpiry));
  const rEnterprise = await postIntent(4121,
    baseIntent({ resource: "enterprise", amount: "5.00" }));
  check("gateway DENY enterprise over per-tx cap",
    rEnterprise.decision === "DENY" && rEnterprise.reason === "PER_TX_CAP_EXCEEDED",
    JSON.stringify(rEnterprise));

  const rPreflight = await postIntent(4121,
    baseIntent({ resource: "pro", amount: "0.10", purpose: "preflight-fail" }));
  check("preflight signer failure is DENY",
    rPreflight.decision === "DENY" && rPreflight.reason === "PAYMENT_REQUIREMENTS_MISMATCH",
    JSON.stringify(rPreflight));
  let h = await health(4121);
  check("preflight failure releases reservation",
    h.spent_today === "0" && h.reserved === "0", JSON.stringify(h));

  const concurrent = Array.from({ length: 5 }, () =>
    baseIntent({ resource: "report", amount: "1.00" }));
  const results = await Promise.all(concurrent.map((i) => postIntent(4121, i)));
  const pays = results.filter((r) => r.decision === "PAY").length;
  const dailyDenies = results.filter(
    (r) => r.decision === "DENY" && r.reason === "DAILY_CAP_EXCEEDED").length;
  check("5 concurrent 1.00 intents: exactly 2 PAY", pays === 2, JSON.stringify(results));
  check("5 concurrent 1.00 intents: exactly 3 DAILY_CAP_EXCEEDED",
    dailyDenies === 3, JSON.stringify(results));
  h = await health(4121);
  check("daily cap fully spent, nothing left reserved",
    h.spent_today === "2" && h.reserved === "0", JSON.stringify(h));
  const paidIntent = concurrent[results.findIndex((r) => r.decision === "PAY")];
  const rReplay = await postIntent(4121, paidIntent);
  check("replay of paid intent denied",
    rReplay.decision === "DENY" && rReplay.reason === "REPLAY_OR_MISSING_NONCE",
    JSON.stringify(rReplay));

  // Unknown settlement outcome must count against the cap.
  await startGateway(4122, tmpState("unknown"));
  const rUnknown = await postIntent(4122,
    baseIntent({ resource: "report", amount: "1.00", purpose: "unknown-fail" }));
  check("payment-phase failure is ERROR with settlement_unknown",
    rUnknown.decision === "ERROR" && rUnknown.settlement_unknown === true,
    JSON.stringify(rUnknown));
  h = await health(4122);
  check("unknown outcome counts as spent",
    h.spent_today === "1" && h.reserved === "0", JSON.stringify(h));
  const rSecond = await postIntent(4122, baseIntent({ resource: "report", amount: "1.00" }));
  check("second 1.00 still fits after unknown outcome", rSecond.decision === "PAY",
    JSON.stringify(rSecond));
  const rOver = await postIntent(4122, baseIntent());
  check("basic denied once cap is consumed",
    rOver.decision === "DENY" && rOver.reason === "DAILY_CAP_EXCEEDED", JSON.stringify(rOver));

  // Finding 6: yesterday's spent total does not block today.
  const rolloverPath = tmpState("rollover");
  const yesterday = new Date(Date.now() - 86_400_000).toISOString().slice(0, 10);
  fs.writeFileSync(rolloverPath, JSON.stringify({
    seen: [], day: yesterday, spentTodayBase: "20000000",
    reservedBase: "0", reservations: {},
  }));
  await startGateway(4123, rolloverPath);
  const rRollover = await postIntent(4123, baseIntent());
  check("day rollover resets daily spent", rRollover.decision === "PAY", JSON.stringify(rRollover));
  h = await health(4123);
  check("health shows today with only the new spend",
    h.day === new Date().toISOString().slice(0, 10) && h.spent_today === "0.05",
    JSON.stringify(h));
} finally {
  for (const child of children) child.kill("SIGKILL");
}

// --- Finding 3 (integration): signer vs adversarial resource server ---
function requirementsHeader(amount) {
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    accepts: [{ ...exactAccept, amount }],
  })).toString("base64");
}
// Fresh-clone repeatable: signer tests use a throwaway payer keypair, never
// the operator's .secrets.json.
const testSecretsPath = `/tmp/agentspend-day1-${process.pid}-secrets.json`;
{
  const payer = StellarSdk.Keypair.random();
  const dummyRecipient = StellarSdk.Keypair.random();
  fs.writeFileSync(testSecretsPath, JSON.stringify({
    payer: { public: payer.publicKey(), secret: payer.secret() },
    recipient: { public: recipient, secret: dummyRecipient.secret() },
  }), { mode: 0o600 });
}
const testGatewaySigner = loadReceiptSigner(
  `/tmp/agentspend-day1-${process.pid}-gateway-key.json`);
const testPinPath = `/tmp/agentspend-day1-${process.pid}-gateway-public.json`;
fs.writeFileSync(testPinPath, JSON.stringify({
  gateway_public_key_spki_base64: testGatewaySigner.publicKeyBase64,
  gateway_key_id: testGatewaySigner.keyId,
  policy_fingerprint: policyFingerprint(recipient),
}, null, 2));
function signerEnvelope(intent) {
  return {
    intent,
    approval_permit: createApprovalPermit({
      intent, policyFingerprint: policyFingerprint(recipient),
      gatewaySigner: testGatewaySigner,
    }),
  };
}
async function runSignerAgainstMock(mode) {
  let requests = 0;
  let paymentHeaders = 0;
  const server = http.createServer((req, res) => {
    requests += 1;
    const hasPayment = Boolean(req.headers["payment-signature"] || req.headers["x-payment"]);
    if (hasPayment) paymentHeaders += 1;
    // "flip-first": the very first 402 already charges the pro price for a
    // basic intent. "flip-retry": first 402 is exact, the retry after the
    // payment header flips the price.
    const amount = mode === "flip-first" || hasPayment ? "1000000" : "500000";
    res.writeHead(402, {
      "content-type": "application/json",
      "payment-required": requirementsHeader(amount),
    });
    res.end("{}");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const output = await new Promise((resolve, reject) => {
      const child = spawn("node", ["signer.mjs"], {
        env: {
          ...process.env, SECRETS_PATH: testSecretsPath,
          GATEWAY_PUBLIC_KEY_PATH: testPinPath,
          SIGNER_ATTESTATION_KEY_PATH: `${testSecretsPath}.attestation-key.json`,
          SIGNER_PUBLIC_PATH: `${testSecretsPath}.signer-public.json`,
          SIGNER_STATE_PATH: `/tmp/agentspend-day1-${process.pid}-signer-state.json`,
          RESOURCE_URL: `http://127.0.0.1:${port}/paid-data?tier=basic`,
        },
        stdio: ["pipe", "pipe", "pipe"],
      });
      let out = "";
      let err = "";
      child.stdout.on("data", (d) => { out += d; });
      child.stderr.on("data", (d) => { err += d; });
      child.on("error", reject);
      child.on("close", () => resolve({ out, err }));
      child.stdin.end(JSON.stringify(signerEnvelope(baseIntent())));
    });
    const result = JSON.parse(output.out.trim().split("\n").pop());
    return { result, requests, paymentHeaders };
  } finally {
    server.close();
  }
}

const flipFirst = await runSignerAgainstMock("flip-first");
check("signer DENY when first 402 flips price",
  flipFirst.result.ok === false &&
    flipFirst.result.error === "PAYMENT_REQUIREMENTS_MISMATCH" &&
    flipFirst.result.phase === "preflight",
  JSON.stringify(flipFirst.result));
check("flipped first 402: no payment header ever sent",
  flipFirst.requests === 1 && flipFirst.paymentHeaders === 0,
  JSON.stringify(flipFirst));

// The retry-flip path is tested at the validating-fetch layer directly:
// reaching it through the full signer requires the x402 client to build a
// payment payload against a live Soroban RPC, which would make this suite
// network-dependent. The unit test proves the same guard: an exact first
// 402 passes, a flipped 402 on the payment retry is rejected, and
// paymentAttempted tracks whether a payment header was ever sent.
{
  const vfIntent = baseIntent();
  let call = 0;
  const { validatingFetch, state } = createValidatingFetch({
    intent: vfIntent,
    amountBase: 500_000n,
    fetchImpl: async () => {
      call += 1;
      return new Response("{}", {
        status: 402,
        headers: {
          "content-type": "application/json",
          "payment-required": requirementsHeader(call === 1 ? "500000" : "1000000"),
        },
      });
    },
  });
  const first = await validatingFetch("http://127.0.0.1/paid-data?tier=basic");
  check("validating fetch passes exact first 402",
    first.status === 402 && state.paymentAttempted === false &&
      state.lastChecks?.amount === "500000");
  let retryError = null;
  try {
    await validatingFetch(new Request("http://127.0.0.1/paid-data?tier=basic", {
      headers: { "payment-signature": "test-payload" },
    }));
  } catch (e) {
    retryError = e;
  }
  check("validating fetch rejects flipped 402 on payment retry",
    retryError?.message.startsWith("PAYMENT_REQUIREMENTS_MISMATCH") === true &&
      state.paymentAttempted === true,
    retryError?.message || "no error thrown");

  const free = createValidatingFetch({
    intent: vfIntent,
    amountBase: 500_000n,
    fetchImpl: async () => new Response("free data", { status: 200 }),
  });
  let freeError = null;
  try {
    await free.validatingFetch("http://127.0.0.1/paid-data?tier=basic");
  } catch (e) {
    freeError = e;
  }
  check("validating fetch rejects non-402 before payment",
    freeError?.message.startsWith("UNEXPECTED_PREPAYMENT_STATUS") === true &&
      free.state.paymentAttempted === false,
    freeError?.message || "no error thrown");
}

// Signer ceiling stands alone even if the gateway is bypassed.
const ceilingOutput = await new Promise((resolve, reject) => {
  const child = spawn("node", ["signer.mjs"], {
    env: {
      ...process.env, SECRETS_PATH: testSecretsPath,
      GATEWAY_PUBLIC_KEY_PATH: testPinPath,
      SIGNER_STATE_PATH: `/tmp/agentspend-day1-${process.pid}-signer-state.json`,
      RESOURCE_URL: "http://127.0.0.1:9/unreachable",
    },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "";
  child.stdout.on("data", (d) => { out += d; });
  child.on("error", reject);
  child.on("close", () => resolve(out));
  child.stdin.end(JSON.stringify(signerEnvelope(
    baseIntent({ resource: "enterprise", amount: "5.00" }))));
});
const ceilingResult = JSON.parse(ceilingOutput.trim().split("\n").pop());
check("signer alone DENY enterprise over immutable ceiling",
  ceilingResult.ok === false && ceilingResult.error === "SIGNER_CEILING_EXCEEDED" &&
    ceilingResult.phase === "preflight",
  JSON.stringify(ceilingResult));

console.log(`\nPolicy tests: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
