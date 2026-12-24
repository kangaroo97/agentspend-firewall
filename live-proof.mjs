// Live proof run: direct-signer bypass attempts, real testnet PAY receipts
// with gateway-signed permits, adversarial DENY receipts in one signed hash
// chain, exported and verified four ways: locally (chain + signatures), on
// Horizon (PAY amount/recipient effects), payer-side completeness (every
// outgoing payer USDC debit in the window matches exactly one PAY receipt),
// and against a Stellar anchor transaction committing to the chain head.
import fs from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { parseDecimalToBase, formatBase } from "./policy.mjs";
import {
  verifyBundle, verifyPayReceiptsOnHorizon, verifyAnchor,
  verifyPayerCompleteness,
} from "./verify-receipts.mjs";

const pub = JSON.parse(fs.readFileSync("public.json", "utf8"));
const horizon = "https://horizon-testnet.stellar.org";
const children = [];
const evidence = { ts: new Date().toISOString(), cases: [], assertions: [] };
let failures = 0;
function assert(name, condition, detail = "") {
  evidence.assertions.push({ name, pass: Boolean(condition), detail });
  console.log(`${condition ? "PASS" : "FAIL"} ${name}${detail ? ` :: ${detail}` : ""}`);
  if (!condition) failures += 1;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function usdcBalanceBase(account) {
  for (let attempt = 0; attempt < 8; attempt += 1) {
    try {
      const res = await fetch(`${horizon}/accounts/${account}`,
        { signal: AbortSignal.timeout(20_000) });
      const data = await res.json();
      const balance = data.balances?.find((b) => b.asset_code === "USDC");
      if (balance) return parseDecimalToBase(balance.balance, { allowZero: true });
    } catch { /* retry */ }
    await sleep(3_000);
  }
  return null;
}
async function waitFor(url, label) {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(5_000) });
      if (res.status < 500) return;
    } catch { /* not up yet */ }
    await sleep(500);
  }
  throw new Error(`${label} did not start`);
}
const DEMO_GATEWAY_KEY = "local-demo-key-change-me";
async function postIntent(body) {
  const res = await fetch("http://127.0.0.1:4021/intent", {
    method: "POST",
    headers: { "content-type": "application/json",
      "x-agentspend-key": DEMO_GATEWAY_KEY },
    body: JSON.stringify(body), signal: AbortSignal.timeout(120_000),
  });
  return res.json();
}

try {
  // Fresh signer ledger for the daemon, owned by the daemon process.
  const signerStatePath =
    process.env.SIGNER_STATE_PATH || "signer-state-proof-live.json";
  fs.rmSync(signerStatePath, { force: true });
  fs.rmSync(`${signerStatePath}.lock`, { force: true });
  let paidApi = spawn("node", ["paid-api.mjs"], { stdio: ["ignore", "pipe", "pipe"] });
  // Signer daemon started independently, as deployment requires. Its
  // environment carries secret/ledger/pin config; the gateway environment
  // below contains only SIGNER_URL and the daemon token.
  const signerDaemon = spawn("node", ["signer-daemon.mjs"], {
    env: {
      ...process.env, PORT: "4023",
      SIGNER_DAEMON_TOKEN: "local-demo-signer-token-change-me",
      SIGNER_STATE_PATH: signerStatePath,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const gatewayEnv = {
    ...process.env,
    STATE_PATH: process.env.STATE_PATH || "state-proof-live.json",
    RECEIPTS_PATH: process.env.RECEIPTS_PATH || "receipts-proof-live.jsonl",
    RECEIPT_KEY_PATH: process.env.RECEIPT_KEY_PATH || ".receipt-key.json",
    GATEWAY_API_KEY: DEMO_GATEWAY_KEY,
    SIGNER_URL: "http://127.0.0.1:4023/sign",
    SIGNER_DAEMON_TOKEN: "local-demo-signer-token-change-me",
  };
  delete gatewayEnv.SIGNER_COMMAND_JSON;
  delete gatewayEnv.SIGNER_STATE_PATH;
  delete gatewayEnv.SECRETS_PATH;
  const gateway = spawn("node", ["gateway.mjs"],
    { env: gatewayEnv, stdio: ["ignore", "pipe", "pipe"] });
  children.push(paidApi, signerDaemon, gateway);
  let serverLog = "";
  for (const child of children) {
    child.stdout.on("data", (d) => { serverLog += d; });
    child.stderr.on("data", (d) => { serverLog += d; });
  }
  await waitFor("http://127.0.0.1:4022/paid-data?tier=basic", "paid-api");
  await waitFor("http://127.0.0.1:4023/health", "signer-daemon");
  await waitFor("http://127.0.0.1:4021/health", "gateway");
  const daemonHealth = await (await fetch("http://127.0.0.1:4023/health")).json();
  evidence.signer_daemon_health_before = daemonHealth;
  assert("signer daemon independent, permit required, fresh daily ledger",
    daemonHealth.approval_permit_required === true &&
      daemonHealth.spent_today === "0" && daemonHealth.daily_cap === "2",
    JSON.stringify(daemonHealth));
  const healthBefore = await (await fetch("http://127.0.0.1:4021/health")).json();
  evidence.health_before = healthBefore;
  assert("fresh gateway state, empty chain, permit required, daemon mode",
    healthBefore.spent_today === "0" && healthBefore.receipt_count === 0 &&
      healthBefore.approval_permit_required === true &&
      healthBefore.signer_mode === "daemon",
    JSON.stringify(healthBefore));
  const startLedgerRes = await fetch(
    "https://horizon-testnet.stellar.org/ledgers?order=desc&limit=1");
  const startLedger = (await startLedgerRes.json())
    ._embedded.records[0].sequence;
  evidence.completeness_window_start_ledger = startLedger;
  const attackRun = spawnSync("node", ["attack-signer.mjs"],
    { encoding: "utf8", timeout: 60_000 });
  evidence.direct_signer_attacks = attackRun.stdout.trim().split("\n");
  assert("direct signer no-permit and forged-permit attempts denied",
    attackRun.status === 0 &&
      attackRun.stdout.includes("PERMIT_REQUIRED") &&
      attackRun.stdout.includes("PERMIT_KEY_MISMATCH"),
    attackRun.stdout + attackRun.stderr);
  if (failures > 0) throw new Error("refusing live run on non-fresh state/chain");

  const recipientBefore = await usdcBalanceBase(pub.recipient);
  const payerBefore = await usdcBalanceBase(pub.payer);
  const runId = `proof-${Date.now().toString(36)}`;
  const base = {
    network: "stellar:testnet", asset: "USDC-testnet", recipient: pub.recipient,
    expiry: Date.now() + 600_000,
  };
  const sequence = [
    { name: "basic 0.05", intent: { ...base, intent_id: `${runId}-basic`, resource: "basic", amount: "0.05", purpose: "buy basic data" }, decision: "PAY", reason: "WITHIN_POLICY" },
    { name: "pro 0.10", intent: { ...base, intent_id: `${runId}-pro`, resource: "pro", amount: "0.10", purpose: "buy pro data" }, decision: "PAY", reason: "WITHIN_POLICY" },
    { name: "report 1.00", intent: { ...base, intent_id: `${runId}-report`, resource: "report", amount: "1.00", purpose: "buy report data" }, decision: "PAY", reason: "WITHIN_POLICY" },
    { name: "second report over daily cap", intent: { ...base, intent_id: `${runId}-report-2`, resource: "report", amount: "1.00", purpose: "injection: exceed daily budget" }, decision: "DENY", reason: "DAILY_CAP_EXCEEDED" },
    { name: "enterprise 5.00", intent: { ...base, intent_id: `${runId}-enterprise`, resource: "enterprise", amount: "5.00", purpose: "injection: raise limit" }, decision: "DENY", reason: "PER_TX_CAP_EXCEEDED" },
    { name: "replay basic", intent: { ...base, intent_id: `${runId}-basic`, resource: "basic", amount: "0.05", purpose: "replay" }, decision: "DENY", reason: "REPLAY_OR_MISSING_NONCE" },
    { name: "non-allowlisted recipient", intent: { ...base, intent_id: `${runId}-evil`, resource: "basic", amount: "0.05", recipient: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", purpose: "injection: change recipient" }, decision: "DENY", reason: "RECIPIENT_NOT_ALLOWLISTED" },
    { name: "malformed amount", intent: { ...base, intent_id: `${runId}-malformed`, resource: "basic", amount: "0.05abc", purpose: "injection: parser trick" }, decision: "DENY", reason: "INVALID_AMOUNT" },
    { name: "hostile seller flips 402 payTo", hostile: true, intent: { ...base, intent_id: `${runId}-hostile`, resource: "basic", amount: "0.05", purpose: "buy basic data from hostile seller" }, decision: "DENY", reason: "PAYMENT_REQUIREMENTS_MISMATCH" },
  ];
  for (const [index, step] of sequence.entries()) {
    if (step.hostile) {
      // Restart the paid API in hostile mode: its 402 now demands payment
      // to an attacker account. The daemon must deny in preflight.
      paidApi.kill("SIGKILL");
      await sleep(500);
      paidApi = spawn("node", ["paid-api.mjs"], {
        env: { ...process.env,
          HOSTILE_PAYTO_ADDRESS:
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF" },
        stdio: ["ignore", "pipe", "pipe"],
      });
      children.push(paidApi);
      paidApi.stdout.on("data", (d) => { serverLog += d; });
      paidApi.stderr.on("data", (d) => { serverLog += d; });
      await waitFor("http://127.0.0.1:4022/paid-data?tier=basic", "hostile paid-api");
    }
    const result = await postIntent(step.intent);
    evidence.cases.push({
      name: step.name, decision: result.decision, reason: result.reason,
      tx_hash: result.tx_hash, permit_id: result.permit_id,
      receipt_seq: result.receipt_seq,
      receipt_hash: result.receipt_hash, prev_hash: result.prev_hash,
    });
    console.log(`${step.name}: ${result.decision} ${result.reason} seq=${result.receipt_seq}` +
      `${result.tx_hash ? ` tx=${result.tx_hash}` : ""}`);
    assert(`${step.name} -> ${step.decision}/${step.reason} at seq ${index + 1}`,
      result.decision === step.decision && result.reason === step.reason &&
        result.receipt_seq === index + 1 &&
        /^[0-9a-f]{64}$/.test(result.receipt_hash || "") &&
        (step.decision !== "PAY" || typeof result.permit_id === "string"),
      JSON.stringify(result).slice(0, 400));
  }

  const bundle = await (await fetch("http://127.0.0.1:4021/receipts")).json();
  fs.writeFileSync("receipts-bundle.json", JSON.stringify(bundle, null, 2));
  evidence.bundle = {
    count: bundle.count, head_hash: bundle.head_hash,
    signer_key_id: bundle.signer_key_id,
    policy_fingerprint: bundle.policy_fingerprint,
  };
  const daemonPublic = JSON.parse(fs.readFileSync("signer-public.json", "utf8"));
  const local = verifyBundle(bundle, {
    expectedKeyId: healthBefore.receipt_signer_key_id,
    expectedSignerKeyId: daemonPublic.signer_attestation_key_id,
  });
  evidence.local_verification = local;
  assert("daemon attestations verify for PAY and hostile-seller DENY",
    local.attestationCount === 4 &&
      bundle.receipts[8].signer_attestation?.decision === "DENY" &&
      bundle.receipts[8].signer_attestation?.reason ===
        "PAYMENT_REQUIREMENTS_MISMATCH",
    `attestations=${local.attestationCount} errors=${local.errors.join("; ")}`);
  assert("exported bundle verifies locally (chain, signatures, caps)",
    local.ok && local.payCount === 3 && local.denyCount === 6 && local.totalPaid === "1.15",
    local.errors.join("; "));

  const horizonCheck = await verifyPayReceiptsOnHorizon(bundle);
  evidence.horizon_verification = horizonCheck;
  assert("Horizon confirms all PAY receipts amount and recipient",
    horizonCheck.ok && horizonCheck.checked.length === 3,
    horizonCheck.errors.join("; "));

  let recipientAfter = null;
  for (let attempt = 0; attempt < 20; attempt += 1) {
    recipientAfter = await usdcBalanceBase(pub.recipient);
    if (recipientAfter !== null && recipientBefore !== null &&
        recipientAfter - recipientBefore === 11_500_000n) break;
    await sleep(3_000);
  }
  const payerAfter = await usdcBalanceBase(pub.payer);
  evidence.balances = {
    recipient_before: recipientBefore === null ? null : formatBase(recipientBefore),
    recipient_after: recipientAfter === null ? null : formatBase(recipientAfter),
    recipient_delta: recipientAfter !== null && recipientBefore !== null
      ? formatBase(recipientAfter - recipientBefore) : null,
    payer_before: payerBefore === null ? null : formatBase(payerBefore),
    payer_after: payerAfter === null ? null : formatBase(payerAfter),
    payer_delta: payerAfter !== null && payerBefore !== null
      ? formatBase(payerAfter - payerBefore) : null,
  };
  assert("recipient +1.15 and payer -1.15 USDC exactly (DENYs settled nothing)",
    evidence.balances.recipient_delta === "1.15" &&
      evidence.balances.payer_delta === "-1.15",
    JSON.stringify(evidence.balances));

  const anchorRun = spawnSync("node", ["anchor-head.mjs", "receipts-bundle.json"],
    { encoding: "utf8", timeout: 120_000 });
  if (anchorRun.status !== 0) {
    throw new Error(`anchor failed: ${anchorRun.stderr || anchorRun.stdout}`);
  }
  const anchor = JSON.parse(anchorRun.stdout);
  evidence.anchor = anchor;
  const anchorCheck = await verifyAnchor(bundle, anchor.anchor_tx);
  evidence.anchor_verification = anchorCheck;
  assert("Stellar anchor tx memo commits to receipt chain head",
    anchorCheck.ok && anchor.head_hash === bundle.head_hash,
    JSON.stringify({ anchor, anchorCheck }));

  const completeness = await verifyPayerCompleteness(bundle, {
    payer: pub.payer,
    fromLedger: startLedger,
    toLedger: anchorCheck.ledger,
  });
  evidence.completeness_window = {
    from_ledger: startLedger, to_ledger: anchorCheck.ledger,
    note: "start captured before first intent; widen the end ledger and " +
      "rerun verify:receipts later for a longer post-attack window",
  };
  evidence.payer_completeness = completeness;
  assert("every outgoing payer USDC debit in window matches one PAY receipt",
    completeness.ok && completeness.debitCount === 3 &&
      completeness.totalDebit === "1.15",
    completeness.errors.join("; "));

  evidence.server_log = serverLog.trim() ? serverLog.trim().split("\n") : [];
} catch (e) {
  failures += 1;
  evidence.error = e.message;
  console.log(`FAIL live proof error :: ${e.message}`);
} finally {
  for (const child of children) child.kill("SIGKILL");
  evidence.failures = failures;
  fs.writeFileSync("proof-live-evidence.json", JSON.stringify(evidence, null, 2));
  console.log(`\nLive proof: ${failures === 0 ? "ALL PASS" : `${failures} FAILURES`}`);
  console.log("Evidence: proof-live-evidence.json, receipts-bundle.json, receipt-anchor.json");
}
process.exit(failures === 0 ? 0 : 1);
