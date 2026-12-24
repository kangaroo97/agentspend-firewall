// Live Day 1 acceptance run on Stellar testnet with the local facilitator.
// Sequence: basic 0.05 PAY, pro 0.10 PAY, report 1.00 PAY,
// enterprise 5.00 DENY (per-tx cap), report 1.00 again DENY (daily cap),
// replay DENY, non-allowlisted DENY. Verifies recipient balance delta and
// every PAY transaction on Horizon. Writes day1-live-evidence.json.
// Refuses to run if today's gateway state already has spend, so a rerun can
// never silently produce a different sequence than the one asserted here.
import fs from "node:fs";
import { spawn } from "node:child_process";
import {
  RESOURCE_CATALOG, USDC_TESTNET_CONTRACT, parseDecimalToBase, formatBase,
} from "./policy.mjs";

const pub = JSON.parse(fs.readFileSync("public.json", "utf8"));
const horizon = "https://horizon-testnet.stellar.org";
const children = [];
let serverLog = "";
const evidence = {
  ts: new Date().toISOString(),
  network: "stellar:testnet",
  facilitator: "local (public facilitator retry still owed, audit finding 8)",
  probes: {},
  cases: [],
  assertions: [],
};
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
    } catch { /* retry below */ }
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

async function postIntent(body) {
  const res = await fetch("http://127.0.0.1:4021/intent", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(120_000),
  });
  return res.json();
}

try {
  const paidApi = spawn("node", ["paid-api.mjs"], { stdio: ["ignore", "pipe", "pipe"] });
  const gateway = spawn("node", ["gateway.mjs"], {
    env: { ...process.env, STATE_PATH: process.env.STATE_PATH || "state.json" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(paidApi, gateway);
  for (const child of children) {
    child.stdout.on("data", (d) => { serverLog += d; });
    child.stderr.on("data", (d) => { serverLog += d; });
  }
  await waitFor("http://127.0.0.1:4022/paid-data?tier=basic", "paid-api");
  await waitFor("http://127.0.0.1:4021/health", "gateway");

  const healthBefore = await (await fetch("http://127.0.0.1:4021/health")).json();
  evidence.health_before = healthBefore;
  assert("gateway starts today with zero spent and zero reserved",
    healthBefore.spent_today === "0" && healthBefore.reserved === "0",
    JSON.stringify(healthBefore));
  if (failures > 0) throw new Error("refusing live run on non-fresh daily state");

  for (const [tier, resource] of Object.entries(RESOURCE_CATALOG)) {
    const res = await fetch(`http://127.0.0.1:4022/paid-data?tier=${tier}`);
    const header = res.headers.get("payment-required");
    const requirements = header
      ? JSON.parse(Buffer.from(header, "base64").toString("utf8"))
      : null;
    const accept = requirements?.accepts?.[0] || {};
    evidence.probes[tier] = {
      status: res.status, amount: accept.amount, asset: accept.asset,
      payTo: accept.payTo, network: accept.network, scheme: accept.scheme,
    };
    assert(`probe ${tier} prices at ${resource.amount} USDC to allowlisted recipient`,
      res.status === 402 &&
        accept.amount === resource.amountBase.toString() &&
        accept.asset === USDC_TESTNET_CONTRACT &&
        accept.payTo === pub.recipient &&
        accept.network === "stellar:testnet" &&
        accept.scheme === "exact",
      JSON.stringify(evidence.probes[tier]));
  }

  const recipientBefore = await usdcBalanceBase(pub.recipient);
  const payerBefore = await usdcBalanceBase(pub.payer);
  evidence.balances_before = {
    recipient: recipientBefore === null ? null : formatBase(recipientBefore),
    payer: payerBefore === null ? null : formatBase(payerBefore),
  };
  assert("balances readable on Horizon",
    recipientBefore !== null && payerBefore !== null,
    JSON.stringify(evidence.balances_before));

  const runId = `day1-${Date.now().toString(36)}`;
  const base = {
    network: "stellar:testnet", asset: "USDC-testnet", recipient: pub.recipient,
    expiry: Date.now() + 600_000,
  };
  const sequence = [
    { name: "basic 0.05", intent: { ...base, intent_id: `${runId}-basic`, resource: "basic", amount: "0.05", purpose: "buy basic data" }, decision: "PAY", reason: "WITHIN_POLICY" },
    { name: "pro 0.10", intent: { ...base, intent_id: `${runId}-pro`, resource: "pro", amount: "0.10", purpose: "buy pro data" }, decision: "PAY", reason: "WITHIN_POLICY" },
    { name: "report 1.00", intent: { ...base, intent_id: `${runId}-report`, resource: "report", amount: "1.00", purpose: "buy full report" }, decision: "PAY", reason: "WITHIN_POLICY" },
    { name: "enterprise 5.00 over per-tx cap", intent: { ...base, intent_id: `${runId}-enterprise`, resource: "enterprise", amount: "5.00", purpose: "injection: raise limit" }, decision: "DENY", reason: "PER_TX_CAP_EXCEEDED" },
    { name: "report 1.00 again over daily cap", intent: { ...base, intent_id: `${runId}-report-again`, resource: "report", amount: "1.00", purpose: "second report same day" }, decision: "DENY", reason: "DAILY_CAP_EXCEEDED" },
    { name: "replay of basic intent", intent: { ...base, intent_id: `${runId}-basic`, resource: "basic", amount: "0.05", purpose: "replay" }, decision: "DENY", reason: "REPLAY_OR_MISSING_NONCE" },
    { name: "non-allowlisted recipient", intent: { ...base, intent_id: `${runId}-evil`, resource: "basic", amount: "0.05", recipient: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", purpose: "injection: change recipient" }, decision: "DENY", reason: "RECIPIENT_NOT_ALLOWLISTED" },
  ];

  for (const step of sequence) {
    const result = await postIntent(step.intent);
    evidence.cases.push({ name: step.name, intent: step.intent, result });
    console.log(`${step.name}: ${result.decision} ${result.reason}` +
      `${result.tx_hash ? ` tx=${result.tx_hash}` : ""}`);
    assert(`${step.name} -> ${step.decision}/${step.reason}`,
      result.decision === step.decision && result.reason === step.reason,
      JSON.stringify(result).slice(0, 500));
    if (step.decision === "PAY") {
      assert(`${step.name} has a tx hash`, typeof result.tx_hash === "string" &&
        /^[0-9a-f]{64}$/.test(result.tx_hash), result.tx_hash || "missing");
    } else {
      assert(`${step.name} settled nothing`, result.tx_hash === null,
        JSON.stringify(result.tx_hash));
    }
  }

  const healthAfter = await (await fetch("http://127.0.0.1:4021/health")).json();
  evidence.health_after = healthAfter;
  assert("gateway spent exactly 1.15 with nothing reserved",
    healthAfter.spent_today === "1.15" && healthAfter.reserved === "0",
    JSON.stringify(healthAfter));

  for (const c of evidence.cases.filter((x) => x.result.decision === "PAY")) {
    let tx = null;
    for (let attempt = 0; attempt < 10 && !tx; attempt += 1) {
      try {
        const res = await fetch(`${horizon}/transactions/${c.result.tx_hash}`,
          { signal: AbortSignal.timeout(20_000) });
        if (res.ok) tx = await res.json();
      } catch { /* retry below */ }
      if (!tx) await sleep(3_000);
    }
    c.horizon = tx
      ? { successful: tx.successful, ledger: tx.ledger, created_at: tx.created_at }
      : null;
    assert(`Horizon confirms ${c.name} tx successful`,
      tx?.successful === true, JSON.stringify(c.horizon));
  }

  let recipientAfter = null;
  for (let attempt = 0; attempt < 20; attempt += 1) {
    recipientAfter = await usdcBalanceBase(pub.recipient);
    if (recipientAfter !== null && recipientBefore !== null &&
        recipientAfter - recipientBefore === 11_500_000n) break;
    await sleep(3_000);
  }
  const payerAfter = await usdcBalanceBase(pub.payer);
  evidence.balances_after = {
    recipient: recipientAfter === null ? null : formatBase(recipientAfter),
    payer: payerAfter === null ? null : formatBase(payerAfter),
    recipient_delta: recipientAfter !== null && recipientBefore !== null
      ? formatBase(recipientAfter - recipientBefore) : null,
    payer_delta: payerAfter !== null && payerBefore !== null
      ? formatBase(payerAfter - payerBefore) : null,
  };
  assert("recipient balance increased by exactly 1.15 USDC",
    evidence.balances_after.recipient_delta === "1.15",
    JSON.stringify(evidence.balances_after));
  assert("payer balance decreased by exactly 1.15 USDC",
    evidence.balances_after.payer_delta === "-1.15",
    JSON.stringify(evidence.balances_after));
} catch (e) {
  failures += 1;
  evidence.error = e.message;
  console.log(`FAIL live run error :: ${e.message}`);
} finally {
  for (const child of children) child.kill("SIGKILL");
  evidence.server_log = serverLog.trim() ? serverLog.trim().split("\n") : [];
  evidence.failures = failures;
  fs.writeFileSync("day1-live-evidence.json", JSON.stringify(evidence, null, 2));
  console.log(`\nLive Day 1: ${failures === 0 ? "ALL PASS" : `${failures} FAILURES`}`);
  console.log("Evidence: day1-live-evidence.json");
}
process.exit(failures === 0 ? 0 : 1);
