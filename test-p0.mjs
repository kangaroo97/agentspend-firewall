// P0 mock-judge fixes: signed ApprovalPermit, signer-side daily cap and
// permit ledger, direct-signer bypass attempts, gateway API auth, and
// payer-side completeness comparison. No testnet settlement here.
import fs from "node:fs";
import http from "node:http";
import { spawn, spawnSync } from "node:child_process";
import * as StellarSdk from "@stellar/stellar-sdk";
import { USDC_TESTNET_CONTRACT, policyFingerprint } from "./policy.mjs";
import { loadReceiptSigner } from "./receipts.mjs";
import { createApprovalPermit, verifyApprovalPermit } from "./permit.mjs";
import { reservePermit, settlePermit, signerStateSummary } from "./signer-state.mjs";
import { comparePayerDebits } from "./verify-receipts.mjs";
import { buildSignerEnv } from "./signer-env.mjs";
import { verifyAttestation } from "./signer-attestation.mjs";
import { verifyBundle } from "./verify-receipts.mjs";

const recipient = JSON.parse(fs.readFileSync("public.json", "utf8")).recipient;
const fingerprint = policyFingerprint(recipient);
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
const tmp = (name) => {
  const path = `/tmp/agentspend-p0-${process.pid}-${name}`;
  fs.rmSync(path, { force: true });
  fs.rmSync(`${path}.lock`, { force: true });
  return path;
};
const baseIntent = (overrides = {}) => ({
  intent_id: `p0-${Math.random().toString(36).slice(2, 10)}`,
  network: "stellar:testnet",
  asset: "USDC-testnet",
  recipient,
  resource: "basic",
  amount: "0.05",
  expiry: Date.now() + 600_000,
  purpose: "p0 test",
  ...overrides,
});

// --- Permit unit tests ---
const gatewaySigner = loadReceiptSigner(tmp("gateway-key.json"));
const attackerSigner = loadReceiptSigner(tmp("attacker-key.json"));
const intent = baseIntent();
const permit = createApprovalPermit({
  intent, policyFingerprint: fingerprint, gatewaySigner,
});
const verify = (p, i = intent, signer = gatewaySigner, fp = fingerprint, now = Date.now()) =>
  verifyApprovalPermit(p, i, {
    gatewayPublicKey: signer.publicKey, gatewayKeyId: signer.keyId,
    policyFingerprint: fp, now,
  });
check("valid permit verifies", verify(permit).ok);
check("missing permit denied", verify(null).reason === "PERMIT_REQUIRED");
check("altered amount breaks permit binding",
  verify(permit, { ...intent, amount: "0.10", resource: "pro" }).reason ===
    "PERMIT_BINDING_MISMATCH");
check("altered recipient breaks permit binding",
  verify(permit, {
    ...intent,
    recipient: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
  }).reason === "PERMIT_BINDING_MISMATCH");
check("altered purpose breaks intent hash binding",
  verify(permit, { ...intent, purpose: "changed after approval" }).reason ===
    "PERMIT_BINDING_MISMATCH");
const forged = createApprovalPermit({
  intent, policyFingerprint: fingerprint, gatewaySigner: attackerSigner,
});
check("attacker-signed permit rejected against pinned gateway key",
  verify(forged).reason === "PERMIT_KEY_MISMATCH");
const forgedWithGatewayId = { ...forged, gateway_key_id: gatewaySigner.keyId };
check("forged permit with copied key id fails signature",
  verify(forgedWithGatewayId).reason === "PERMIT_INVALID_SIGNATURE");
check("permit for another policy rejected",
  verify(permit, intent, gatewaySigner, "0".repeat(64)).reason ===
    "PERMIT_POLICY_MISMATCH");
check("expired permit rejected",
  verify(permit, intent, gatewaySigner, fingerprint, permit.permit_expiry + 1).reason ===
    "PERMIT_EXPIRED");
check("permit lifetime capped at 60 seconds",
  permit.permit_expiry - permit.issued_at <= 60_000);

// --- Signer-side state: replay, cap, release, concurrency ---
{
  const statePath = tmp("signer-state.json");
  const first = await reservePermit(statePath, permit.permit_id, 500_000n);
  check("signer reserves permit amount", first.ok);
  const replay = await reservePermit(statePath, permit.permit_id, 500_000n);
  check("signer rejects replayed permit", replay.reason === "PERMIT_REPLAY");
  await settlePermit(statePath, permit.permit_id, "released");
  let summary = signerStateSummary(statePath);
  check("preflight release frees signer budget but keeps permit burned",
    summary.spentTodayBase === "0" && summary.reservedBase === "0" &&
      summary.usedPermitCount === 1,
    JSON.stringify(summary));
  const replayAfterRelease = await reservePermit(statePath, permit.permit_id, 500_000n);
  check("released permit still cannot replay",
    replayAfterRelease.reason === "PERMIT_REPLAY");

  const capPath = tmp("signer-cap.json");
  const permits = Array.from({ length: 5 }, () =>
    createApprovalPermit({
      intent: baseIntent({ resource: "report", amount: "1.00" }),
      policyFingerprint: fingerprint, gatewaySigner,
    }));
  const results = await Promise.all(
    permits.map((p) => reservePermit(capPath, p.permit_id, 10_000_000n)));
  check("5 concurrent signer reservations: exactly 2 fit daily cap",
    results.filter((r) => r.ok).length === 2 &&
      results.filter((r) => r.reason === "SIGNER_DAILY_CAP_EXCEEDED").length === 3,
    JSON.stringify(results));
  summary = signerStateSummary(capPath);
  check("signer reserved total equals daily cap",
    summary.reservedBase === "20000000", JSON.stringify(summary));
}

// --- Direct signer bypass attempts ---
const pinPath = tmp("gateway-public.json");
fs.writeFileSync(pinPath, JSON.stringify({
  gateway_public_key_spki_base64: gatewaySigner.publicKeyBase64,
  gateway_key_id: gatewaySigner.keyId,
  policy_fingerprint: fingerprint,
}, null, 2));
const secretsPath = tmp("secrets.json");
{
  const payer = StellarSdk.Keypair.random();
  const dummy = StellarSdk.Keypair.random();
  fs.writeFileSync(secretsPath, JSON.stringify({
    payer: { public: payer.publicKey(), secret: payer.secret() },
    recipient: { public: recipient, secret: dummy.secret() },
  }), { mode: 0o600 });
}
function requirementsHeader(amount, payTo = recipient) {
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    accepts: [{
      scheme: "exact", network: "stellar:testnet", asset: USDC_TESTNET_CONTRACT,
      payTo, amount, maxTimeoutSeconds: 300,
      extra: { areFeesSponsored: true },
    }],
  })).toString("base64");
}
async function runSigner(envelope, { statePath, flipPrice = true, flipPayTo = false } = {}) {
  let requests = 0;
  let paymentHeaders = 0;
  const server = http.createServer((req, res) => {
    requests += 1;
    if (req.headers["payment-signature"] || req.headers["x-payment"]) {
      paymentHeaders += 1;
    }
    res.writeHead(402, {
      "content-type": "application/json",
      "payment-required": requirementsHeader(
        flipPrice ? "1000000" : "500000",
        flipPayTo
          ? "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
          : recipient),
    });
    res.end("{}");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const output = await new Promise((resolve, reject) => {
      const child = spawn("node", ["signer.mjs"], {
        env: {
          ...process.env, SECRETS_PATH: secretsPath,
      SIGNER_ATTESTATION_KEY_PATH: `${secretsPath}.attestation-key.json`,
      SIGNER_PUBLIC_PATH: `${secretsPath}.signer-public.json`,
          GATEWAY_PUBLIC_KEY_PATH: pinPath,
          SIGNER_STATE_PATH: statePath,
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
      child.stdin.end(JSON.stringify(envelope));
    });
    return {
      result: JSON.parse(output.out.trim().split("\n").pop()),
      requests, paymentHeaders,
    };
  } finally {
    server.close();
  }
}
{
  const statePath = tmp("direct-state.json");
  const noPermit = await runSigner({ intent: baseIntent() }, { statePath });
  check("direct signer call without permit denied before network",
    noPermit.result.error === "PERMIT_REQUIRED" && noPermit.requests === 0,
    JSON.stringify(noPermit));
  const directIntent = baseIntent();
  const directForged = createApprovalPermit({
    intent: directIntent, policyFingerprint: fingerprint,
    gatewaySigner: attackerSigner,
  });
  const forgedRun = await runSigner(
    { intent: directIntent, approval_permit: directForged }, { statePath });
  check("direct signer call with forged permit denied before network",
    forgedRun.result.error === "PERMIT_KEY_MISMATCH" && forgedRun.requests === 0,
    JSON.stringify(forgedRun));
  const validIntent = baseIntent();
  const validPermit = createApprovalPermit({
    intent: validIntent, policyFingerprint: fingerprint, gatewaySigner,
  });
  const alteredRun = await runSigner({
    intent: { ...validIntent, amount: "0.10", resource: "pro" },
    approval_permit: validPermit,
  }, { statePath });
  check("valid permit cannot be reused for altered intent",
    alteredRun.result.error === "PERMIT_BINDING_MISMATCH" &&
      alteredRun.requests === 0,
    JSON.stringify(alteredRun));
  const firstUse = await runSigner(
    { intent: validIntent, approval_permit: validPermit }, { statePath });
  check("valid permit reaches signer, flipped 402 denied preflight",
    firstUse.result.error === "PAYMENT_REQUIREMENTS_MISMATCH" &&
      firstUse.result.phase === "preflight" && firstUse.paymentHeaders === 0,
    JSON.stringify(firstUse));
  const replayUse = await runSigner(
    { intent: validIntent, approval_permit: validPermit }, { statePath });
  check("same permit replayed to signer denied before network",
    replayUse.result.error === "PERMIT_REPLAY" && replayUse.requests === 0,
    JSON.stringify(replayUse));
  const hostileIntent = baseIntent();
  const hostilePermit = createApprovalPermit({
    intent: hostileIntent, policyFingerprint: fingerprint, gatewaySigner,
  });
  const hostileRun = await runSigner(
    { intent: hostileIntent, approval_permit: hostilePermit },
    { statePath, flipPrice: false, flipPayTo: true });
  check("hostile seller flips 402 payTo, signer denies preflight",
    hostileRun.result.error === "PAYMENT_REQUIREMENTS_MISMATCH" &&
      hostileRun.result.phase === "preflight" &&
      hostileRun.paymentHeaders === 0,
    JSON.stringify(hostileRun));
  const summary = signerStateSummary(statePath);
  check("signer state after bypass attempts: nothing spent or reserved",
    summary.spentTodayBase === "0" && summary.reservedBase === "0",
    JSON.stringify(summary));
}

// --- Signer environment isolation and auth-required startup ---
{
  const env = buildSignerEnv({
    PATH: "/usr/bin", SIGNER_STATE_PATH: "/tmp/evil-state.json",
    SECRETS_PATH: "/tmp/evil-secrets.json", RESOURCE_URL: "http://evil",
    GATEWAY_API_KEY: "must-not-leak", RECEIPT_KEY_PATH: "/tmp/evil-key",
  }, "gateway-public.json");
  check("gateway cannot pass signer-owned paths or secrets via environment",
    env.PATH === "/usr/bin" &&
      env.GATEWAY_PUBLIC_KEY_PATH === "gateway-public.json" &&
      !("SIGNER_STATE_PATH" in env) && !("SECRETS_PATH" in env) &&
      !("RESOURCE_URL" in env) && !("GATEWAY_API_KEY" in env) &&
      !("RECEIPT_KEY_PATH" in env),
    JSON.stringify(env));
  const noKeyEnv = { ...process.env, PORT: "4142",
    STATE_PATH: tmp("nokey-state.json"), RECEIPTS_PATH: tmp("nokey.jsonl"),
    RECEIPT_KEY_PATH: tmp("nokey-key.json"),
    GATEWAY_PUBLIC_KEY_PATH: tmp("nokey-public.json") };
  delete noKeyEnv.GATEWAY_API_KEY;
  delete noKeyEnv.ALLOW_UNAUTHENTICATED_LOCAL;
  const noKeyRun = spawnSync("node", ["gateway.mjs"],
    { env: noKeyEnv, encoding: "utf8", timeout: 10_000 });
  check("gateway refuses to start without API key or explicit local override",
    noKeyRun.status === 1 &&
      (noKeyRun.stderr || "").includes("GATEWAY_API_KEY is required"),
    `${noKeyRun.status} ${noKeyRun.stderr}`);
}

// --- Gateway API auth and permit-bearing receipt ---
{
  const port = 4141;
  const gwKeyPath = tmp("gw-key.json");
  const gwPinSigner = loadReceiptSigner(gwKeyPath);
  const gwPinPath = tmp("gw-public.json");
  fs.writeFileSync(gwPinPath, JSON.stringify({
    gateway_public_key_spki_base64: gwPinSigner.publicKeyBase64,
    gateway_key_id: gwPinSigner.keyId,
    policy_fingerprint: fingerprint,
  }));
  const child = spawn("node", ["gateway.mjs"], {
    env: {
      ...process.env, PORT: String(port), STATE_PATH: tmp("gw-state.json"),
      SIGNER_PATH: "stub-signer.mjs", RECEIPTS_PATH: tmp("gw-receipts.jsonl"),
      RECEIPT_KEY_PATH: gwKeyPath,
      GATEWAY_PUBLIC_KEY_PATH: gwPinPath,
      GATEWAY_API_KEY: "p0-test-key",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    for (let i = 0; i < 50; i += 1) {
      try {
        const r = await fetch(`http://127.0.0.1:${port}/health`);
        if (r.ok) break;
      } catch { /* not up yet */ }
      await new Promise((r) => setTimeout(r, 100));
    }
    const health = await (await fetch(`http://127.0.0.1:${port}/health`)).json();
    check("health declares permit required and intent auth",
      health.approval_permit_required === true &&
        health.intent_auth_required === true,
      JSON.stringify(health));
    const post = (key, body = baseIntent()) => fetch(`http://127.0.0.1:${port}/intent`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(key ? { "x-agentspend-key": key } : {}),
      },
      body: JSON.stringify(body),
    });
    check("intent without API key rejected 401", (await post(null)).status === 401);
    check("intent with wrong API key rejected 401", (await post("wrong")).status === 401);
    const okRes = await post("p0-test-key");
    const okBody = await okRes.json();
    check("authorized intent PAYs with permit id bound into receipt",
      okRes.status === 200 && okBody.decision === "PAY" &&
        typeof okBody.permit_id === "string" &&
        okBody.receipt.permit_id === okBody.permit_id,
      JSON.stringify(okBody).slice(0, 400));
    const wrongPriceRes = await post("p0-test-key",
      baseIntent({ resource: "basic", amount: "0.50" }));
    const wrongPriceBody = await wrongPriceRes.json();
    check("below-cap wrong price for basic denied by catalog match",
      wrongPriceBody.decision === "DENY" &&
        wrongPriceBody.reason === "AMOUNT_RESOURCE_MISMATCH",
      JSON.stringify(wrongPriceBody).slice(0, 400));
  } finally {
    child.kill("SIGKILL");
  }
}


// --- Signer daemon boundary and gateway daemon mode ---
{
  // Hostile seller that flips payTo on every 402.
  const flipServer = http.createServer((req, res) => {
    res.writeHead(402, { "content-type": "application/json",
      "payment-required": requirementsHeader("500000",
        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF") });
    res.end("{}");
  });
  await new Promise((r) => flipServer.listen(0, "127.0.0.1", r));
  const daemonPort = 4143;
  const daemonPublicPath = tmp("daemon-public.json");
  const daemon = spawn("node", ["signer-daemon.mjs"], {
    env: { ...process.env, PORT: String(daemonPort),
      SIGNER_DAEMON_TOKEN: "daemon-test-token",
      SECRETS_PATH: secretsPath,
      SIGNER_ATTESTATION_KEY_PATH: `${secretsPath}.attestation-key.json`,
      SIGNER_PUBLIC_PATH: `${secretsPath}.signer-public.json`, GATEWAY_PUBLIC_KEY_PATH: pinPath,
      SIGNER_STATE_PATH: tmp("daemon-state.json"),
      SIGNER_ATTESTATION_KEY_PATH: tmp("daemon-attestation-key.json"),
      SIGNER_PUBLIC_PATH: daemonPublicPath,
      SIGNER_POLICY_PATH: "signer-policy.json",
      RESOURCE_URL: `http://127.0.0.1:${flipServer.address().port}/paid-data?tier=basic` },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    for (let i = 0; i < 50; i += 1) {
      try {
        const r = await fetch(`http://127.0.0.1:${daemonPort}/health`);
        if (r.ok) break;
      } catch { /* not up yet */ }
      await new Promise((r) => setTimeout(r, 100));
    }
    const health = await (await fetch(
      `http://127.0.0.1:${daemonPort}/health`)).json();
    check("signer daemon health declares permit and own daily cap",
      health.approval_permit_required === true && health.daily_cap === "2",
      JSON.stringify(health));
    const sign = (body, token) => fetch(
      `http://127.0.0.1:${daemonPort}/sign`, {
        method: "POST",
        headers: { "content-type": "application/json",
          ...(token ? { "x-signer-token": token } : {}) },
        body: JSON.stringify(body),
      });
    check("signer daemon rejects callers without token",
      (await sign({ intent: baseIntent() }, null)).status === 401);
    const noPermit = await (await sign(
      { intent: baseIntent() }, "daemon-test-token")).json();
    check("signer daemon denies intent without permit",
      noPermit.error === "PERMIT_REQUIRED", JSON.stringify(noPermit));
    const hostileIntent = baseIntent();
    const hostilePermit = createApprovalPermit({
      intent: hostileIntent, policyFingerprint: fingerprint, gatewaySigner,
    });
    const hostile = await (await sign(
      { intent: hostileIntent, approval_permit: hostilePermit,
        signerStatePath: "/tmp/evil-reset.json", secretsPath: "/tmp/evil" },
      "daemon-test-token")).json();
    check("daemon ignores caller config, hostile payTo flip denied preflight",
      hostile.error === "PAYMENT_REQUIREMENTS_MISMATCH" &&
        hostile.phase === "preflight",
      JSON.stringify(hostile));
    const daemonPublic = JSON.parse(
      fs.readFileSync(daemonPublicPath, "utf8"));
    check("daemon signs its own refusal attestation bound to permit",
      hostile.attestation?.decision === "DENY" &&
        hostile.attestation?.reason === "PAYMENT_REQUIREMENTS_MISMATCH" &&
        hostile.attestation?.permit_id === hostilePermit.permit_id &&
        hostile.attestation?.tx_hash === null &&
        verifyAttestation(hostile.attestation,
          daemonPublic.signer_attestation_public_key_spki_base64),
      JSON.stringify(hostile.attestation));
    check("tampered daemon attestation fails verification",
      !verifyAttestation(
        { ...hostile.attestation, decision: "PAY" },
        daemonPublic.signer_attestation_public_key_spki_base64));
    check("gateway cannot forge daemon attestation with gateway key",
      hostile.attestation?.signer_attestation_key_id !== gatewaySigner.keyId);
  } finally {
    daemon.kill("SIGKILL");
    flipServer.close();
  }

  // Gateway in daemon mode sends only intent + permit to SIGNER_URL.
  let captured = null;
  const stubDaemon = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    captured = { headers: req.headers,
      body: JSON.parse(Buffer.concat(chunks).toString("utf8")) };
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, status: 200, body: "{}",
      settlement: { success: true, transaction: "a".repeat(64) },
      permit_id: captured.body.approval_permit.permit_id }));
  });
  await new Promise((r) => stubDaemon.listen(0, "127.0.0.1", r));
  const gwPort = 4144;
  const gwKey2 = tmp("gw2-key.json");
  const gw2PinSigner = loadReceiptSigner(gwKey2);
  const gw2PinPath = tmp("gw2-public.json");
  fs.writeFileSync(gw2PinPath, JSON.stringify({
    gateway_public_key_spki_base64: gw2PinSigner.publicKeyBase64,
    gateway_key_id: gw2PinSigner.keyId,
    policy_fingerprint: fingerprint,
  }));
  const gwEnv = { ...process.env, PORT: String(gwPort),
    STATE_PATH: tmp("gw2-state.json"), RECEIPTS_PATH: tmp("gw2-receipts.jsonl"),
    RECEIPT_KEY_PATH: gwKey2,
    GATEWAY_PUBLIC_KEY_PATH: gw2PinPath,
    GATEWAY_API_KEY: "p0-test-key",
    SIGNER_URL: `http://127.0.0.1:${stubDaemon.address().port}/sign`,
    SIGNER_DAEMON_TOKEN: "daemon-test-token" };
  delete gwEnv.SIGNER_COMMAND_JSON;
  delete gwEnv.SIGNER_STATE_PATH;
  const gw = spawn("node", ["gateway.mjs"],
    { env: gwEnv, stdio: ["ignore", "pipe", "pipe"] });
  try {
    for (let i = 0; i < 50; i += 1) {
      try {
        const r = await fetch(`http://127.0.0.1:${gwPort}/health`);
        if (r.ok) break;
      } catch { /* not up yet */ }
      await new Promise((r) => setTimeout(r, 100));
    }
    const health = await (await fetch(
      `http://127.0.0.1:${gwPort}/health`)).json();
    const res = await fetch(`http://127.0.0.1:${gwPort}/intent`, {
      method: "POST",
      headers: { "content-type": "application/json",
        "x-agentspend-key": "p0-test-key" },
      body: JSON.stringify(baseIntent()),
    });
    const body = await res.json();
    check("gateway daemon mode PAYs sending only intent and permit",
      health.signer_mode === "daemon" && body.decision === "PAY" &&
        captured.headers["x-signer-token"] === "daemon-test-token" &&
        Object.keys(captured.body).sort().join(",") ===
          "approval_permit,intent" &&
        typeof captured.body.approval_permit.permit_id === "string",
      JSON.stringify({ health, body }).slice(0, 400));
  } finally {
    gw.kill("SIGKILL");
    stubDaemon.close();
  }
}

// --- Payer completeness comparison ---
{
  const bundle = {
    receipts: [
      { seq: 1, decision: "PAY", tx_hash: "a".repeat(64), intent: { amount: "0.05" } },
      { seq: 2, decision: "PAY", tx_hash: "b".repeat(64), intent: { amount: "0.10" } },
      { seq: 3, decision: "DENY", tx_hash: null, intent: { amount: "5.00" } },
    ],
  };
  const exact = comparePayerDebits(bundle, [
    { tx_hash: "a".repeat(64), amountBase: 500_000n },
    { tx_hash: "b".repeat(64), amountBase: 1_000_000n },
  ]);
  check("payer completeness exact match passes",
    exact.ok && exact.totalDebit === "0.15", JSON.stringify(exact));
  const extra = comparePayerDebits(bundle, [
    { tx_hash: "a".repeat(64), amountBase: 500_000n },
    { tx_hash: "b".repeat(64), amountBase: 1_000_000n },
    { tx_hash: "c".repeat(64), amountBase: 500_000n },
  ]);
  check("payer completeness catches unreceipted debit to anyone",
    !extra.ok && extra.errors.some((e) => e.includes("unreceipted payer")),
    JSON.stringify(extra));
  const missing = comparePayerDebits(bundle, [
    { tx_hash: "a".repeat(64), amountBase: 500_000n },
  ]);
  check("payer completeness catches missing PAY debit", !missing.ok);
  const wrongAmount = comparePayerDebits(bundle, [
    { tx_hash: "a".repeat(64), amountBase: 1_000_000n },
    { tx_hash: "b".repeat(64), amountBase: 1_000_000n },
  ]);
  check("payer completeness catches wrong debit amount", !wrongAmount.ok);
}

console.log(`\nP0 tests: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
