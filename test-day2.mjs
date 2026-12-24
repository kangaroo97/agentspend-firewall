// Receipt acceptance tests: receipt hash chain, signatures, verifier,
// tamper detection, gateway integration, restart persistence, concurrency.
// No testnet settlement here; stub signer only. Live PAY receipts are
// cross-checked on Horizon by the Day 2 live run.
import fs from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import {
  GENESIS_HASH, ReceiptChain, loadReceiptSigner, signReceiptCore,
} from "./receipts.mjs";
import { verifyBundle } from "./verify-receipts.mjs";

import { policyFingerprint } from "./policy.mjs";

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
const tmp = (name) => {
  const path = `/tmp/agentspend-day2-${process.pid}-${name}`;
  fs.rmSync(path, { force: true });
  return path;
};
const intent = (overrides = {}) => ({
  intent_id: "day2-intent-1",
  network: "stellar:testnet",
  asset: "USDC-testnet",
  recipient,
  resource: "basic",
  amount: "0.05",
  expiry: Date.now() + 600_000,
  purpose: "day2 test",
  ...overrides,
});
const fakeTx = "a".repeat(64);

// --- Unit: chain construction and bundle verification ---
const keyPath = tmp("key.json");
const signer = loadReceiptSigner(keyPath);
check("receipt key file is chmod 600",
  (fs.statSync(keyPath).mode & 0o777) === 0o600,
  (fs.statSync(keyPath).mode & 0o777).toString(8));
const chain = new ReceiptChain({
  path: tmp("receipts.jsonl"), signer, policyFingerprint: "f".repeat(64),
});
check("empty chain head is genesis", chain.headHash === GENESIS_HASH && chain.count === 0);
chain.append({
  intent: intent({ intent_id: "day2-enterprise", resource: "enterprise", amount: "5.00" }),
  decision: "DENY", reason: "PER_TX_CAP_EXCEEDED", txHash: null,
  settlementSuccess: null, spentToday: "0", reserved: "0",
});
chain.append({
  intent: intent(), decision: "PAY", reason: "WITHIN_POLICY", txHash: fakeTx,
  settlementSuccess: true, spentToday: "0.05", reserved: "0",
});
chain.append({
  intent: intent({ purpose: "replay" }), decision: "DENY",
  reason: "REPLAY_OR_MISSING_NONCE", txHash: null,
  settlementSuccess: null, spentToday: "0.05", reserved: "0",
});
const bundle = chain.bundle();
const verified = verifyBundle(bundle, { expectedHead: bundle.head_hash, expectedKeyId: signer.keyId });
check("valid bundle verifies", verified.ok, verified.errors.join("; "));
check("bundle counts and total",
  verified.count === 3 && verified.payCount === 1 && verified.denyCount === 2 &&
    verified.totalPaid === "0.05",
  JSON.stringify(verified));
check("seq and prev links",
  bundle.receipts[0].seq === 1 && bundle.receipts[0].prev_hash === GENESIS_HASH &&
    bundle.receipts[1].prev_hash === bundle.receipts[0].receipt_hash &&
    bundle.receipts[2].prev_hash === bundle.receipts[1].receipt_hash);

// --- Tamper cases: every mutation must invalidate the bundle ---
const clone = () => JSON.parse(JSON.stringify(bundle));
{
  const edited = clone();
  edited.receipts[1].intent.amount = "1.00";
  check("edited amount detected", !verifyBundle(edited).ok);
}
{
  const edited = clone();
  edited.receipts[0].decision = "PAY";
  edited.receipts[0].tx_hash = "b".repeat(64);
  check("DENY flipped to PAY detected", !verifyBundle(edited).ok);
}
{
  const dropped = clone();
  dropped.receipts.splice(1, 1);
  dropped.count = dropped.receipts.length;
  dropped.head_hash = dropped.receipts[dropped.receipts.length - 1].receipt_hash;
  check("dropped receipt detected even with count/head patched", !verifyBundle(dropped).ok);
}
{
  const reordered = clone();
  [reordered.receipts[1], reordered.receipts[2]] =
    [reordered.receipts[2], reordered.receipts[1]];
  check("reordered receipts detected", !verifyBundle(reordered).ok);
}
{
  const truncated = clone();
  truncated.receipts = truncated.receipts.slice(0, 2);
  truncated.count = 2;
  truncated.head_hash = truncated.receipts[1].receipt_hash;
  check("truncated chain detected against expected head",
    !verifyBundle(truncated, { expectedHead: bundle.head_hash }).ok);
  check("truncated chain is self-consistent without expected head (anchor needed)",
    verifyBundle(truncated).ok);
}
{
  // Attacker rewrites history and re-signs with their own key. The forged
  // bundle is internally consistent; only pinning the real signer key id
  // (published in health/README/anchor) exposes it.
  const attacker = loadReceiptSigner(tmp("attacker-key.json"));
  const forgedReceipt = signReceiptCore({
    version: 1, seq: 1, ts: new Date().toISOString(),
    intent: { ...intent({ resource: "report", amount: "1.00" }), purpose: "forged" },
    policy_fingerprint: "f".repeat(64), decision: "PAY", reason: "WITHIN_POLICY",
    tx_hash: "c".repeat(64), settlement_success: true,
    spent_today: "1", reserved: "0", prev_hash: GENESIS_HASH,
  }, attacker);
  const forged = {
    version: 1, policy_fingerprint: "f".repeat(64),
    signer_public_key_spki_base64: attacker.publicKeyBase64,
    signer_key_id: attacker.keyId, genesis_hash: GENESIS_HASH,
    head_hash: forgedReceipt.receipt_hash, count: 1, receipts: [forgedReceipt],
  };
  check("forged chain is self-consistent under attacker key", verifyBundle(forged).ok);
  check("forged chain rejected when real key id is pinned",
    !verifyBundle(forged, { expectedKeyId: signer.keyId }).ok);
}
{
  const dupChain = new ReceiptChain({
    path: tmp("dup.jsonl"), signer, policyFingerprint: "f".repeat(64),
  });
  for (const id of ["day2-dup-1", "day2-dup-2"]) {
    dupChain.append({
      intent: intent({ intent_id: id }), decision: "PAY", reason: "WITHIN_POLICY",
      txHash: fakeTx, settlementSuccess: true, spentToday: "0.1", reserved: "0",
    });
  }
  check("duplicate PAY tx_hash rejected", !verifyBundle(dupChain.bundle()).ok);
}
{
  const capChain = new ReceiptChain({
    path: tmp("cap.jsonl"), signer, policyFingerprint: "f".repeat(64),
  });
  capChain.append({
    intent: intent({ intent_id: "day2-cap-1", resource: "enterprise", amount: "5.00" }),
    decision: "PAY", reason: "WITHIN_POLICY", txHash: "d".repeat(64),
    settlementSuccess: true, spentToday: "5", reserved: "0",
  });
  check("PAY above per-tx cap rejected by verifier", !verifyBundle(capChain.bundle()).ok);
}

// --- CLI verifier ---
{
  const bundlePath = tmp("bundle.json");
  fs.writeFileSync(bundlePath, JSON.stringify(bundle, null, 2));
  const okRun = spawnSync("node", ["verify-receipts.mjs", bundlePath], { encoding: "utf8" });
  check("CLI verifier accepts valid bundle",
    okRun.status === 0 && okRun.stdout.includes("VERDICT: VALID"), okRun.stdout);
  const tampered = clone();
  tampered.receipts[1].intent.recipient =
    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
  fs.writeFileSync(bundlePath, JSON.stringify(tampered, null, 2));
  const badRun = spawnSync("node", ["verify-receipts.mjs", bundlePath], { encoding: "utf8" });
  check("CLI verifier rejects tampered recipient",
    badRun.status === 1 && badRun.stdout.includes("VERDICT: INVALID"), badRun.stdout);
}

// --- Gateway integration with stub signer ---
const children = [];
async function startGateway(port, paths) {
  const pinSigner = loadReceiptSigner(paths.key);
  fs.writeFileSync(`${paths.receipts}.gateway-public.json`, JSON.stringify({
    gateway_public_key_spki_base64: pinSigner.publicKeyBase64,
    gateway_key_id: pinSigner.keyId,
    policy_fingerprint: policyFingerprint(recipient),
  }));
  const child = spawn("node", ["gateway.mjs"], {
    env: {
      ...process.env, PORT: String(port), STATE_PATH: paths.state,
      SIGNER_PATH: "stub-signer.mjs", RECEIPTS_PATH: paths.receipts,
      RECEIPT_KEY_PATH: paths.key,
      GATEWAY_PUBLIC_KEY_PATH: `${paths.receipts}.gateway-public.json`,
      ALLOW_UNAUTHENTICATED_LOCAL: "1",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d; });
  child.getStderr = () => stderr;
  for (let i = 0; i < 50; i += 1) {
    if (child.exitCode !== null) return child;
    try {
      const r = await fetch(`http://127.0.0.1:${port}/health`);
      if (r.ok) return child;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  return child;
}
async function postIntent(port, body) {
  const r = await fetch(`http://127.0.0.1:${port}/intent`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return r.json();
}
const getJson = async (port, path) => (await fetch(`http://127.0.0.1:${port}${path}`)).json();

try {
  const paths = {
    state: tmp("gw-state.json"), receipts: tmp("gw-receipts.jsonl"), key: tmp("gw-key.json"),
  };
  await startGateway(4131, paths);
  const pay = await postIntent(4131, intent({ intent_id: "day2-gw-basic" }));
  check("gateway PAY carries signed receipt",
    pay.decision === "PAY" && pay.receipt_seq === 1 &&
      /^[0-9a-f]{64}$/.test(pay.receipt_hash) && pay.receipt.signature.length > 0,
    JSON.stringify(pay).slice(0, 400));
  const enterprise = await postIntent(4131,
    intent({ intent_id: "day2-gw-enterprise", resource: "enterprise", amount: "5.00" }));
  check("gateway enterprise DENY chained",
    enterprise.decision === "DENY" && enterprise.receipt_seq === 2 &&
      enterprise.prev_hash === pay.receipt_hash);
  const replay = await postIntent(4131, intent({ intent_id: "day2-gw-basic" }));
  check("gateway replay DENY chained",
    replay.decision === "DENY" && replay.reason === "REPLAY_OR_MISSING_NONCE" &&
      replay.receipt_seq === 3);
  const malformed = await postIntent(4131,
    intent({ intent_id: "day2-gw-malformed", amount: "0.05abc" }));
  check("gateway malformed amount DENY chained",
    malformed.decision === "DENY" && malformed.reason === "INVALID_AMOUNT" &&
      malformed.receipt_seq === 4);
  const invalidJson = await fetch("http://127.0.0.1:4131/intent", {
    method: "POST", headers: { "content-type": "application/json" }, body: "{not json",
  });
  const invalidJsonBody = await invalidJson.json();
  check("gateway invalid JSON DENY chained",
    invalidJsonBody.decision === "DENY" && invalidJsonBody.reason === "INVALID_JSON" &&
      invalidJsonBody.receipt_seq === 5,
    JSON.stringify(invalidJsonBody).slice(0, 300));

  const exported = await getJson(4131, "/receipts");
  const health = await getJson(4131, "/health");
  const exportedCheck = verifyBundle(exported, { expectedKeyId: health.receipt_signer_key_id });
  check("exported bundle verifies against health key id",
    exportedCheck.ok && exported.count === 5 &&
      exported.head_hash === health.receipt_head_hash,
    exportedCheck.errors.join("; "));

  // Restart with same files: chain must load, verify, and continue at seq 6.
  children[children.length - 1].kill("SIGKILL");
  await new Promise((r) => setTimeout(r, 300));
  await startGateway(4131, paths);
  const healthAfterRestart = await getJson(4131, "/health");
  check("restart reloads verified chain",
    healthAfterRestart.receipt_count === 5 &&
      healthAfterRestart.receipt_head_hash === exported.head_hash,
    JSON.stringify(healthAfterRestart));
  const evil = await postIntent(4131, intent({
    intent_id: "day2-gw-evil",
    recipient: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
  }));
  check("post-restart decision continues chain at seq 6",
    evil.decision === "DENY" && evil.receipt_seq === 6 &&
      evil.prev_hash === exported.head_hash);
  const exported2 = await getJson(4131, "/receipts");
  check("post-restart bundle verifies", verifyBundle(exported2).ok,
    verifyBundle(exported2).errors.join("; "));

  // Tamper the stored chain: gateway must refuse to start.
  children[children.length - 1].kill("SIGKILL");
  await new Promise((r) => setTimeout(r, 300));
  const lines = fs.readFileSync(paths.receipts, "utf8").split("\n").filter(Boolean);
  const first = JSON.parse(lines[0]);
  first.intent.amount = "1.00";
  lines[0] = JSON.stringify(first);
  fs.writeFileSync(paths.receipts, `${lines.join("\n")}\n`);
  const refused = await startGateway(4131, paths);
  await new Promise((r) => setTimeout(r, 500));
  check("gateway refuses to start on tampered receipt chain",
    refused.exitCode !== null && refused.exitCode !== 0 &&
      refused.getStderr().includes("existing receipt chain invalid"),
    `exit=${refused.exitCode} stderr=${refused.getStderr().slice(0, 300)}`);

  // Concurrency: parallel intents must not fork the chain.
  const concPaths = {
    state: tmp("conc-state.json"), receipts: tmp("conc-receipts.jsonl"), key: tmp("conc-key.json"),
  };
  await startGateway(4132, concPaths);
  const concurrent = Array.from({ length: 5 }, (_, i) =>
    intent({ intent_id: `day2-conc-${i}`, resource: "report", amount: "1.00" }));
  const results = await Promise.all(concurrent.map((body) => postIntent(4132, body)));
  const seqs = results.map((r) => r.receipt_seq).sort((a, b) => a - b);
  check("concurrent decisions get unique contiguous seq",
    JSON.stringify(seqs) === JSON.stringify([1, 2, 3, 4, 5]), JSON.stringify(seqs));
  const concBundle = await getJson(4132, "/receipts");
  const concCheck = verifyBundle(concBundle);
  check("concurrent chain verifies with exactly 2 PAY",
    concCheck.ok && concCheck.payCount === 2 && concCheck.denyCount === 3,
    concCheck.errors.join("; "));
} finally {
  for (const child of children) child.kill("SIGKILL");
}

console.log(`\nReceipt tests: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
