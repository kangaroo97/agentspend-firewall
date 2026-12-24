// P0.4 live proof: OS-user isolation, stolen-gateway-key signer cap, and
// hostile price flip. Requires root (creates two system users and copies
// operator secret files into the signer user's directory; values are never
// read or printed). Testnet only.
//
// Phase 1 isolation: signer daemon runs as agentspend-signer, gateway and
// paid API as agentspend-gateway. The gateway user must get EACCES reading
// the payer secret, daemon attestation key, signer ledger, and signer
// policy, and writing the policy. A basic $0.05 PAY then settles through
// the isolated daemon with a daemon attestation in the gateway receipt.
// Phase 2 stolen gateway key: valid permits sent directly to a fresh-ledger
// daemon: report $1 PAY, report $1 PAY, third report refused by the signer
// ledger itself (SIGNER_DAILY_CAP_EXCEEDED) with daemon attestation.
// Phase 3 hostile price: seller 402 demands $0.50 for basic; direct permit
// refused preflight with daemon attestation, $0 moved.
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import { createApprovalPermit } from "./permit.mjs";
import { policyFingerprint } from "./policy.mjs";
import { loadReceiptSigner } from "./receipts.mjs";
import { verifyAttestation } from "./signer-attestation.mjs";

if (process.getuid?.() !== 0) {
  console.error("p04-live requires root to create OS users and set file ownership");
  process.exit(2);
}
const SIGNER_USER = "agentspend-signer";
const GATEWAY_USER = "agentspend-gateway";
const ROOT = "/tmp/agentspend-isolation";
const signerDir = `${ROOT}/signer`;
const gatewayDir = `${ROOT}/gateway`;
const pub = JSON.parse(fs.readFileSync("public.json", "utf8"));
const daemonPublic = JSON.parse(fs.readFileSync("signer-public.json", "utf8"));
const assertions = [];
function assert(name, pass, detail = "") {
  assertions.push({ name, pass: Boolean(pass), detail: String(detail).slice(0, 400) });
  console.log(`${pass ? "PASS" : "FAIL"} ${name}${detail ? ` :: ${detail}` : ""}`);
  if (!pass) process.exitCode = 1;
}
function sh(cmd, args) {
  return spawnSync(cmd, args, { encoding: "utf8" });
}
for (const user of [SIGNER_USER, GATEWAY_USER]) {
  if (sh("id", [user]).status !== 0) {
    const r = sh("useradd", ["--system", "--no-create-home",
      "--shell", "/usr/sbin/nologin", user]);
    if (r.status !== 0) throw new Error(`useradd ${user}: ${r.stderr}`);
  }
}
fs.rmSync(ROOT, { recursive: true, force: true });
fs.mkdirSync(signerDir, { recursive: true });
fs.mkdirSync(gatewayDir, { recursive: true });
function install(src, dst, owner, mode) {
  fs.copyFileSync(src, dst);
  const uid = Number(sh("id", ["-u", owner]).stdout.trim());
  const gid = Number(sh("id", ["-g", owner]).stdout.trim());
  fs.chownSync(dst, uid, gid);
  fs.chmodSync(dst, mode);
}
install(".secrets.json", `${signerDir}/.secrets.json`, SIGNER_USER, 0o600);
install(".signer-attestation-key.json",
  `${signerDir}/.signer-attestation-key.json`, SIGNER_USER, 0o600);
install("signer-policy.json", `${signerDir}/signer-policy.json`, SIGNER_USER, 0o600);
install("gateway-public.json", `${signerDir}/gateway-public.json`, SIGNER_USER, 0o444);
install("signer-public.json", `${signerDir}/signer-public.json`, SIGNER_USER, 0o444);
install(".receipt-key.json", `${gatewayDir}/.receipt-key.json`, GATEWAY_USER, 0o600);
install(".facilitator.json", `${gatewayDir}/.facilitator.json`, GATEWAY_USER, 0o600);
install("gateway-public.json", `${gatewayDir}/gateway-public.json`, GATEWAY_USER, 0o444);
install("signer-public.json", `${gatewayDir}/signer-public.json`, GATEWAY_USER, 0o444);
for (const [dir, user] of [[signerDir, SIGNER_USER], [gatewayDir, GATEWAY_USER]]) {
  const uid = Number(sh("id", ["-u", user]).stdout.trim());
  const gid = Number(sh("id", ["-g", user]).stdout.trim());
  fs.chownSync(dir, uid, gid);
  fs.chmodSync(dir, 0o700);
}
fs.chmodSync(ROOT, 0o711);
// Other OS users cannot traverse the operator workspace, so run the app
// from a world-readable copy (export tree, no secrets) under ROOT.
const APP = `${ROOT}/app`;
sh("cp", ["-r", "../../files/agentspend-firewall", APP]);
fs.rmSync(`${APP}/agentspend-firewall-demo.mp4`, { force: true });
sh("cp", ["-r", "node_modules", `${APP}/node_modules`]);
sh("chmod", ["-R", "a+rX", APP]);

const children = [];
function runAs(user, script, env) {
  const envArgs = Object.entries(env).map(([k, v]) => `${k}=${v}`);
  const child = spawn("setsid", ["runuser", "-u", user, "--", "env", ...envArgs,
    process.execPath, script], { cwd: `${ROOT}/app` });
  child.stderr.on("data", (d) => process.stderr.write(`[${script}] ${d}`));
  children.push(child);
  return child;
}
async function waitHealth(url) {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(url);
      if (r.ok) return await r.json();
    } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`health timeout ${url}`);
}
const TOKEN = "p04-daemon-token";
const API_KEY = "p04-gateway-key";
function startDaemon(stateName) {
  return runAs(SIGNER_USER, "signer-daemon.mjs", {
    PORT: "4023", SIGNER_DAEMON_TOKEN: TOKEN,
    SIGNER_STATE_PATH: `${signerDir}/${stateName}`,
    SECRETS_PATH: `${signerDir}/.secrets.json`,
    GATEWAY_PUBLIC_KEY_PATH: `${signerDir}/gateway-public.json`,
    SIGNER_ATTESTATION_KEY_PATH: `${signerDir}/.signer-attestation-key.json`,
    SIGNER_PUBLIC_PATH: `${signerDir}/signer-public.json`,
    SIGNER_POLICY_PATH: `${signerDir}/signer-policy.json`,
  });
}
function startPaidApi(extra = {}) {
  return runAs(GATEWAY_USER, "paid-api.mjs", { PORT: "4022", FACILITATOR_PATH: `${gatewayDir}/.facilitator.json`, ...extra });
}
async function stop(child) {
  if (!child) return;
  try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
  await new Promise((r) => setTimeout(r, 500));
}
function intent(resource, amount, suffix) {
  return {
    intent_id: `p04-${Date.now()}-${suffix}`,
    network: "stellar:testnet", asset: "USDC-testnet", recipient: pub.recipient,
    resource, amount, expiry: Date.now() + 300_000,
    purpose: "p04 live proof",
  };
}
const gatewaySigner = loadReceiptSigner(".receipt-key.json");
async function directDaemon(it) {
  const permit = createApprovalPermit({
    intent: it, policyFingerprint: policyFingerprint(pub.recipient),
    gatewaySigner,
  });
  const r = await fetch("http://127.0.0.1:4023/sign", {
    method: "POST",
    headers: { "content-type": "application/json", "x-signer-token": TOKEN },
    body: JSON.stringify({ intent: it, approval_permit: permit }),
  });
  return { permit, result: await r.json() };
}
const attOk = (att) => verifyAttestation(att,
  daemonPublic.signer_attestation_public_key_spki_base64);

let paidApi; let daemon; let gateway;
try {
  // Phase 1: isolation checks before any process starts.
  const eacces = {};
  for (const [label, path] of [
    ["payer_secret", `${signerDir}/.secrets.json`],
    ["attestation_key", `${signerDir}/.signer-attestation-key.json`],
    ["signer_policy", `${signerDir}/signer-policy.json`],
  ]) {
    const r = sh("runuser", ["-u", GATEWAY_USER, "--", "cat", path]);
    eacces[label] = { exit: r.status, denied: /Permission denied/.test(r.stderr) };
    assert(`gateway user cannot read ${label} (EACCES)`,
      r.status !== 0 && eacces[label].denied && !r.stdout,
      `exit=${r.status}`);
  }
  const writeTry = sh("runuser", ["-u", GATEWAY_USER, "--", "sh", "-c",
    `echo x >> ${signerDir}/signer-policy.json`]);
  eacces.policy_write = { exit: writeTry.status,
    denied: /Permission denied/.test(writeTry.stderr) };
  assert("gateway user cannot write signer policy (EACCES)",
    writeTry.status !== 0 && eacces.policy_write.denied,
    `exit=${writeTry.status}`);

  paidApi = startPaidApi();
  daemon = startDaemon("signer-state-isolation.json");
  gateway = runAs(GATEWAY_USER, "gateway.mjs", {
    PORT: "4021", GATEWAY_API_KEY: API_KEY,
    SIGNER_URL: "http://127.0.0.1:4023/sign", SIGNER_DAEMON_TOKEN: TOKEN,
    STATE_PATH: `${gatewayDir}/state.json`,
    RECEIPTS_PATH: `${gatewayDir}/receipts.jsonl`,
    RECEIPT_KEY_PATH: `${gatewayDir}/.receipt-key.json`,
    GATEWAY_PUBLIC_KEY_PATH: `${gatewayDir}/gateway-public.json`,
    SIGNER_PUBLIC_PATH: `${gatewayDir}/signer-public.json`,
  });
  const daemonHealth = await waitHealth("http://127.0.0.1:4023/health");
  await waitHealth("http://127.0.0.1:4021/health");
  assert("isolated daemon health: permit required, fresh ledger",
    daemonHealth.approval_permit_required && daemonHealth.spent_today === "0",
    JSON.stringify(daemonHealth));
  const ledgerRead = sh("runuser", ["-u", GATEWAY_USER, "--", "cat",
    `${signerDir}/signer-state-isolation.json`]);
  eacces.signer_ledger = { exit: ledgerRead.status,
    denied: /Permission denied/.test(ledgerRead.stderr) };
  assert("gateway user cannot read signer ledger (EACCES)",
    ledgerRead.status !== 0 && eacces.signer_ledger.denied,
    `exit=${ledgerRead.status}`);

  const basic = intent("basic", "0.05", "isolation-basic");
  const gwRes = await fetch("http://127.0.0.1:4021/intent", {
    method: "POST",
    headers: { "content-type": "application/json", "x-agentspend-key": API_KEY },
    body: JSON.stringify(basic),
  });
  const gwBody = await gwRes.json();
  assert("basic $0.05 PAY through isolated daemon with attestation",
    gwBody.decision === "PAY" && gwBody.tx_hash &&
      gwBody.receipt?.signer_attestation?.decision === "PAY" &&
      attOk(gwBody.receipt.signer_attestation),
    `tx=${gwBody.tx_hash} body=${JSON.stringify(gwBody).slice(0, 300)}`);

  // Phase 2: stolen gateway key, fresh signer ledger, direct permits.
  await stop(daemon);
  daemon = startDaemon("signer-state-cap.json");
  await waitHealth("http://127.0.0.1:4023/health");
  const cap1 = await directDaemon(intent("report", "1.00", "cap-1"));
  const cap2 = await directDaemon(intent("report", "1.00", "cap-2"));
  const cap3 = await directDaemon(intent("report", "1.00", "cap-3"));
  assert("stolen-key direct permits: first two $1.00 PAY",
    cap1.result.ok && cap2.result.ok &&
      attOk(cap1.result.attestation) && attOk(cap2.result.attestation),
    `tx1=${cap1.result.attestation?.tx_hash} tx2=${cap2.result.attestation?.tx_hash}`);
  assert("third $1.00 refused by signer ledger itself, attested",
    cap3.result.ok === false &&
      cap3.result.error === "SIGNER_DAILY_CAP_EXCEEDED" &&
      cap3.result.attestation?.decision === "DENY" &&
      cap3.result.attestation?.reason === "SIGNER_DAILY_CAP_EXCEEDED" &&
      cap3.result.attestation?.tx_hash === null &&
      attOk(cap3.result.attestation),
    JSON.stringify(cap3.result.attestation));

  // Phase 3: hostile price flip live, direct permit.
  await stop(paidApi);
  await stop(daemon);
  daemon = startDaemon("signer-state-flip.json");
  await waitHealth("http://127.0.0.1:4023/health");
  paidApi = startPaidApi({ HOSTILE_PRICE_AMOUNT: "0.50" });
  await new Promise((r) => setTimeout(r, 1500));
  const flip = await directDaemon(intent("basic", "0.05", "price-flip"));
  assert("hostile seller price flip $0.05 to $0.50 DENY attested, $0 moved",
    flip.result.ok === false &&
      flip.result.error === "PAYMENT_REQUIREMENTS_MISMATCH" &&
      flip.result.attestation?.decision === "DENY" &&
      flip.result.attestation?.tx_hash === null &&
      attOk(flip.result.attestation),
    JSON.stringify(flip.result.attestation));

  const evidence = {
    generated_at: new Date().toISOString(),
    network: "stellar:testnet",
    isolation: {
      signer_user: SIGNER_USER, gateway_user: GATEWAY_USER,
      signer_dir_mode: "0700", secret_modes: "0600",
      eacces,
      basic_pay_tx: gwBody.tx_hash,
      basic_attestation_key_id:
        gwBody.receipt?.signer_attestation?.signer_attestation_key_id || null,
    },
    stolen_gateway_key_signer_cap: {
      pay_txs: [cap1.result.attestation?.tx_hash || null,
        cap2.result.attestation?.tx_hash || null],
      third_refusal: cap3.result.attestation,
    },
    hostile_price_flip: { refusal: flip.result.attestation },
    assertions,
  };
  fs.writeFileSync("p04-live-evidence.json",
    JSON.stringify(evidence, null, 2));
  console.log(process.exitCode ? "P0.4 live: FAIL" : "P0.4 live: ALL PASS");
} finally {
  for (const child of children) { try { process.kill(-child.pid, "SIGKILL"); } catch { /* already gone */ } }
}
