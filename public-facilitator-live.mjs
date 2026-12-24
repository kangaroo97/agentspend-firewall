// Public facilitator live check: basic $0.05 through gateway + signer
// daemon, paid API settling via a public x402 facilitator
// (FACILITATOR_URL env, default Rail402 testnet). Testnet only.
import { spawn } from "node:child_process";
import fs from "node:fs";

const FACILITATOR_URL = process.env.FACILITATOR_URL ||
  "https://testnet.rail402.dev";
const pub = JSON.parse(fs.readFileSync("public.json", "utf8"));
const tmp = "/tmp/agentspend-public-facilitator";
fs.rmSync(tmp, { recursive: true, force: true });
fs.mkdirSync(tmp, { recursive: true });
const children = [];
function run(script, env) {
  const child = spawn("setsid", [process.execPath, script], {
    env: { ...process.env, ...env },
  });
  child.stdout.on("data", (d) => process.stdout.write(`[${script}] ${d}`));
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
const TOKEN = "public-facilitator-daemon-token";
const API_KEY = "public-facilitator-gateway-key";
try {
  const supported = await (await fetch(`${FACILITATOR_URL}/supported`)).json();
  const stellarKinds = (supported.kinds || [])
    .filter((k) => k.network === "stellar:testnet");
  console.log("facilitator", FACILITATOR_URL, "stellar kinds",
    JSON.stringify(stellarKinds));
  if (!stellarKinds.some((k) => k.scheme === "exact")) {
    throw new Error("facilitator does not list exact stellar:testnet");
  }
  run("paid-api.mjs", { PORT: "4022", FACILITATOR_URL });
  run("signer-daemon.mjs", {
    PORT: "4023", SIGNER_DAEMON_TOKEN: TOKEN,
    SIGNER_STATE_PATH: `${tmp}/signer-state.json`,
  });
  run("gateway.mjs", {
    PORT: "4021", GATEWAY_API_KEY: API_KEY,
    SIGNER_URL: "http://127.0.0.1:4023/sign", SIGNER_DAEMON_TOKEN: TOKEN,
    STATE_PATH: `${tmp}/state.json`,
    RECEIPTS_PATH: `${tmp}/receipts.jsonl`,
  });
  await waitHealth("http://127.0.0.1:4023/health");
  await waitHealth("http://127.0.0.1:4021/health");
  await new Promise((r) => setTimeout(r, 1500));
  const intent = {
    intent_id: `pubfac-${Date.now()}-basic`,
    network: "stellar:testnet", asset: "USDC-testnet",
    recipient: pub.recipient, resource: "basic", amount: "0.05",
    expiry: Date.now() + 300_000, purpose: "public facilitator live check",
  };
  const res = await fetch("http://127.0.0.1:4021/intent", {
    method: "POST",
    headers: { "content-type": "application/json", "x-agentspend-key": API_KEY },
    body: JSON.stringify(intent),
  });
  const body = await res.json();
  console.log("gateway decision", body.decision, body.reason, "tx", body.tx_hash);
  console.log("gateway detail", JSON.stringify(body.detail || null).slice(0, 2000));
  const pass = body.decision === "PAY" && Boolean(body.tx_hash);
  if (pass) {
    const eff = await (await fetch(
      `https://horizon-testnet.stellar.org/transactions/${body.tx_hash}/effects`,
    )).json();
    const records = eff._embedded?.records || [];
    console.log("horizon effects", JSON.stringify(records.map((r) => ({
      account: r.account, type: r.type, amount: r.amount,
      asset_code: r.asset_code,
    }))));
    const credited = records.some((r) => r.type === "account_credited" &&
      r.account === pub.recipient && r.amount === "0.0500000");
    console.log(credited
      ? `PUBLIC FACILITATOR LIVE: PASS tx=${body.tx_hash}`
      : "PUBLIC FACILITATOR LIVE: FAIL horizon credit not found");
    process.exitCode = credited ? 0 : 1;
    fs.writeFileSync("public-facilitator-evidence.json", JSON.stringify({
      generated_at: new Date().toISOString(),
      facilitator_url: FACILITATOR_URL,
      stellar_kinds: stellarKinds,
      intent_id: intent.intent_id,
      decision: body.decision, tx_hash: body.tx_hash,
      settlement: body.settlement || null,
      horizon_effects: records.map((r) => ({
        account: r.account, type: r.type, amount: r.amount,
        asset_code: r.asset_code,
      })),
    }, null, 2));
  } else {
    console.log("PUBLIC FACILITATOR LIVE: FAIL no PAY");
    process.exitCode = 1;
  }
} finally {
  for (const child of children) {
    try { process.kill(-child.pid, "SIGKILL"); } catch { /* gone */ }
  }
}
