// Independently started signer daemon: the deployment boundary.
//
// The operator starts this process separately from the gateway, ideally as
// a different OS user or container that alone can read the payer secret
// and write the signer ledger. All signer configuration comes from THIS
// process's environment, set by the operator or init system:
//
//   SECRETS_PATH            payer secret file (default .secrets.json)
//   SIGNER_STATE_PATH       permit ledger (default signer-state.json;
//                           keep it on durable storage, not /tmp)
//   GATEWAY_PUBLIC_KEY_PATH operator-provisioned pin (gateway-public.json)
//   RESOURCE_URL            optional fixed paid-API URL override
//   SIGNER_DAEMON_TOKEN     required shared token for POST /sign
//   PORT                    default 4023, binds 127.0.0.1
//
// The gateway knows only SIGNER_URL and the token. It cannot choose the
// signer command, secret path, ledger path, or key pin, and a compromised
// gateway still needs a policy-bounded permit for every payment; the
// daemon independently enforces permit, catalog, allowlist, per-tx
// ceiling, and its own daily cap before reading the secret.
import http from "node:http";
import crypto from "node:crypto";
import { processSignerEnvelope } from "./signer-core.mjs";
import { signerStateSummary } from "./signer-state.mjs";
import { DAILY_CAP_BASE, PER_TX_CAP_BASE, formatBase } from "./policy.mjs";

const PORT = Number(process.env.PORT || 4023);
const TOKEN = process.env.SIGNER_DAEMON_TOKEN || "";
const ALLOW_UNAUTHENTICATED_LOCAL =
  process.env.ALLOW_UNAUTHENTICATED_LOCAL === "1";
if (!TOKEN && !ALLOW_UNAUTHENTICATED_LOCAL) {
  throw new Error(
    "SIGNER_DAEMON_TOKEN is required; set ALLOW_UNAUTHENTICATED_LOCAL=1 " +
    "only for an explicitly local test daemon");
}
const config = {
  signerStatePath: process.env.SIGNER_STATE_PATH || "signer-state.json",
  gatewayPublicKeyPath:
    process.env.GATEWAY_PUBLIC_KEY_PATH || "gateway-public.json",
  secretsPath: process.env.SECRETS_PATH || ".secrets.json",
  resourceUrl: process.env.RESOURCE_URL || undefined,
  attestationKeyPath:
    process.env.SIGNER_ATTESTATION_KEY_PATH || ".signer-attestation-key.json",
  signerPublicPath: process.env.SIGNER_PUBLIC_PATH || "signer-public.json",
  policyPath: process.env.SIGNER_POLICY_PATH || "signer-policy.json",
};

function tokenOk(req) {
  if (!TOKEN) return true;
  const presented = Buffer.from(req.headers["x-signer-token"] || "");
  const expected = Buffer.from(TOKEN);
  return presented.length === expected.length &&
    crypto.timingSafeEqual(presented, expected);
}

const server = http.createServer(async (req, res) => {
  const send = (status, body) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  try {
    if (req.method === "GET" && req.url === "/health") {
      const summary = signerStateSummary(config.signerStatePath);
      return send(200, {
        ok: true,
        service: "agentspend-signer-daemon",
        approval_permit_required: true,
        per_tx_cap: formatBase(PER_TX_CAP_BASE),
        daily_cap: formatBase(DAILY_CAP_BASE),
        spent_today: formatBase(BigInt(summary.spentTodayBase)),
        reserved: formatBase(BigInt(summary.reservedBase)),
        day: summary.day,
      });
    }
    if (req.method === "POST" && req.url === "/sign") {
      if (!tokenOk(req)) {
        return send(401, { ok: false, error: "UNAUTHORIZED", phase: "preflight" });
      }
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 65_536) {
          return send(413, { ok: false, error: "ENVELOPE_TOO_LARGE", phase: "preflight" });
        }
        chunks.push(chunk);
      }
      let envelope;
      try {
        envelope = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        return send(400, { ok: false, error: "INVALID_INTENT_JSON", phase: "preflight" });
      }
      // Only intent and permit cross this boundary. Any config fields a
      // caller adds are ignored: daemon configuration is operator-owned.
      const result = await processSignerEnvelope(
        { intent: envelope?.intent, approval_permit: envelope?.approval_permit },
        config);
      return send(200, result);
    }
    return send(404, { ok: false, error: "NOT_FOUND", phase: "preflight" });
  } catch (e) {
    return send(500, { ok: false, error: "SIGNER_DAEMON_ERROR",
      phase: "preflight", detail: e.message });
  }
});
server.listen(PORT, "127.0.0.1", () =>
  console.log(`signer-daemon on 127.0.0.1:${PORT} permit required, ` +
    `daily cap ${formatBase(DAILY_CAP_BASE)}`));
