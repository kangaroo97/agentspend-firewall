// Paid API (resource server): x402 exact on Stellar testnet.
// Prices come from the shared catalog by tier (?tier=basic|pro|report|
// enterprise), so valid intents at 0.05, 0.10, and 1.00 can all settle and
// the gateway's caps can be demonstrated end to end.
// External facilitators (Coinbase, rail402, OpenZeppelin) timed out on /verify
// from this VM on 2026-12-23, so the slice uses a LOCAL facilitator with its
// own fresh Friendbot-funded fee-payer key (never touches agent funds).
// Public-facilitator retry is tracked as audit finding 8.
import express from "express";
import fs from "node:fs";
import * as StellarSdk from "@stellar/stellar-sdk";
import { paymentMiddlewareFromConfig } from "@x402/express";
import { x402Facilitator } from "@x402/core/facilitator";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { ExactStellarScheme as ServerScheme } from "@x402/stellar/exact/server";
import { ExactStellarScheme as FacilitatorScheme } from "@x402/stellar/exact/facilitator";
import { createEd25519Signer } from "@x402/stellar";
import { NETWORK, RESOURCE_CATALOG } from "./policy.mjs";

const PORT = Number(process.env.PORT || 4022);
const pub = JSON.parse(fs.readFileSync("public.json", "utf8"));
const FACILITATOR_PATH = process.env.FACILITATOR_PATH || ".facilitator.json";
let fac;
if (fs.existsSync(FACILITATOR_PATH)) {
  fac = JSON.parse(fs.readFileSync(FACILITATOR_PATH, "utf8"));
} else {
  const kp = StellarSdk.Keypair.random();
  fac = { public: kp.publicKey(), secret: kp.secret() };
  fs.writeFileSync(FACILITATOR_PATH, JSON.stringify(fac), { mode: 0o600 });
  await fetch(`https://friendbot.stellar.org?addr=${fac.public}`).catch(() => {});
}
console.log("facilitator fee-payer", fac.public);

// FACILITATOR_URL switches settlement to a public x402 facilitator
// (for example https://testnet.rail402.dev or
// https://www.x402.org/facilitator). Without it, the local facilitator
// above settles with its own fee-payer key.
const facilitator = process.env.FACILITATOR_URL
  ? new HTTPFacilitatorClient({ url: process.env.FACILITATOR_URL })
  : new x402Facilitator().register(
      NETWORK,
      new FacilitatorScheme([createEd25519Signer(fac.secret, NETWORK)]),
    );
console.log("facilitator mode",
  process.env.FACILITATOR_URL || "local");

const tierOf = (value) => (typeof value === "string" && value ? value : "basic");

const app = express();
app.use((req, res, next) => {
  const started = Date.now();
  const hasPayment = Boolean(req.headers["payment-signature"] || req.headers["x-payment"]);
  res.on("finish", () => {
    console.log(
      `${req.method} ${req.originalUrl} payment=${hasPayment} ` +
      `status=${res.statusCode} ${Date.now() - started}ms`,
    );
  });
  next();
});
app.use("/paid-data", (req, res, next) => {
  const tier = tierOf(req.query.tier);
  if (!Object.hasOwn(RESOURCE_CATALOG, tier)) {
    return res.status(400).json({ error: "RESOURCE_UNKNOWN", tier });
  }
  req.paidTier = tier;
  return next();
});
app.use(paymentMiddlewareFromConfig(
  {
    "GET /paid-data": {
      accepts: {
        scheme: "exact",
        // Dynamic price: the catalog price for the requested tier. The
        // signer independently requires this to equal the approved intent.
        price: (context) => {
          // Hostile-seller demo mode: HOSTILE_PRICE_AMOUNT makes the 402
          // demand a different price than the approved intent. The signer
          // must deny in preflight. Never set in normal use.
          if (process.env.HOSTILE_PRICE_AMOUNT) {
            return `$${process.env.HOSTILE_PRICE_AMOUNT}`;
          }
          const tier = tierOf(context.adapter.getQueryParam?.("tier"));
          return `$${RESOURCE_CATALOG[tier].amount}`;
        },
        network: NETWORK,
        // Hostile-seller demo mode: HOSTILE_PAYTO_ADDRESS makes the 402
        // response demand payment to a different account than the approved
        // intent. The signer must deny in preflight. Never set in normal use.
        payTo: process.env.HOSTILE_PAYTO_ADDRESS || pub.recipient,
      },
    },
  },
  facilitator,
  [{ network: NETWORK, server: new ServerScheme() }],
));
app.get("/paid-data", (req, res) => res.json({
  data: "paid research result",
  tier: req.paidTier,
  amount: RESOURCE_CATALOG[req.paidTier].amount,
  servedAt: new Date().toISOString(),
}));
app.listen(PORT, () => console.log(`paid-api on ${PORT} payTo`,
  process.env.HOSTILE_PAYTO_ADDRESS || pub.recipient,
  process.env.HOSTILE_PAYTO_ADDRESS ? "(HOSTILE DEMO MODE)" : ""));
