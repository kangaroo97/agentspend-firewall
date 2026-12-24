// One-time Stellar testnet setup for a fresh clone:
// fresh dedicated payer/recipient keypairs, Friendbot funding, USDC
// trustlines, public.json, and testnet USDC for the payer via a DEX path
// payment when the orderbook can fill it. Secrets are written only to
// .secrets.json (chmod 600) and never printed. Re-running reuses the same
// keypairs. If the DEX cannot fill, fund the payer from the Circle testnet
// faucet instead: https://faucet.circle.com (Stellar Testnet, USDC).
import fs from "node:fs";
import * as StellarSdk from "@stellar/stellar-sdk";
import { USDC_TESTNET_ISSUER, parseDecimalToBase, formatBase } from "./policy.mjs";

const horizon = new StellarSdk.Horizon.Server("https://horizon-testnet.stellar.org");
const usdc = new StellarSdk.Asset("USDC", USDC_TESTNET_ISSUER);

let secrets;
if (fs.existsSync(".secrets.json")) {
  secrets = JSON.parse(fs.readFileSync(".secrets.json", "utf8"));
  console.log("reusing existing keypairs");
} else {
  const payer = StellarSdk.Keypair.random();
  const recipient = StellarSdk.Keypair.random();
  secrets = {
    payer: { public: payer.publicKey(), secret: payer.secret() },
    recipient: { public: recipient.publicKey(), secret: recipient.secret() },
  };
  fs.writeFileSync(".secrets.json", JSON.stringify(secrets, null, 2), { mode: 0o600 });
  fs.chmodSync(".secrets.json", 0o600);
  console.log("generated fresh dedicated testnet keypairs");
}
fs.writeFileSync("public.json", JSON.stringify({
  payer: secrets.payer.public,
  recipient: secrets.recipient.public,
}, null, 2));
console.log("payer public:    ", secrets.payer.public);
console.log("recipient public:", secrets.recipient.public);

async function retry(fn, label, attempts = 6) {
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      return await fn();
    } catch (e) {
      const detail = e?.response?.data?.extras?.result_codes || e.message;
      console.log(`${label} attempt ${attempt} failed:`,
        JSON.stringify(detail).slice(0, 300));
      if (attempt === attempts) throw e;
      await new Promise((r) => setTimeout(r, 3_000 * attempt));
    }
  }
  throw new Error("unreachable");
}

async function fund(publicKey) {
  const res = await fetch(`https://friendbot.stellar.org?addr=${publicKey}`);
  console.log(`friendbot ${publicKey.slice(0, 8)}... HTTP ${res.status}`);
}

async function ensureTrustline(secret) {
  const keypair = StellarSdk.Keypair.fromSecret(secret);
  const account = await retry(() => horizon.loadAccount(keypair.publicKey()), "loadAccount");
  const has = account.balances.some(
    (b) => b.asset_code === "USDC" && b.asset_issuer === USDC_TESTNET_ISSUER);
  if (has) {
    console.log(`USDC trustline exists ${keypair.publicKey().slice(0, 8)}...`);
    return;
  }
  const tx = new StellarSdk.TransactionBuilder(account, {
    fee: "10000", networkPassphrase: StellarSdk.Networks.TESTNET,
  }).addOperation(StellarSdk.Operation.changeTrust({ asset: usdc }))
    .setTimeout(120).build();
  tx.sign(keypair);
  const result = await retry(() => horizon.submitTransaction(tx), "submitTrustline");
  console.log(`trustline tx ${keypair.publicKey().slice(0, 8)}... hash=${result.hash}`);
}

async function usdcBalanceBase(publicKey) {
  const account = await retry(() => horizon.loadAccount(publicKey), "loadAccount");
  const balance = account.balances.find(
    (b) => b.asset_code === "USDC" && b.asset_issuer === USDC_TESTNET_ISSUER);
  return balance ? parseDecimalToBase(balance.balance, { allowZero: true }) : 0n;
}

await fund(secrets.payer.public);
await fund(secrets.recipient.public);
await ensureTrustline(secrets.payer.secret);
await ensureTrustline(secrets.recipient.secret);

let payerUsdc = await usdcBalanceBase(secrets.payer.public);
console.log("payer USDC before:", formatBase(payerUsdc));
if (payerUsdc < 11_500_000n) {
  try {
    const keypair = StellarSdk.Keypair.fromSecret(secrets.payer.secret);
    const account = await retry(() => horizon.loadAccount(keypair.publicKey()), "loadAccount");
    const tx = new StellarSdk.TransactionBuilder(account, {
      fee: "10000", networkPassphrase: StellarSdk.Networks.TESTNET,
    }).addOperation(StellarSdk.Operation.pathPaymentStrictReceive({
      sendAsset: StellarSdk.Asset.native(),
      sendMax: "50",
      destination: keypair.publicKey(),
      destAsset: usdc,
      destAmount: "2",
      path: [],
    })).setTimeout(120).build();
    tx.sign(keypair);
    const result = await retry(() => horizon.submitTransaction(tx), "submitPathPayment");
    console.log(`DEX path payment XLM to 2 USDC tx hash=${result.hash}`);
  } catch (e) {
    console.log("DEX acquisition failed; use the Circle testnet faucet for payer",
      secrets.payer.public);
  }
  payerUsdc = await usdcBalanceBase(secrets.payer.public);
}
console.log("payer USDC after:", formatBase(payerUsdc));
console.log("recipient USDC:", formatBase(await usdcBalanceBase(secrets.recipient.public)));
if (payerUsdc < 11_500_000n) {
  console.log("payer still needs at least 1.15 testnet USDC for the Day 1 live sequence");
  process.exitCode = 1;
}
