// Anchors a receipt-chain head hash in a Stellar testnet transaction memo.
// The anchor tx is a 0.0000001 XLM self-payment from the local facilitator
// fee-payer account carrying Memo.hash(head). Afterwards anyone can run:
//   node verify-receipts.mjs <bundle> --anchor-tx <tx hash>
// and confirm the bundle head existed at that ledger, unchanged.
// Testnet only. The facilitator secret is read from .facilitator.json and
// never printed.
import fs from "node:fs";
import * as StellarSdk from "@stellar/stellar-sdk";
import { verifyBundle } from "./verify-receipts.mjs";

const bundlePath = process.argv[2] || "receipts-bundle.json";
const bundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
const check = verifyBundle(bundle);
if (!check.ok) {
  console.error(`refusing to anchor invalid bundle: ${check.errors.join("; ")}`);
  process.exit(1);
}
if (!/^[0-9a-f]{64}$/.test(bundle.head_hash || "")) {
  console.error("bundle head_hash is not a sha256 hex string");
  process.exit(1);
}

const facilitator = JSON.parse(fs.readFileSync(".facilitator.json", "utf8"));
const keypair = StellarSdk.Keypair.fromSecret(facilitator.secret);
if (keypair.publicKey() !== facilitator.public) {
  console.error("facilitator key mismatch");
  process.exit(1);
}
const server = new StellarSdk.Horizon.Server("https://horizon-testnet.stellar.org");
const account = await server.loadAccount(facilitator.public);
const tx = new StellarSdk.TransactionBuilder(account, {
  fee: StellarSdk.BASE_FEE,
  networkPassphrase: StellarSdk.Networks.TESTNET,
})
  .addOperation(StellarSdk.Operation.payment({
    destination: facilitator.public,
    asset: StellarSdk.Asset.native(),
    amount: "0.0000001",
  }))
  .addMemo(StellarSdk.Memo.hash(Buffer.from(bundle.head_hash, "hex")))
  .setTimeout(60)
  .build();
tx.sign(keypair);
const result = await server.submitTransaction(tx);
const anchor = {
  anchor_tx: result.hash,
  ledger: result.ledger,
  head_hash: bundle.head_hash,
  receipt_count: bundle.count,
  source: facilitator.public,
  network: "stellar:testnet",
  ts: new Date().toISOString(),
};
fs.writeFileSync("receipt-anchor.json", JSON.stringify(anchor, null, 2));
console.log(JSON.stringify(anchor, null, 2));
