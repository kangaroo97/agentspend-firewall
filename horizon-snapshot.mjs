// Save Horizon evidence for the shipped proof bundle so verification does
// not depend entirely on testnet Horizon staying available. Public data
// only: transactions, effects, account balances, payer debits in window.
import fs from "node:fs";

const HORIZON = "https://horizon-testnet.stellar.org";
const fromLedger = Number(process.argv[2] || 6413000);
const toLedger = Number(process.argv[3] || 6415000);
const bundle = JSON.parse(fs.readFileSync("receipts-bundle.json", "utf8"));
const anchor = JSON.parse(fs.readFileSync("receipt-anchor.json", "utf8"));
const pub = JSON.parse(fs.readFileSync("public.json", "utf8"));

async function get(path) {
  const res = await fetch(`${HORIZON}${path}`,
    { signal: AbortSignal.timeout(20_000) });
  if (!res.ok) throw new Error(`Horizon ${path} HTTP ${res.status}`);
  return res.json();
}
const trimTx = (tx) => ({
  hash: tx.hash, ledger: tx.ledger, created_at: tx.created_at,
  successful: tx.successful, source_account: tx.source_account,
  fee_charged: tx.fee_charged, memo_type: tx.memo_type, memo: tx.memo,
  operation_count: tx.operation_count,
});
const trimEffect = (e) => ({
  type: e.type, account: e.account, asset_type: e.asset_type,
  asset_code: e.asset_code, asset_issuer: e.asset_issuer,
  amount: e.amount, paging_token: e.paging_token,
});

const payments = [];
for (const receipt of bundle.receipts.filter((r) => r.decision === "PAY")) {
  const tx = await get(`/transactions/${receipt.tx_hash}`);
  const effects = await get(`/transactions/${receipt.tx_hash}/effects?limit=50`);
  payments.push({
    seq: receipt.seq, amount: receipt.intent.amount,
    recipient: receipt.intent.recipient,
    tx: trimTx(tx),
    effects: (effects._embedded?.records || []).map(trimEffect),
  });
}
const anchorTx = await get(`/transactions/${anchor.anchor_tx}`);
const accounts = {};
for (const [name, address] of [["payer", pub.payer], ["recipient", pub.recipient]]) {
  const account = await get(`/accounts/${address}`);
  accounts[name] = {
    account_id: account.account_id, sequence: account.sequence,
    last_modified_ledger: account.last_modified_ledger,
    balances: account.balances,
  };
}
// Every payer USDC debit in the completeness window, from Horizon effects.
const debits = [];
let url = `/accounts/${pub.payer}/transactions?order=asc&limit=200`;
while (url) {
  const page = await get(url);
  const records = page._embedded?.records || [];
  if (records.length === 0) break;
  for (const tx of records) {
    if (tx.ledger < fromLedger || tx.ledger > toLedger || !tx.successful) continue;
    const effects = await get(`/transactions/${tx.hash}/effects?limit=50`);
    for (const e of effects._embedded?.records || []) {
      if (e.type === "account_debited" && e.account === pub.payer &&
          e.asset_code === "USDC") {
        debits.push({ tx_hash: tx.hash, ledger: tx.ledger, amount: e.amount,
          asset_issuer: e.asset_issuer });
      }
    }
  }
  const next = page._links?.next?.href;
  url = next ? next.replace(HORIZON, "") : null;
  if (records[records.length - 1].ledger > toLedger) break;
}

const snapshot = {
  fetched_at: new Date().toISOString(),
  source: HORIZON,
  network: "stellar:testnet",
  bundle_head_hash: bundle.head_hash,
  completeness_window: { from_ledger: fromLedger, to_ledger: toLedger },
  payments,
  anchor: { ...anchor, tx: trimTx(anchorTx) },
  accounts,
  payer_usdc_debits_in_window: debits,
};
fs.writeFileSync("horizon-snapshot.json", JSON.stringify(snapshot, null, 2));
console.log(`horizon-snapshot.json written: ${payments.length} PAY txs, ` +
  `anchor ledger ${anchorTx.ledger}, ${debits.length} payer USDC debits ` +
  `in ledgers ${fromLedger}-${toLedger}`);
