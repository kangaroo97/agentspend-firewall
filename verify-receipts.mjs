// Standalone receipt verifier: anyone with a bundle export can check it
// without trusting the gateway process that produced it.
//
//   node verify-receipts.mjs receipts-bundle.json
//   node verify-receipts.mjs receipts-bundle.json --expected-head <sha256>
//   node verify-receipts.mjs receipts-bundle.json --horizon
//   node verify-receipts.mjs receipts-bundle.json --anchor-tx <tx hash>
//   node verify-receipts.mjs receipts.jsonl --public-key <spki base64>
//
// --horizon cross-checks every PAY receipt against Stellar testnet: the tx
// must be successful and its effects must credit exactly the receipt amount
// of USDC to exactly the receipt recipient. --anchor-tx checks that a
// testnet transaction's hash memo commits to this bundle's head hash.
// --payer <account> --from-ledger <n> --to-ledger <n> proves completeness
// in the other direction: every outgoing payer USDC debit in that ledger
// window must match exactly one PAY receipt, so a DENY cannot hide a
// payment to a different recipient.
import fs from "node:fs";
import { pathToFileURL } from "node:url";
import {
  RESOURCE_CATALOG, PER_TX_CAP_BASE, DAILY_CAP_BASE, USDC_TESTNET_ISSUER,
  parseDecimalToBase, formatBase,
} from "./policy.mjs";
import { GENESIS_HASH, publicKeyFromBase64, verifyChain } from "./receipts.mjs";
import { verifyAttestation } from "./signer-attestation.mjs";

const HORIZON = "https://horizon-testnet.stellar.org";

export function verifyBundle(bundle, { expectedHead = null, expectedKeyId = null, expectedSignerKeyId = null } = {}) {
  const errors = [];
  if (!bundle || typeof bundle !== "object") {
    return { ok: false, errors: ["bundle is not an object"] };
  }
  if (bundle.genesis_hash !== GENESIS_HASH) errors.push("genesis_hash mismatch");
  if (typeof bundle.signer_public_key_spki_base64 !== "string") {
    errors.push("missing signer_public_key_spki_base64");
    return { ok: false, errors };
  }
  let publicKey;
  let keyId;
  try {
    ({ publicKey, keyId } = publicKeyFromBase64(bundle.signer_public_key_spki_base64));
  } catch (e) {
    return { ok: false, errors: [`unparseable signer public key: ${e.message}`] };
  }
  if (bundle.signer_key_id !== keyId) errors.push("signer_key_id does not match public key");
  if (expectedKeyId && keyId !== expectedKeyId) {
    errors.push(`signer key ${keyId} != expected ${expectedKeyId}`);
  }
  if (!Array.isArray(bundle.receipts)) {
    return { ok: false, errors: [...errors, "receipts is not an array"] };
  }
  if (bundle.count !== bundle.receipts.length) errors.push("count does not match receipts");

  const chain = verifyChain(bundle.receipts, publicKey, keyId);
  errors.push(...chain.errors);
  if (bundle.head_hash !== chain.headHash) errors.push("head_hash does not match last receipt");
  if (expectedHead && chain.headHash !== expectedHead) {
    errors.push(`head ${chain.headHash} != expected ${expectedHead}`);
  }
  if (bundle.policy_fingerprint && chain.policyFingerprint &&
      bundle.policy_fingerprint !== chain.policyFingerprint) {
    errors.push("bundle policy_fingerprint does not match receipts");
  }

  // Daemon attestations: signer results must be signed by the daemon key,
  // pinned by expectedSignerKeyId when supplied. PAY receipts and signer
  // preflight DENYs (reason PAYMENT_REQUIREMENTS_MISMATCH) must carry a
  // valid attestation bound to the same permit, intent, decision, and tx.
  const daemonPublicKey = bundle.signer_attestation_public_key_spki_base64;
  if (expectedSignerKeyId) {
    if (bundle.signer_attestation_key_id !== expectedSignerKeyId) {
      errors.push(
        `signer attestation key ${bundle.signer_attestation_key_id} != ` +
        `expected ${expectedSignerKeyId}`);
    }
    if (typeof daemonPublicKey !== "string") {
      errors.push("missing signer_attestation_public_key_spki_base64");
    }
  }
  let attestationCount = 0;
  for (const receipt of bundle.receipts) {
    const att = receipt.signer_attestation;
    const needsAttestation = receipt.decision === "PAY" ||
      receipt.reason === "PAYMENT_REQUIREMENTS_MISMATCH";
    if (expectedSignerKeyId && needsAttestation && !att) {
      errors.push(`seq=${receipt.seq}: missing daemon attestation`);
      continue;
    }
    if (!att) continue;
    attestationCount += 1;
    if (typeof daemonPublicKey !== "string" ||
        !verifyAttestation(att, daemonPublicKey)) {
      errors.push(`seq=${receipt.seq}: daemon attestation signature invalid`);
    }
    if (att.permit_id !== receipt.permit_id ||
        att.intent_id !== receipt.intent?.intent_id ||
        att.decision !== receipt.decision ||
        att.reason !== receipt.reason ||
        att.tx_hash !== receipt.tx_hash ||
        att.amount !== receipt.intent?.amount ||
        att.resource !== receipt.intent?.resource ||
        att.recipient !== receipt.intent?.recipient) {
      errors.push(`seq=${receipt.seq}: daemon attestation binding mismatch`);
    }
  }

  let payCount = 0;
  let denyCount = 0;
  let errorCount = 0;
  let totalPaidBase = 0n;
  const paidTxHashes = new Set();
  const paidByDay = new Map();
  for (const receipt of bundle.receipts) {
    const at = `seq=${receipt.seq}`;
    if (receipt.decision === "PAY") {
      payCount += 1;
      const resource = RESOURCE_CATALOG[receipt.intent?.resource];
      const amountBase = parseDecimalToBase(receipt.intent?.amount);
      if (!resource) errors.push(`${at}: PAY for unknown resource`);
      if (amountBase === null) errors.push(`${at}: PAY with unparseable amount`);
      if (resource && amountBase !== null && amountBase !== resource.amountBase) {
        errors.push(`${at}: PAY amount does not match catalog price`);
      }
      if (amountBase !== null && amountBase > PER_TX_CAP_BASE) {
        errors.push(`${at}: PAY above per-tx cap`);
      }
      if (receipt.settlement_success !== true) {
        errors.push(`${at}: PAY without settlement_success`);
      }
      if (paidTxHashes.has(receipt.tx_hash)) errors.push(`${at}: duplicate PAY tx_hash`);
      paidTxHashes.add(receipt.tx_hash);
      if (amountBase !== null) {
        totalPaidBase += amountBase;
        const day = String(receipt.ts).slice(0, 10);
        paidByDay.set(day, (paidByDay.get(day) ?? 0n) + amountBase);
      }
    } else if (receipt.decision === "DENY") {
      denyCount += 1;
      if (receipt.settlement_success === true) {
        errors.push(`${at}: DENY claims settlement success`);
      }
    } else if (receipt.decision === "ERROR") {
      errorCount += 1;
    }
    for (const field of ["spent_today", "reserved"]) {
      const value = parseDecimalToBase(receipt[field], { allowZero: true });
      if (value === null) errors.push(`${at}: ${field} is not a valid decimal`);
      if (value !== null && value > DAILY_CAP_BASE) {
        errors.push(`${at}: ${field} above daily cap`);
      }
    }
  }
  for (const [day, total] of paidByDay) {
    if (total > DAILY_CAP_BASE) {
      errors.push(`PAY total ${formatBase(total)} on ${day} above daily cap`);
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    count: bundle.receipts.length,
    attestationCount,
    headHash: chain.headHash,
    signerKeyId: keyId,
    policyFingerprint: chain.policyFingerprint,
    payCount,
    denyCount,
    errorCount,
    totalPaid: formatBase(totalPaidBase),
  };
}

async function horizonJson(path) {
  const res = await fetch(`${HORIZON}${path}`, { signal: AbortSignal.timeout(20_000) });
  if (!res.ok) throw new Error(`Horizon ${path} HTTP ${res.status}`);
  return res.json();
}

export async function verifyPayReceiptsOnHorizon(bundle) {
  const errors = [];
  const checked = [];
  for (const receipt of bundle.receipts.filter((r) => r.decision === "PAY")) {
    try {
      const tx = await horizonJson(`/transactions/${receipt.tx_hash}`);
      if (tx.successful !== true) {
        errors.push(`seq=${receipt.seq}: Horizon tx not successful`);
        continue;
      }
      const effects = await horizonJson(
        `/transactions/${receipt.tx_hash}/effects?limit=50`);
      const credited = (effects._embedded?.records || []).filter((e) =>
        e.type === "account_credited" &&
        e.account === receipt.intent.recipient &&
        e.asset_code === "USDC" &&
        e.asset_issuer === USDC_TESTNET_ISSUER &&
        parseDecimalToBase(e.amount, { allowZero: true }) ===
          parseDecimalToBase(receipt.intent.amount));
      if (credited.length !== 1) {
        errors.push(
          `seq=${receipt.seq}: expected exactly one matching USDC credit effect, ` +
          `found ${credited.length}`);
        continue;
      }
      checked.push({ seq: receipt.seq, tx_hash: receipt.tx_hash, ledger: tx.ledger });
    } catch (e) {
      errors.push(`seq=${receipt.seq}: Horizon check failed: ${e.message}`);
    }
  }
  return { ok: errors.length === 0, errors, checked };
}

export async function verifyAnchor(bundle, anchorTxHash) {
  const tx = await horizonJson(`/transactions/${anchorTxHash}`);
  const memoHex = tx.memo_type === "hash" && typeof tx.memo === "string"
    ? Buffer.from(tx.memo, "base64").toString("hex")
    : null;
  const errors = [];
  if (tx.successful !== true) errors.push("anchor tx not successful");
  if (memoHex !== bundle.head_hash) {
    errors.push(`anchor memo ${memoHex} != bundle head ${bundle.head_hash}`);
  }
  return { ok: errors.length === 0, errors, ledger: tx.ledger, createdAt: tx.created_at };
}


// Pure comparison used by the Horizon completeness check and unit tests.
// debits: [{ tx_hash, amountBase }] for every payer USDC debit in window.
export function comparePayerDebits(bundle, debits) {
  const errors = [];
  const expected = new Map();
  for (const receipt of bundle.receipts.filter((r) => r.decision === "PAY")) {
    const amountBase = parseDecimalToBase(receipt.intent?.amount);
    if (amountBase === null) {
      errors.push(`seq=${receipt.seq}: PAY amount unparseable for completeness`);
      continue;
    }
    const key = `${receipt.tx_hash}:${amountBase.toString()}`;
    expected.set(key, (expected.get(key) || 0) + 1);
  }
  let totalDebitBase = 0n;
  for (const debit of debits) {
    totalDebitBase += debit.amountBase;
    const key = `${debit.tx_hash}:${debit.amountBase.toString()}`;
    const remaining = expected.get(key) || 0;
    if (remaining === 0) {
      errors.push(
        `unreceipted payer USDC debit tx=${debit.tx_hash} ` +
        `amount=${formatBase(debit.amountBase)}`);
    } else if (remaining === 1) {
      expected.delete(key);
    } else {
      expected.set(key, remaining - 1);
    }
  }
  for (const key of expected.keys()) {
    errors.push(`PAY receipt debit missing on Horizon: ${key}`);
  }
  return {
    ok: errors.length === 0,
    errors,
    debitCount: debits.length,
    totalDebit: formatBase(totalDebitBase),
  };
}

async function horizonUrl(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(20_000) });
  if (!res.ok) throw new Error(`Horizon ${url} HTTP ${res.status}`);
  return res.json();
}

export async function verifyPayerCompleteness(bundle, { payer, fromLedger, toLedger }) {
  const debits = [];
  let url = `${HORIZON}/accounts/${payer}/transactions?limit=200&order=asc`;
  let pages = 0;
  while (url && pages < 50) {
    pages += 1;
    const page = await horizonUrl(url);
    const records = page._embedded?.records || [];
    let pastWindow = false;
    for (const tx of records) {
      if (tx.ledger > toLedger) { pastWindow = true; continue; }
      if (tx.ledger < fromLedger || tx.successful !== true) continue;
      const effects = await horizonJson(`/transactions/${tx.hash}/effects?limit=50`);
      for (const effect of effects._embedded?.records || []) {
        if (effect.type === "account_debited" && effect.account === payer &&
            effect.asset_code === "USDC" &&
            effect.asset_issuer === USDC_TESTNET_ISSUER) {
          const amountBase = parseDecimalToBase(effect.amount, { allowZero: true });
          if (amountBase !== null && amountBase > 0n) {
            debits.push({ tx_hash: tx.hash, amountBase, ledger: tx.ledger });
          }
        }
      }
    }
    if (pastWindow || records.length === 0) break;
    url = page._links?.next?.href || null;
  }
  const compared = comparePayerDebits(bundle, debits);
  return { ...compared, payer, fromLedger, toLedger, debits:
    debits.map((d) => ({ tx_hash: d.tx_hash, amount: formatBase(d.amountBase), ledger: d.ledger })) };
}

function loadBundle(path, publicKeyBase64) {
  const text = fs.readFileSync(path, "utf8");
  try {
    const parsed = JSON.parse(text);
    if (parsed && Array.isArray(parsed.receipts)) return parsed;
  } catch { /* fall through to JSONL */ }
  const receipts = text.split("\n").filter(Boolean).map((line) => JSON.parse(line));
  if (!publicKeyBase64) {
    throw new Error("JSONL input needs --public-key <spki base64>");
  }
  const { keyId } = publicKeyFromBase64(publicKeyBase64);
  return {
    version: 1,
    policy_fingerprint: receipts[0]?.policy_fingerprint ?? null,
    signer_public_key_spki_base64: publicKeyBase64,
    signer_key_id: keyId,
    genesis_hash: GENESIS_HASH,
    head_hash: receipts.length ? receipts[receipts.length - 1].receipt_hash : GENESIS_HASH,
    count: receipts.length,
    receipts,
  };
}

async function main(argv) {
  const [path, ...rest] = argv;
  if (!path) {
    console.error("usage: node verify-receipts.mjs <bundle.json|receipts.jsonl> " +
      "[--expected-head <hash>] [--expected-key-id <id>] " +
      "[--expected-signer-key-id <id>] [--public-key <base64>] " +
      "[--horizon] [--anchor-tx <hash>] " +
      "[--payer <account> --from-ledger <n> --to-ledger <n>]");
    return 2;
  }
  const option = (name) => {
    const index = rest.indexOf(name);
    return index >= 0 ? rest[index + 1] : null;
  };
  const bundle = loadBundle(path, option("--public-key"));
  const result = verifyBundle(bundle, {
    expectedHead: option("--expected-head"),
    expectedKeyId: option("--expected-key-id"),
    expectedSignerKeyId: option("--expected-signer-key-id"),
  });
  console.log(`${result.ok ? "PASS" : "FAIL"} receipt chain: ${result.count} receipts ` +
    `(${result.payCount} PAY, ${result.denyCount} DENY, ${result.errorCount} ERROR), ` +
    `total paid ${result.totalPaid} USDC`);
  console.log(`head ${result.headHash}`);
  console.log(`signer key ${result.signerKeyId}`);
  for (const error of result.errors) console.log(`FAIL ${error}`);
  let ok = result.ok;

  if (rest.includes("--horizon")) {
    const horizon = await verifyPayReceiptsOnHorizon(bundle);
    for (const check of horizon.checked) {
      console.log(`PASS Horizon seq=${check.seq} tx=${check.tx_hash} ledger=${check.ledger}`);
    }
    for (const error of horizon.errors) console.log(`FAIL ${error}`);
    ok = ok && horizon.ok;
  }
  const anchorTx = option("--anchor-tx");
  if (anchorTx) {
    const anchor = await verifyAnchor(bundle, anchorTx);
    if (anchor.ok) {
      console.log(`PASS anchor tx=${anchorTx} ledger=${anchor.ledger} at ${anchor.createdAt}`);
    }
    for (const error of anchor.errors) console.log(`FAIL anchor: ${error}`);
    ok = ok && anchor.ok;
  }
  const payer = option("--payer");
  const fromLedger = option("--from-ledger");
  const toLedger = option("--to-ledger");
  if (payer || fromLedger || toLedger) {
    if (!payer || !/^\d+$/.test(fromLedger || "") || !/^\d+$/.test(toLedger || "")) {
      console.log("FAIL payer completeness needs --payer, --from-ledger, --to-ledger");
      ok = false;
    } else {
      const completeness = await verifyPayerCompleteness(bundle, {
        payer, fromLedger: Number(fromLedger), toLedger: Number(toLedger),
      });
      if (completeness.ok) {
        console.log(`PASS payer completeness: ${completeness.debitCount} outgoing ` +
          `USDC debits totalling ${completeness.totalDebit} in ledgers ` +
          `${fromLedger}-${toLedger}, each matched to exactly one PAY receipt`);
      }
      for (const error of completeness.errors) console.log(`FAIL ${error}`);
      ok = ok && completeness.ok;
    }
  }
  console.log(ok ? "VERDICT: VALID" : "VERDICT: INVALID");
  return ok ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exit(await main(process.argv.slice(2)));
}
