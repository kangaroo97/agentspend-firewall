// Operator provisioning for the gateway public-key pin.
//
// Run this once as the operator, not from the gateway process. It reads
// the gateway approval/receipt key, writes gateway-public.json naming its
// public key, and makes the pin read-only (mode 444). In deployment the
// pin file should be owned by the operator and not writable by either the
// gateway or signer OS user. The gateway refuses to start when the pin is
// missing or names a different key; it never writes the pin itself unless
// ALLOW_GATEWAY_WRITE_PIN=1 is set for an explicitly local test.
//
// Rotation is deliberate: rerun with --rotate, then restart gateway and
// signer daemon so both read the new pin.
import fs from "node:fs";
import { loadReceiptSigner } from "./receipts.mjs";
import { policyFingerprint } from "./policy.mjs";

const receiptKeyPath = process.env.RECEIPT_KEY_PATH || ".receipt-key.json";
const pinPath = process.env.GATEWAY_PUBLIC_KEY_PATH || "gateway-public.json";
const rotate = process.argv.includes("--rotate");
const signer = loadReceiptSigner(receiptKeyPath);
const recipient = JSON.parse(fs.readFileSync("public.json", "utf8")).recipient;
const pin = {
  gateway_public_key_spki_base64: signer.publicKeyBase64,
  gateway_key_id: signer.keyId,
  policy_fingerprint: policyFingerprint(recipient),
};
if (fs.existsSync(pinPath) && !rotate) {
  const existing = JSON.parse(fs.readFileSync(pinPath, "utf8"));
  if (existing.gateway_key_id === pin.gateway_key_id) {
    console.log(`pin already provisioned: ${pinPath} key ${pin.gateway_key_id}`);
    process.exit(0);
  }
  console.error(
    `pin ${pinPath} names ${existing.gateway_key_id}, receipt key is ` +
    `${pin.gateway_key_id}; rerun with --rotate to replace deliberately`);
  process.exit(1);
}
try { fs.chmodSync(pinPath, 0o644); } catch { /* new file */ }
fs.writeFileSync(pinPath, JSON.stringify(pin, null, 2));
fs.chmodSync(pinPath, 0o444);
console.log(`pin provisioned: ${pinPath} key ${pin.gateway_key_id} mode 444`);
