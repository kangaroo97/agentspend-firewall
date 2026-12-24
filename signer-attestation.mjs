// Daemon-signed attestations: the signer daemon proves its own decisions.
//
// A gateway receipt alone cannot prove the daemon was called or refused:
// the gateway writes the permit ID into its own signed record. So the
// daemon holds a separate Ed25519 attestation key (never shared with the
// gateway) and signs every result it produces after permit verification:
// PAY with the settlement tx hash, or preflight/payment DENY with the
// refusal reason. Each attestation binds permit ID, intent ID and hash,
// amount, resource, recipient, decision, reason, and tx hash. The gateway
// embeds the attestation in its receipt; the verifier checks the daemon
// signature against the pinned daemon public key (signer-public.json).
// A gateway that never called the daemon cannot forge this signature.
import crypto from "node:crypto";
import fs from "node:fs";
import { canonicalJson, loadReceiptSigner, publicKeyFromBase64 } from "./receipts.mjs";

const DOMAIN = "agentspend-firewall:signer-attestation:v1";

export function loadAttestationSigner(keyPath) {
  return loadReceiptSigner(keyPath);
}

export function writeSignerPublicKey(publicPath, signer) {
  const record = {
    signer_attestation_public_key_spki_base64: signer.publicKeyBase64,
    signer_attestation_key_id: signer.keyId,
  };
  if (fs.existsSync(publicPath)) {
    const existing = JSON.parse(fs.readFileSync(publicPath, "utf8"));
    if (existing.signer_attestation_key_id !== signer.keyId) {
      throw new Error(
        `signer attestation pin mismatch: ${publicPath} names ` +
        `${existing.signer_attestation_key_id}, daemon key is ${signer.keyId}`);
    }
    return record;
  }
  fs.writeFileSync(publicPath, JSON.stringify(record, null, 2));
  return record;
}

export function signAttestation(core, signer) {
  const message = `${DOMAIN}\n${canonicalJson(core)}`;
  const signature = crypto.sign(null, Buffer.from(message, "utf8"),
    signer.privateKey);
  return {
    ...core,
    signer_attestation_key_id: signer.keyId,
    signature: signature.toString("base64"),
  };
}

export function verifyAttestation(attestation, publicKeyBase64) {
  if (!attestation || typeof attestation !== "object") return false;
  const { signature, signer_attestation_key_id, ...core } = attestation;
  try {
    const { publicKey, keyId } = publicKeyFromBase64(publicKeyBase64);
    if (keyId !== signer_attestation_key_id) return false;
    return crypto.verify(
      null,
      Buffer.from(`${DOMAIN}\n${canonicalJson(core)}`, "utf8"),
      publicKey,
      Buffer.from(signature, "base64"),
    );
  } catch {
    return false;
  }
}
