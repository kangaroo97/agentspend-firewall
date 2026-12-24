// Environment the gateway may pass to the signer process. Deliberately an
// allowlist, not process.env: signer-owned configuration (SECRETS_PATH,
// SIGNER_STATE_PATH, RESOURCE_URL) belongs to the signer wrapper, OS user,
// or container, never to the gateway environment. A compromised gateway
// therefore cannot point the signer at a fresh ledger or a different secret
// file through environment inheritance.
export function buildSignerEnv(env, gatewayPublicKeyPath) {
  const out = {};
  for (const key of ["PATH", "LANG", "LC_ALL", "TZ", "NODE_EXTRA_CA_CERTS"]) {
    if (env[key]) out[key] = env[key];
  }
  out.GATEWAY_PUBLIC_KEY_PATH = gatewayPublicKeyPath;
  return out;
}
