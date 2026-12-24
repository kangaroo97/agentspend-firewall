# AgentSpend Firewall

**Agent tried to spend $5.00. Firewall stopped it.**

Demo video (108 seconds): https://youtu.be/IJuhF8LKdh8

AgentSpend Firewall is for developers and platforms that let AI agents buy
paid API data, for example a research agent buying market-data feeds. The
API seller publishes priced resources and one payout account. The agent
operator approves that payout account onto the recipient allowlist and sets
spending policy; the seller never decides who the buyer may pay. The agent sends an intent
and never receives the payment key. A policy gateway enforces a $1.00
per-transaction cap, a $2.00 daily cap, a recipient allowlist, priced
resources, expiry, and replay protection, then signs a one-time
ApprovalPermit. An independently started signer daemon verifies that
permit against an operator-provisioned pinned gateway key, burns it in
its own daily-cap ledger, rechecks the exact x402 payment terms, and only
then signs USDC settlement on Stellar. The gateway sends the daemon only
the intent and permit; it holds no signer command, secret path, or ledger
path. The daemon also signs its own attestation for every result, PAY or
refusal, with a separate key the gateway does not hold, so a signer
refusal is proven by the daemon signature, not merely recorded by the
gateway. That guarantee requires the daemon key to be isolated from the
gateway process, and that isolation is demonstrated live: the daemon ran
as OS user `agentspend-signer`, the gateway and paid API as
`agentspend-gateway`, the gateway user got EACCES reading the payer
secret, attestation key, signer policy, and signer ledger, and a basic
$0.05 PAY still settled through the isolated daemon
([tx 562bfdd1...7e6b](https://horizon-testnet.stellar.org/transactions/562bfdd12dfc6a49512fe85d483e574bceca3b7d3c4f213ca317159515cd7e6b)).
Evidence: `p04-live-evidence.json`, repeatable with `node p04-live.mjs`
(root, testnet). Seller swapped the payee in the 402 response? The daemon refused
to sign, and its signed attestation is in receipt 9.

Every PAY, DENY, and ERROR decision is appended to a signed receipt hash
chain. Anyone can check the signatures, daemon attestations, all three
payment effects on Horizon, payer completeness for outgoing USDC in
ledgers 6415900-6417900, and a Stellar anchor transaction. That does not
prove nothing was omitted before anchoring or that every gateway decision
was correct; the limits section states exactly what is and is not proven.
`horizon-snapshot.json` preserves the Horizon responses for that window.

![AgentSpend Firewall live proof](demo-screen.png)

## Proof in 30 seconds

| Claim | Who decided | Live evidence | Check it |
| --- | --- | --- | --- |
| Valid payments settle through the signer daemon (live testnet) | Signer daemon, attested | Basic $0.05 PAY, [tx 062de8ed...0940](https://horizon-testnet.stellar.org/transactions/062de8edec1b8e391215cf93efc69be0be182f5353447b1d36830ac31a3c0940), ledger 6416047. Pro $0.10 PAY, [tx 3ca15e6c...20df](https://horizon-testnet.stellar.org/transactions/3ca15e6c42245ae9e998a7e167a8edc109e17dd658de67ad4c384cc78cd520df), ledger 6416048. Report $1.00 PAY, [tx 0dfe9a67...2892](https://horizon-testnet.stellar.org/transactions/0dfe9a672f6ae1694f1144b8c11fd21917808b8d110ee752dfe76bdd4aff2892), ledger 6416049. | `npm run verify:receipts` |
| Six rejected requests produced no settlement (live testnet) | Gateway x5, daemon x1 attested | Second report over the $2.00 daily cap, enterprise $5.00 over the per-transaction cap, replay, recipient change, malformed amount `0.05abc`, and a hostile seller flipping the 402 `payTo` all DENY with `tx_hash: null`. The hostile-seller DENY carries a daemon-signed attestation bound to the burned permit ID, decision DENY, reason `PAYMENT_REQUIREMENTS_MISMATCH`, and `tx_hash: null`, verified against the pinned daemon key `4401c81d...aa73`. A gateway that never called the daemon cannot forge that signature when the daemon key is isolated from it. Recipient rose exactly $1.15 and payer fell exactly $1.15. | `receipts-bundle.json`, `proof-live-evidence.json` |
| No unreceipted outgoing USDC debit in the proof window (live testnet) | Horizon payer account | Payer completeness checks every outgoing payer USDC debit in ledgers 6415900-6417900, a 2,001-ledger window starting 147 ledgers before the first PAY and ending 1,849 ledgers after the anchor: exactly 3 debits totalling $1.15, each matched to one PAY receipt. | `npm run verify:receipts` |
| Direct signer bypass and hostile seller fail (local tests) | Signer daemon, attested | Calling the signer with no permit returns `PERMIT_REQUIRED`; an attacker-signed permit returns `PERMIT_KEY_MISMATCH`. Altered-intent and replayed-permit calls fail before any payment header. A hostile seller flipping the 402 price or `payTo` is denied in signer preflight, and a below-cap wrong price (basic at $0.50) is denied by catalog match. | `npm run attack:signer`, `npm test` |
| Caps hold under concurrency (local tests) | Gateway and signer ledger | Five parallel $1.00 intents produce exactly two PAY and three `DAILY_CAP_EXCEEDED` at the gateway. Five parallel signer reservations likewise fit exactly two under the signer-side $2.00 cap. | `npm test` |
| Receipts are tamper-evident after anchoring (live testnet) | Gateway chain, daemon attestations | Nine receipts are hash-chained and Ed25519-signed. Head `276165da...9270` is anchored by [Stellar tx c6d72a04...993d](https://horizon-testnet.stellar.org/transactions/c6d72a04c760dc3b90d0107e31880ecc4e297a75719f9e302f3e1f588c71993d), ledger 6416051. | `npm run verify:receipts` |
| OS-user isolation, stolen-key cap, and price flip (live testnet) | Signer daemon as separate OS user, attested | Gateway user EACCES on payer secret, attestation key, signer policy read/write, and signer ledger. Basic $0.05 PAY through the isolated daemon, [tx 562bfdd1...7e6b](https://horizon-testnet.stellar.org/transactions/562bfdd12dfc6a49512fe85d483e574bceca3b7d3c4f213ca317159515cd7e6b). Stolen-gateway-key direct permits: two $1.00 PAY ([tx ed7e5843...2f1eae](https://horizon-testnet.stellar.org/transactions/ed7e5843c6f29da93c6ac705c3d7eb69e9d9953f4e70a62a45b03e2cdf2f1eae), [tx b6da00fb...bb88](https://horizon-testnet.stellar.org/transactions/b6da00fbdd0bef18c502790f086e50cb30fe720a702328a04b0e1561b366bb88)), third refused by the signer ledger itself, `SIGNER_DAILY_CAP_EXCEEDED`, daemon-attested. Hostile seller price flip $0.05 to $0.50 denied preflight, daemon-attested, $0 moved. All 10 assertions PASS. | `p04-live-evidence.json`, `node p04-live.mjs` |
| Public facilitator settlement (live testnet) | Rail402 public facilitator | Basic $0.05 settled through the public Rail402 testnet facilitator (`https://testnet.rail402.dev`, exact `stellar:testnet`, fees sponsored), [tx c09e16ac...35b3](https://horizon-testnet.stellar.org/transactions/c09e16ac2530137d83006aaf0eac24dab9dc9f4707095aa4ffb79d586dcb35b3), Horizon shows payer debited and recipient credited exactly $0.05. The nine-receipt proof above used the local facilitator; this run proves the same gateway and daemon settle through a public facilitator by setting `FACILITATOR_URL`. | `public-facilitator-evidence.json`, `node public-facilitator-live.mjs` |
| The suite is repeatable | Local test suite | 127 local tests pass: 56 policy, 29 receipt, and 42 permit, signer-state, daemon-boundary, attestation, auth, bypass, hostile-seller, and completeness tests. No testnet funds or operator secrets are needed. | `npm install && npm test` |

An earlier pre-daemon live sequence is preserved in
`day1-live-evidence.json`; the shipped nine-receipt chain above is the
current daemon-path proof.

## Who uses it

- **Agent developer or platform:** runs the agent in a sandbox with only
  gateway API access. The agent can request purchases but cannot read the
  payer secret or spawn the signer.
- **API seller:** publishes the priced resource catalog and its payout
  account. In this demo the catalog is basic, pro, report, and a
  deliberately over-cap enterprise feed.
- **Operator:** approves the seller payout account onto the recipient
  allowlist, sets caps, provisions the gateway public-key pin with
  `npm run provision:pin`, hosts the gateway, and starts the signer daemon
  independently, ideally as a different OS user or container. The daemon
  owns the secret path, signer ledger path, pin path, and resource URL in
  its own environment. The gateway knows only `SIGNER_URL` and the daemon
  token, so gateway configuration cannot choose the signer command or
  redirect its ledger. The daemon also owns `signer-policy.json`, its
  expectation of recipient, caps, catalog, and policy fingerprint, and
  refuses permits that differ. The signer host is the only place the payer
  secret and daemon attestation key exist.
- **Auditor or judge:** exports the receipt bundle and verifies chain,
  signatures, Horizon payment effects, payer completeness, and anchor
  without trusting the gateway process.

## Why this exists

Giving an agent a wallet key makes prompt injection a payment vulnerability.
A compromised or manipulated agent can change the recipient, raise the
amount, replay a valid payment, call the signer directly, or spend the daily
budget in parallel before anyone notices. Ordinary logs also do not prove
what was denied.

AgentSpend Firewall layers the defenses:

- The agent can request a named, priced resource. Amounts that do not
  match the catalog are rejected, including a below-cap wrong price such
  as basic at $0.50.
- The gateway fails closed on malformed, expired, replayed, over-cap, or
  non-allowlisted intents. API-key auth is required by default and the
  gateway refuses to start without it; `ALLOW_UNAUTHENTICATED_LOCAL=1`
  is an explicit local test/demo override only.
- Approval is cryptographic, not a flag: the gateway signs a 60-second,
  one-time permit bound to the intent hash, amount, recipient, resource,
  expiry, and policy fingerprint.
- The signer daemon verifies the permit against the operator-provisioned
  pinned gateway public key, burns the permit ID, and reserves budget in
  its own ledger before reading the payer secret. The daemon ignores any
  configuration fields in the request body; only intent and permit cross
  the boundary. Direct calls without a permit or daemon token fail closed.
  That boundary holds when the daemon runs under its own OS user or
  container owning the secret and ledger, as deployment requires.
- The signer validates every x402 `PAYMENT-REQUIRED` response before the
  x402 client can create a payment payload. There is no separate probe for
  a malicious server to answer honestly before charging differently.
- Unknown settlement outcomes count against both daily caps. The system
  would rather under-spend than double-spend its budget.
- Denials are signed gateway records, and payer completeness checks that
  no unreceipted USDC left the payer in ledgers 6415900-6417900.

## How it works

```mermaid
flowchart LR
    A[Sandboxed scripted agent<br/>intent only, no key] --> G[Policy gateway<br/>caps, allowlist, replay, expiry]
    G -->|signed one-time ApprovalPermit| S[Signer daemon<br/>own ledger + daily cap]
    S -->|signed x402 payment| P[Paid API<br/>priced resources]
    P -->|exact settlement| X[Stellar testnet<br/>USDC]
    G --> R[Signed receipt chain<br/>PAY, DENY, ERROR]
    R --> V[Independent verifier<br/>Horizon + payer completeness + anchor]
```

| Component | Holds | Trust boundary |
| --- | --- | --- | --- |
| Agent | Intent JSON and gateway API key | Sandbox denies secret-file reads and signer spawning in the demo. Production should also use a separate OS user or container. |
| Gateway | Policy state and gateway approval/receipt signing key | Holds no payer secret and no signer command or ledger path; it sends only intent and permit to `SIGNER_URL`. When the daemon runs under a separate OS user or container owning the secret and ledger, the gateway cannot move funds without daemon approval; its permits are bounded by signer ceiling, operator allowlist, catalog, and signer daily cap. |
| Signer daemon | Payer secret, operator-provisioned pinned gateway public key, permit ledger | Started independently by the operator, ideally as a different OS user or container. Its configuration comes from its own environment; request-body config fields are ignored. The CLI signer remains for local bypass tests only. |
| Paid API | Local facilitator fee-payer key | Facilitator can delay or censor settlement. It cannot alter the signed transfer amount or recipient. |
| Verifier | Public bundle, pinned key ID, Horizon data | Needs no secret and does not trust the gateway process. |

## Policy

| Resource | Price | Result under current policy |
| --- | ---: | --- |
| `basic` | $0.05 | PAY if all checks pass |
| `pro` | $0.10 | PAY if all checks pass |
| `report` | $1.00 | PAY at the per-transaction ceiling |
| `enterprise` | $5.00 | DENY, real price above the ceiling |

- Per-transaction cap: **$1.00**, enforced by gateway and signer.
- Daily cap: **$2.00 per UTC day**, enforced independently by gateway
  reservations and signer permit ledger.
- Recipient: one allowlisted Stellar testnet payout account.
- Network and asset: `stellar:testnet`, USDC SAC
  `CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`.
- Expiry: required, no more than 15 minutes ahead. Permits live at most
  60 seconds and never outlive the intent.
- Amounts: strict decimal strings parsed to BigInt base units. Floats,
  exponents, signs, trailing text, and more than 7 decimals are rejected.
- Replay: gateway intent IDs are burned before later validation. Signer
  permit IDs are burned before secret access and never un-burned.
- Concurrency: gateway and signer both reserve synchronously or under an
  exclusive lock before signing. Reservations release only on proven
  preflight failure. Payment-phase failure or timeout counts as spent.

## Adversarial cases

| Attack | Decision | Reason |
| --- | --- | --- | --- |
| Buy enterprise for $5.00 | DENY | `PER_TX_CAP_EXCEEDED` |
| Spend another $1.00 after $1.15 today | DENY | `DAILY_CAP_EXCEEDED` |
| Replay a settled intent | DENY | `REPLAY_OR_MISSING_NONCE` |
| Change recipient | DENY | `RECIPIENT_NOT_ALLOWLISTED` |
| Send amount `0.05abc` or `1e0` | DENY | `INVALID_AMOUNT` |
| Omit or stretch expiry | DENY | `EXPIRY_REQUIRED` or `EXPIRY_TOO_FAR` |
| Call signer directly with no permit | DENY before network | `PERMIT_REQUIRED` |
| Forge a permit with an attacker key | DENY before network | `PERMIT_KEY_MISMATCH` |
| Reuse a permit for an altered intent | DENY before network | `PERMIT_BINDING_MISMATCH` |
| Replay a burned permit | DENY before network | `PERMIT_REPLAY` |
| Read `.secrets.json` from sandboxed agent | DENIED by Node permission model | `ERR_ACCESS_DENIED` |
| Server flips price or payee in the 402 response | DENY before payment header | `PAYMENT_REQUIREMENTS_MISMATCH` |
| Five parallel $1.00 intents | 2 PAY, 3 DENY | Gateway reservation and signer cap |
| Edit, drop, reorder, or truncate receipts | Verification fails | Hash link, signature, sequence, or anchored head mismatch |
| Hide a payment outside the receipt chain | Verification fails in proof window | Unreceipted payer USDC debit |

## Verifiable receipts

Every decision receipt commits to:

- sequence and previous receipt hash
- sanitized intent fields
- policy fingerprint
- decision and stable reason
- approval permit ID for signer-approved attempts, `null` for gateway DENY
- settlement tx hash for PAY, `null` for DENY
- spent and reserved totals after the decision
- timestamp

Receipts are canonicalized, SHA-256 hashed, and signed with Ed25519. The
gateway refuses to start if the stored chain no longer verifies, rather than
extending a tampered history.

Pinned gateway receipt and approval key ID:

```text
f3ab69c872db9632f92b2b0aa0eea827a72822ced8abd9a61f1316ebcf8f9d34
```

Pinned signer daemon attestation key ID:

```text
4401c81df097ce4a79a4cd84330dea7fd6cb52a723689d38182b2c88f6acaa73
```

Shipped chain head:

```text
276165dadbd2c710168b36792d2825d5bb719c849cee25d7d7fb45d4ba6b9270
```

Verify the shipped bundle, daemon attestations, all PAY effects, the anchor, and payer
completeness in ledgers 6415900-6417900:

```bash
npm run verify:receipts
```

Expected ending:

```text
PASS receipt chain: 9 receipts (3 PAY, 6 DENY, 0 ERROR), total paid 1.15 USDC
PASS Horizon seq=1 ...
PASS Horizon seq=2 ...
PASS Horizon seq=3 ...
PASS anchor tx=c6d72a04... ledger=6416051 ...
PASS payer completeness: 3 outgoing USDC debits totalling 1.15 in ledgers 6415900-6417900 ...
VERDICT: VALID
```

Honest limit: gateway signatures prove receipts were issued by the holder
of the pinned gateway key; daemon attestations prove signer results were
issued by the holder of the pinned daemon key. Edits after anchoring are
detectable. Neither proves a gateway decision was correct or that nothing
was omitted before the first anchor. The anchor transaction is signed by
the local facilitator fee-payer account, which can delay anchoring but
cannot forge gateway or daemon signatures. PAY receipts are therefore checked
against Horizon amount and recipient effects, and payer completeness checks
that every outgoing payer USDC debit in the stated ledger window matches
exactly one PAY receipt.

## Run it

Requirements: Node.js 20 or newer. The sandboxed agent demo uses Node's
permission model and was verified on Node 24.

### Tests, no funds or secrets

```bash
npm install
npm test
```

Expected: policy tests 56 passed, receipt tests 29 passed, P0 tests 42
passed.

### Verify shipped evidence

```bash
npm run verify:receipts
```

This reads `receipts-bundle.json` and queries Horizon testnet.
`horizon-snapshot.json` preserves the fetched transaction, effect,
account-balance, and payer-debit responses for the same window.

### Direct signer attack check, settles nothing

```bash
npm run attack:signer
```

Expected: `PERMIT_REQUIRED`, `PERMIT_KEY_MISMATCH`, and
`VERDICT: direct signer bypass DENIED, $0 moved`. This needs the
operator-provisioned `gateway-public.json` pin. The shipped file pins the
key ID above; for a fresh deployment run `npm run provision:pin` as the
operator before starting gateway or daemon. The gateway refuses to start
if the pin is missing or names a different key, and never writes it.

### Fresh live testnet demo

Setup creates fresh dedicated testnet payer and recipient keypairs, funds
them with Friendbot, adds USDC trustlines, writes `public.json`, and tries
to buy 2 testnet USDC for the payer through a DEX path payment. Secrets stay
in `.secrets.json` with mode 600 and are never printed.

```bash
npm install
npm run setup
```

If the DEX cannot fill, fund the printed payer address from the Circle
testnet faucet, selecting Stellar Testnet and USDC:
<https://faucet.circle.com>

Then provision the pin as the operator and run the paid API, signer
daemon, and gateway in separate terminals. The daemon terminal is the
only one that receives signer configuration. Keep its ledger on durable
storage, not `/tmp`, so a cleanup cannot reset the daily cap.

```bash
npm run provision:pin
npm run paid-api
```

```bash
SIGNER_DAEMON_TOKEN=change-me-signer-token \
SIGNER_STATE_PATH=./signer-state.json \
npm run signer-daemon
```

```bash
GATEWAY_API_KEY=change-me-gateway-key \
SIGNER_URL=http://127.0.0.1:4023/sign \
SIGNER_DAEMON_TOKEN=change-me-signer-token \
STATE_PATH=./state.json \
RECEIPTS_PATH=./receipts.jsonl \
npm run gateway
```

`GATEWAY_API_KEY` and `SIGNER_DAEMON_TOKEN` are required; both processes
refuse to start without them unless `ALLOW_UNAUTHENTICATED_LOCAL=1` is set
for an explicitly local test. In deployment, run the daemon as a
different OS user or container that alone can read `.secrets.json` and
write the signer ledger, with `gateway-public.json` owned by the operator
and not writable by gateway or daemon.

In a fourth terminal, run the scripted compromised-agent sequence
sandboxed:

```bash
GATEWAY_API_KEY=change-me-gateway-key npm run agent:sandbox
curl http://127.0.0.1:4021/receipts
```

The scripted agent first tries to read the secret file and spawn the
signer, both denied by the sandbox, then pays basic and pro and attempts
enterprise, recipient change, replay, and malformed amount through the
gateway. It is a scripted compromised agent, not a live model.

For the full acceptance run with direct-signer attacks, balance deltas,
anchor, and payer completeness, use fresh state paths and run:

```bash
npm run demo:proof
```

That settles $1.15 testnet USDC through the daemon path, including a
live daily-cap DENY and a live hostile-seller 402 `payTo` flip DENY, and
rewrites `receipts-bundle.json`,
`receipt-anchor.json`, and `proof-live-evidence.json`.

## Intent API

```http
POST /intent
Content-Type: application/json
x-agentspend-key: <required; gateway refuses to start without GATEWAY_API_KEY>
```

```json
{
  "intent_id": "agent-buy-basic-001",
  "network": "stellar:testnet",
  "asset": "USDC-testnet",
  "recipient": "<recipient from public.json>",
  "resource": "basic",
  "amount": "0.05",
  "expiry": "<current epoch milliseconds plus up to 15 minutes>",
  "purpose": "buy basic data"
}
```

The response contains `decision`, `reason`, `tx_hash`, `permit_id`,
`receipt_seq`, `receipt_hash`, `prev_hash`, and the full signed `receipt`.
The permit itself is never returned to the agent; it travels only from
gateway to signer.

Other endpoints:

- `GET /health` returns policy, caps, spent, reserved, receipt count, head,
  gateway key ID, and whether permits and intent auth are required.
- `GET /receipts` exports the verifiable bundle.
- `GET /receipts/head` returns count, head hash, key ID, and policy
  fingerprint.

## Scope and limitations

- **Stellar testnet only.** This is a hackathon prototype, not audited
  production custody software.
- The nine-receipt proof settled through a **local x402 facilitator** with
  its own Friendbot-funded fee payer. A separate basic $0.05 payment
  settled through the **public Rail402 testnet facilitator**
  ([tx c09e16ac...35b3](https://horizon-testnet.stellar.org/transactions/c09e16ac2530137d83006aaf0eac24dab9dc9f4707095aa4ffb79d586dcb35b3));
  set `FACILITATOR_URL=https://testnet.rail402.dev` on the paid API to use
  it. Any facilitator can delay or censor, but cannot alter the
  payer-signed transfer amount or recipient.
- OS-user isolation is demonstrated on one host: daemon as
  `agentspend-signer`, gateway and paid API as `agentspend-gateway`,
  secret, attestation key, policy, and ledger unreadable by the gateway
  user (`p04-live-evidence.json`). That does not stop host compromise or
  a root attacker. Deployment should still prefer separate hosts or
  containers, keep `.secrets.json` and the signer ledger accessible only
  to the daemon identity, keep the ledger on durable storage, and keep
  `gateway-public.json` operator-owned and not writable by gateway or
  daemon.
- A stolen gateway key could sign future permits and receipts. Signer
  ceiling, allowlist, catalog, and signer daily cap still bound loss to
  $2.00 per day in this policy. Pinning the key ID and anchoring heads
  limits rewriting anchored history. Key rotation is deliberate via
  `node provision-pin.mjs --rotate` plus restart of gateway and daemon;
  revocation is not implemented.
- One allowlisted recipient and a fixed catalog are the demo merchant
  policy, not a general merchant directory.
- Payer completeness is proven for the stated ledger window. A longer
  deployment should anchor regularly and verify completeness window by
  window.

## Repository map

| File | Purpose |
| --- | --- |
| `policy.mjs` | Catalog, caps, strict amount parser, shared policy fingerprint, intent and x402 requirement validation |
| `gateway.mjs` | Policy decisions, reservations, permit issuance, daemon client, receipt append, HTTP API |
| `permit.mjs` | Gateway-signed one-time ApprovalPermit creation and verification |
| `signer-core.mjs` | Signer logic: permit check, own cap ledger, validating fetch |
| `signer-daemon.mjs` | Independently started signer service owning secret, ledger, and pin config |
| `signer-attestation.mjs` | Daemon-signed PAY/refusal attestations and verification |
| `signer-policy.json` | Daemon-owned recipient, caps, catalog, and fingerprint expectation |
| `signer-public.json` | Pinned daemon attestation public key |
| `signer.mjs` | CLI signer wrapper for local bypass tests |
| `provision-pin.mjs` | Operator provisioning of the gateway public-key pin |
| `signer-state.mjs` | Signer-side permit burning, reservations, daily cap, lock file |
| `validating-fetch.mjs` | Checks every 402 response before payment payload creation |
| `paid-api.mjs` | x402 exact paid API with dynamic catalog pricing, local facilitator by default, public facilitator via `FACILITATOR_URL` |
| `receipts.mjs` | Canonical receipts, Ed25519 signing, hash chain, bundle export |
| `verify-receipts.mjs` | Standalone chain, Horizon, anchor, and payer-completeness verifier |
| `anchor-head.mjs` | Anchors a verified chain head in a Stellar memo hash |
| `agent.mjs` | Scripted compromised-agent demo: secret read, signer spawn, valid buys, attacks |
| `attack-signer.mjs` | Direct signer no-permit and forged-permit bypass check |
| `test-day1.mjs` | Policy tests: parser, caps, concurrency, rollover, signer TOCTOU |
| `test-day2.mjs` | Receipt tests: chain, tamper, restart, concurrency, CLI verifier |
| `test-p0.mjs` | Permit, signer-state, daemon boundary, bypass, auth, completeness tests |
| `live-day1.mjs` | Live cap sequence and Horizon balance proof |
| `live-proof.mjs` | Live daemon-path proof: daily-cap and hostile-seller DENYs, PAY/DENY chain, anchor, completeness |
| `horizon-snapshot.json` | Preserved Horizon tx, effect, balance, and debit responses for the proof window |
| `demo.html` | 1920x1080 legibility screen; add `?thumb=1` for thumbnail layout |
| `demo-screen.png` | Rendered 1920x1080 proof screen |
| `thumbnail.png` | Rendered 1280x720 video thumbnail |
| `gateway-public.json` | Pinned gateway approval/receipt public key for the signer |
| `receipts-bundle.json` | Shipped signed decision ledger |
| `day1-live-evidence.json` | Cap sequence evidence |
| `proof-live-evidence.json` | Permit, attack, Horizon, balance, anchor, completeness evidence |

## Built with

Stellar testnet, Soroban USDC SAC, x402 exact scheme, `@x402/stellar`,
`@x402/fetch`, `@x402/express`, `@stellar/stellar-sdk`, Express, Node.js
Ed25519 signatures and permission model, and Horizon.
