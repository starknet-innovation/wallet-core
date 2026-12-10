# Live STRK20 smoke

Running `bramble-core`'s live STRK20 proof harness by hand; paths below are relative to `crates/bramble-core/`.

`tests/strk20_live_smoke.rs` runs one STRK20 proof job (`privacy::job::ProofJob`) against a real
discovery service, prover and node (#182). It is `#[ignore]`d, refuses to run when a CI variable is
set, and is run by hand by the owner of a named dev wallet. Its offline twin,
`tests/strk20_live_smoke_offline.rs`, runs the same code over recorded jobs in every test run.

**Warning: Stage A sends the dev wallet's real viewing key to the configured discovery service
and prover.** That is the protocol: whoever runs those services can read the account's private
notes from then on. Use a dev wallet with nothing private worth keeping.

**Warning: with `STRK20_SMOKE_SUBMIT`, Stage B signs and broadcasts a real transaction.** On
`SN_MAIN` it spends real STRK: the network fee, the pool's fee, and any deposit, which moves into
the pool. It cannot be undone once the node accepts it.

```bash
STRK20_SMOKE_NETWORK=SN_SEPOLIA \
STRK20_SMOKE_POOL=0x… STRK20_SMOKE_DISCOVERY_URL=https://… STRK20_SMOKE_PROVER_URL=https://… \
STRK20_SMOKE_RPC_URL=https://… \
STRK20_SMOKE_MNEMONIC="…" STRK20_SMOKE_ADDRESS=0x… \
STRK20_SMOKE_JOB=register \
STRK20_SMOKE_SEND_VIEWING_KEY="yes, send" \
  cargo test -p bramble-core --features mobile,testing --test integration \
    strk20_live_smoke::stage_a -- --ignored --nocapture
```

Run it once without `STRK20_SMOKE_SEND_VIEWING_KEY` first: every variable is checked and the
hosts that would receive the viewing key are printed, and nothing is sent. With it but without
`STRK20_SMOKE_SUBMIT`, the run proves, then prints Stage B's review (the calls and the reviewed
network fee) and stops: nothing is signed or submitted. Read that fee, then submit with a cap:

```bash
# …the same variables, plus:
STRK20_SMOKE_SUBMIT="yes, submit" STRK20_SMOKE_MAX_FEE=<base units of STRK> \
  cargo test -p bramble-core --features mobile,testing --test integration \
    strk20_live_smoke::stage_a -- --ignored --nocapture
```

| Variable | Meaning |
| --- | --- |
| `STRK20_SMOKE_NETWORK` | `SN_SEPOLIA`, or `SN_MAIN` with the next variable. No catalog routes Sepolia, so the route below is all yours. |
| `STRK20_SMOKE_MAINNET_ACK` | Required for `SN_MAIN`, exactly `I am using a named dev wallet on mainnet`. |
| `STRK20_SMOKE_POOL` | The privacy pool's address. |
| `STRK20_SMOKE_DISCOVERY_URL` | The discovery service, without `/v1/sync/…`; must pass `config::is_service_url`. |
| `STRK20_SMOKE_PROVER_URL` | The prover; must pass `config::is_service_url`. |
| `STRK20_SMOKE_RPC_URL` | The node, HTTPS only. Printed as its host alone, since a path or query may hold an API key. |
| `STRK20_SMOKE_MNEMONIC` | The dev wallet's phrase. The account key and the pool-scoped viewing key derive from it as the wallet derives them; never printed. |
| `STRK20_SMOKE_ACCOUNT_INDEX` | Account index, default `0`. |
| `STRK20_SMOKE_LADDER` | `account` (default, this wallet's), `address` (Braavos) or `argentx` (Ready). |
| `STRK20_SMOKE_FAMILY` | `openzeppelin` (default) or `argent` (the catalog's default class). |
| `STRK20_SMOKE_ADDRESS` | The account; refused unless it is the address the four variables above derive. |
| `STRK20_SMOKE_JOB` | `register`, `register-deposit` or `deposit`. |
| `STRK20_SMOKE_TOKEN`, `STRK20_SMOKE_AMOUNT` | For a deposit: the token's address and the amount in base units (decimal). |
| `STRK20_SMOKE_SEND_VIEWING_KEY` | Exactly `yes, send`, or nothing is sent. |
| `STRK20_SMOKE_SUBMIT` | Unset: Stage B reviews only. Exactly `yes, submit`: Stage B signs and broadcasts. Any other value is refused before anything is sent. |
| `STRK20_SMOKE_MAX_FEE` | Required with `STRK20_SMOKE_SUBMIT`: the most network fee, in STRK base units (decimal), the plan's reviewed fee may be. Above it, nothing is signed. The submit-time re-estimate may still sign up to Bramble's headroom (1.5×) over the reviewed fee, as the wallet does. |
| `STRK20_SMOKE_PRIOR_BLOCK` | Optional: the block the account's last privacy write was accepted in. The plan waits until the proving block (latest − 10) is past it. Unset: no prior write. |

What leaves the machine, all through the system `curl` (HTTPS only, no redirects, bodies on stdin,
replies capped at the core's bounds, 30 s per prove attempt):

- to the node: `starknet_blockNumber`, then the pool's nonce (`starknet_getNonce`). Public data.
- to the discovery service: the outgoing walk, and the incoming walk only when the actions spend
  private notes (never for these three jobs), **carrying the viewing key**.
- to the prover: `starknet_proveTransaction` with the `compile_actions` invocation, **carrying
  the viewing key** and the account's signature over the `CallSet` digest (one signature, made
  locally from the phrase).

Stage A prints each request's purpose, host and path, HTTP status, sizes and latency, then the
outcome: the `apply_actions` call's calldata length and the proof's sizes, or the exact
`ProofRefusal`. No body, key or phrase is printed.

Stage B (`tests/strk20_live_smoke_submit.rs`) takes the proof through the wallet's own route: the
pool's fee (`get_fee_amount`), the extension's batch (one `approve` of the pool per token for its
fee and any deposit, summed, then `apply_actions`), `Invoke::reviewed` and `Invoke::with_proof`,
then `send::plan::Plan` under `SEND_POLICY`. To the node, before anything is signed: the pool fee
read, `starknet_chainId`, `starknet_getClassHashAt`, `starknet_getNonce` and a
`starknet_estimateFee` carrying the proof. It prints each call's review line and the reviewed
network fee. Only with `STRK20_SMOKE_SUBMIT` and a reviewed fee within the cap does it confirm:
the proving-block wait (`starknet_blockNumber`, at most 121 reads a second apart), the chain,
class, nonce and a fresh estimate, then **one signature** (the invoke hash with its proof facts,
made locally from the phrase) and **one write** (`starknet_addInvokeTransaction` with `proof` and
`proof_facts`), then status reads until it settles. It prints the transaction hash, the final
status and the explorer link. An account that is not deployed is refused before any estimate.

The proving block is a named simplification. The extension proves at the latest block minus 10,
only once that block is past the scope's previous privacy write and, at that block, the account is
deployed and any deposited balance is visible (`official-sdk-maturity.ts`,
`official-sdk-readiness.ts`). The harness takes the latest block minus 10 with none of those
checks: leave at least 10 blocks after deploying or funding the account and after any earlier
privacy write by it.
