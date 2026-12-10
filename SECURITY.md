# Security policy

This repository holds key custody and signing for the Bramble wallet: mnemonic and key derivation
(through Krusty KMS), the encrypted vault, transaction hashing and signing, and the review a
signature depends on. A bug in any of them can lose funds.

## Reporting a vulnerability

Report it privately through GitHub: **Security → Report a vulnerability** on this repository
(private vulnerability reporting). Please do not open a public issue or pull request for it.

Include what you can: the affected crate and version (or commit), what an attacker controls, what
they gain, and a reproduction. We will acknowledge the report, keep you informed while we fix it,
and credit you in the advisory if you wish.

## Scope

In scope: `starknet-wallet-core` and `bramble-core` (crates.io and the git tags the apps pin), and
the npm package built from `js/`. In particular:

- a secret (private key, phrase, passphrase, viewing key) reaching a log, error, `Debug` output or
  an FFI error string, or leaving the mobile build's surface;
- a signature over something other than what the wallet's review showed;
- the vault opening, or being rewritten, without the password;
- a dapp request getting past its gates (blocklist, lock, grant, review).

Out of scope here: Krusty KMS itself (report to its repository), the Bramble apps' own code, and
third-party services (RPC nodes, indexers, relays, provers).

Only the latest release is supported; fixes ship as a new version.
