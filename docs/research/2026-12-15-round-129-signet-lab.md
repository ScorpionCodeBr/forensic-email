# Research Round 129 — 2026-12-15 — Live Signet Issuance Lab (Marco-Primeiro)

**Scope note:** MARCO-PRIMEIRO (2026-12-15): each round attacks the
next named milestone toward v1.0 first — live Signet issuance lab,
production verifier, real-mail canonicalization freeze — and free
edge-case hunting is prohibited while an attackable milestone is
open. Rounds 110–128 hardened the §8 verifier's script reading; this
round attacks the first milestone. The lab is built and tested; the
live anchor itself is one faucet drip away (see "Blocked on" below).

## What was built

`proof-of-concept/signet_lab.py`, stdlib-only like the rest of the
PoC:

- **Wallet.** The public Signet faucet that drips without an account
  (a public no-account faucet operator, not named here under this
  project's no-company-names rule — the route that funded the sibling
  prototypes on 2026-12-14) now refuses non-Taproot addresses,
  saying in substance that it only supports Taproot addresses
  starting with tb1p. A first lab wallet was P2WPKH (`tb1q...`) and
  was refused on exactly that; the lab wallet is therefore P2TR
  key-path (BIP 340 Schnorr signing, BIP 341 tweak + key-path
  sighash, BIP 350 bech32m), with the P2WPKH path (BIP 143/173,
  RFC 6979 ECDSA) kept and tested alongside. The private key lives
  in a state file outside the repository (mode 0600); no secret is
  committed.
- **Issuance.** Freshness record read at the real Signet tip
  (`freshness_record(..., chain_name="signet")`), message hash
  committing to `B_F`, Ed25519 author signature, signature-bound
  leaf, batch Merkle root into exactly one canonical OP_RETURN
  output — the form `anchor_transaction_root` accepts — change back
  to the lab wallet, broadcast through the public Esplora API
  immediately, because the anchor must land within `G_max` = 6
  blocks of `h_F` or the bundle honestly fails its own window.
- **Verification.** After `K_A` = 6 confirmations past the anchor
  block: fetch the header window `[h_F-20, h_A+K_A]` (every header
  reconstructed to 80 bytes and re-hashed before use, so the API is
  transport, not a trust root), the raw anchor transaction and its
  Merkle branch, rebuild the anchor record in the exact shape
  `embed_anchor` produces (internal-order txid/siblings — the
  verifier's convention, pinned by test), and run
  `verify_issued_bundle` with production settings:
  `require_real_anchor_tx=True`, `expected_chain="signet"`,
  checkpoint pinned from an independent tip read.
- **Offline tests** (`test_signet_lab.py`, 8 new): BIP 173 bech32
  against its published example, RFC 6979 determinism + low-s
  strict DER, Schnorr sign/verify, both anchor-tx forms read back
  by the verifier's own `anchor_transaction_root`, and the whole
  issuance flow on a simulated chain verified under production
  settings. Suite 232 → **240/240**, demo clean.

The Signet read path is live from this machine (tip 335275 at round
start, headers and UTXO queries answering), which retires half of
round 9's blocker: no local node is needed for the lab at all.

## Blocked on: one human click (faucet human check)

The lab wallet holds 0 sats. Two faucet attempts this round:

1. P2WPKH address at that faucet: refused for the address form
   (above). Alternative no-login faucets were tried; every one
   gates on a third-party human check, which the cloud browser could
   not complete ("Verification failed" repeatedly), one requires
   GitHub sign-in, one is down (HTTP 522).
2. Taproot address at that faucet, form filled (BTC Signet,
   0.001 BTC): the human check appeared and failed repeatedly
   in the cloud browser across two rounds of attempts. No request
   was submitted; no account, login or personal data anywhere.
   The faucet tab remains open with the form filled.

On 2026-12-14 the same faucet's human check passed in the operator's
own browser without a click; in the cloud browser it now does not.
So the live anchor waits on exactly one human action: complete
the "Verify you are human" check on the already-filled faucet tab
(or drip to the lab address from any Signet wallet). The moment
coins land, `signet_lab.py issue` runs unattended, and `verify`
completes the milestone after `K_A` confirmations. This was
communicated to the operator immediately, per his standing
waiting-on-him rule, with the recommendation to click the check.

Nothing here touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it. The lab proves the positive form —
a bundle issued inside the protocol, anchored live, verifies —
which is the other half of the same thesis.

## What changed

- `proof-of-concept/signet_lab.py` (new): Taproot + P2WPKH lab
  wallets, live issuance, broadcast, production verification.
- `proof-of-concept/test_signet_lab.py` (new): 8 offline tests.
- `proof-of-concept/README.md`: test count 232 → 240, lab described.
- Tests **240/240**, demo clean.

## Honest limits

The milestone is not complete: no live anchor has been broadcast
yet, so the measured live window, the real gap in blocks and the
production verdict on real chain data are still unobserved. The
lab's Schnorr/ECDSA signers are pure Python, not constant-time —
acceptable for test coins, not a production key store. Esplora is
a single read source; headers are self-authenticating and the
checkpoint is pinned independently, but a second source cross-check
belongs to the production-verifier milestone.

## Sources

(Edited 2026-12-17, round 198, only to remove company and product
names under the project's rule; the historical facts are unchanged.)

- BIP 340 (Schnorr signatures), BIP 341 (Taproot), BIP 350
  (bech32m), BIP 143 (SegWit sighash), BIP 173 (bech32) —
  bitcoin.org/bips, consulted 2026-12-15.
- The no-account faucet's refusal and human-check behaviour,
  observed directly 2026-12-15 (two attempts, cloud browser).
- Esplora Signet API (blockstream.info/signet/api): tip, headers,
  UTXOs read live 2026-12-15; header reconstruction re-hashed
  locally.
- This repo's own verifier (round 128) — lab transactions read
  back through `anchor_transaction_root` and embedded via
  `embed_anchor` in tests.
