# Research Round 131 — 2026-12-15 — Local Regtest Lab (No-Faucet Contour)

**Scope note:** MARCO-PRIMEIRO under the operator's 2026-12-15 order
that this project continues without him: no human faucet click,
account, external node or physical hardware may gate v1.0. The live
Signet anchor (rounds 129–130) is therefore reclassified as an
honest post-v1.0 / opportunistic item, and this round attacks the
first v1.0 milestone in its no-faucet form: the complete local
regtest issuance/verification laboratory.

## What was built

`proof-of-concept/regtest_lab.py` (stdlib only, no network):

- A local regtest-format chain: real 80-byte headers mined by nonce
  search at regtest bits `0x207fffff`, coinbase per block paying the
  lab Taproot key, 100-block coinbase maturity modelled (issuance
  starts only once a mature output exists).
- Issuance commits freshness at the tip `h_F` (B_F inside the
  message hash), the anchor transaction spends the mature coinbase
  into exactly one canonical `OP_RETURN(root)` (same Schnorr/Taproot
  builder as the Signet lab), mined at `h_F+1`, then `K_A`
  confirmations.
- Verification in production mode against headers re-hashed from
  their raw bytes: `require_real_anchor_tx=True`, checkpoint pinned
  to the independently read tip, `expected_chain="regtest"`, regtest
  PoW ceiling as verifier configuration.
- Live run: `h_F=111, h_A=112, gap=1, tip=118`, verdict
  `ok=True, window=(1700063600, 1700067800)`, "issuance verified
  inside [F, A]".
- 7 new tests (`test_regtest_lab.py`): end-to-end verdict, mined
  header form/PoW, tampered body, backdated claim, wrong checkpoint,
  tampered Merkle branch, coinbase maturity. Suite 244 → **251**.

## Bug the milestone exposed (critical correctness)

The lab's first end-to-end run was rejected: "Merkle branch does
not lead to the header's Merkle root". Root cause was a byte-order
convention clash that would also have rejected the live Signet
anchor: headers carrying raw `header_bytes` state `merkle_root` in
display order (round-34 field binding via `parse_block_header`),
while the tx Merkle branch walks internal-order txids to the
internal-order root; `signet_lab.fetch_headers` had compensated by
stating the internal root, which then fails the round-34 binding
instead. Fixed in one convention: dict fields are display order
whenever `header_bytes` is present; the verifier reverses for the
branch walk (`merkle_demo.py`), and `signet_lab` now states display
order and compares accordingly. A second lab-side bug (block txids
must commit to the stripped serialization, never the wtxid) was
fixed in the lab itself.

## What regtest proves / what it does not

Proves: §8 protocol correctness end to end — freshness commitment,
verifiable issuance window [F, A], anchor inclusion against
re-hashed mined headers, tamper rejection — with no faucet, account,
external node or human click. The v1.0 denominator is reachable
without any of those.

Does not prove: anchoring in a public chain with real cost and
third-party reorganization resistance; only Signet/mainnet proves
that, and it is recorded as a post-v1.0 honest limit, not a gate.
This is a regtest-format chain implemented in Python, not Bitcoin
Core: consensus beyond header PoW, Merkle commitment, coinbase
maturity and the anchor transaction's verifier-read validity is
modelled, not enforced by an independent node.

Nothing here touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the operator
did not fabricate it.

## What changed

- `proof-of-concept/regtest_lab.py`: new local regtest lab.
- `proof-of-concept/test_regtest_lab.py`: 7 new tests.
- `proof-of-concept/merkle_demo.py`: branch-root byte-order fix.
- `proof-of-concept/signet_lab.py`: display-order `merkle_root`.
- `proof-of-concept/README.md`: test count 244 → 251.
- Tests **251/251**, demo clean.

## Sources

- Rounds 129–130 logs (Signet lab, second-source cross-check), this
  repo; operator orders 2026-12-15 (continue without him; no
  physical hardware; marco-primeiro).
- Regtest PoW limit bits `0x207fffff` and 100-block coinbase
  maturity: Bitcoin Core regtest parameters, as already cited in
  this repo's §8 material (round 22 easy-bits note).
