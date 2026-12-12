# Research Round 17 — 2026-12-12 — Maximum Window Width Adopted: W_max = 10800 + 600·gap

**Scope note:** round 15 measured the combined skew (low run ending
at `h_F` depressing `F`, maximum-future run after it widening `A`;
combined window 32390 s in the regular geometry against 7200 s
honest, honest claim still verifying). Round 16 priced the prepared
remedy — a published maximum window width in seconds — in three
shapes and left the choice open: no cap, a flat 14400 s cap, or a
gap-dependent cap `10800 + 600·gap`. This round records the decision
and implements it. All work local; nothing pushed.

## Decision

**Adopted: `W_max = 10800 + 600·gap` seconds, where
`gap = h_A − h_F` in blocks.** The verifier must reject the issuance
claim when `A − F > W_max`, checking against the
confirmation-delayed `A` (headers supplied). Without headers `A` is
the anchor's raw, miner-chosen stamp, so the cap is reported
unchecked (`window_width_cap_checked=False`) rather than enforced
against a stamp the design already refuses to trust. The basic
timestamp (`S ≤ A`) may still hold; what is rejected is the
issuance-window claim.

Why this shape over the other two, on round 16's measurements:

- **No cap** leaves the combined skew silent: a 32390 s window
  (~9 h) verifies as an issuance, visible only if someone reads
  the reported width. The whole point of the bilateral form is a
  bounded window; unbounded width gives the bound back.
- **Flat 14400 s** is calibrated at exactly one gap. The mean
  honest width grows with the gap (3600 + 600·gap in the round-16
  model), so a flat cap penalises slow anchoring twice — once in
  width, once in rejection risk — and is needlessly loose at small
  gaps. Its one virtue, simplicity, is worth little: the verifier
  already knows the gap.
- **Gap-dependent** equals the flat cap at the reference gap 6
  (14400 s: no honest sample window rejected on either frozen real
  chain, ~0.23% modelled false rejection, every 11-block combined
  skew detected, most 6-block ones) and tracks the mean honest
  width at every other gap, keeping the modelled honest
  false-rejection rate under ~0.25% at every gap 0..6.

Accepted costs, stated plainly: the cap bounds *absolute* width,
not the attacker's gain over the honest counterfactual — short
skews tuned under it still pass (most high-only and 1-block
combined skews on mainnet, per round 16's pricing) — and it
false-rejects the honest tail (~0.23% modelled at gap 6; an honest
1300 s-interval chain at gap 6 produces a 15600 s window and is
rejected, pinned in tests).

## What changed

- `proof-of-concept/merkle_demo.py`: `W_MAX_BASE_SECONDS`,
  `W_MAX_PER_GAP_BLOCK_SECONDS`, `window_width_cap(gap)`;
  `verify_issuance_window` now reports `window_width`,
  `window_width_cap`, `window_width_cap_checked` and rejects
  issuance claims whose width exceeds the cap (delayed `A` only).
  Docstrings of `combined_skew_outcomes` and
  `window_width_cap_tradeoff` updated from "not adopted" to the
  adopted rule.
- `proof-of-concept/test_merkle_demo.py`: round-15 and round-13
  expectations updated to the cap rule (combined windows verify
  iff width ≤ 14400 s at gap 6; the widest round-13 high-only
  widenings on the frozen real windows — 14548 s mainnet,
  16860 s Signet — are now cap-rejected too, a side benefit the
  pricing had not itemised). Three new round-17 tests: the cap
  formula, honest-passes/combined-rejected end to end, and
  gap-tracking plus the no-headers unchecked path. 90 → 93 tests,
  all passing; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` §8.5 and
  the implementation summary: adoption recorded with the rule,
  the rejected alternatives' reasons, and the accepted costs.
- `proof-of-concept/README.md`: round-17 sentence appended.

## What remains open

- Live Signet issuance/anchoring, still blocked by environment
  (local node at block 0, wallets without test coins), not code.
- Short skews under the cap: bounding attacker *gain* rather than
  absolute width would need a reference the bundle alone does not
  carry; not attempted here.
- The cap constants (10800, 600) are calibrated on Bitcoin's
  reference interval; a chain with a different target interval
  needs its own pricing before adopting the same numbers.
