# Research Round 130 — 2026-12-15 — Second-Source Cross-Check (Production Verifier Milestone)

**Scope note:** MARCO-PRIMEIRO. The live Signet anchor (round 129)
still waits on the operator's one faucet Turnstile click — lab
wallet re-checked this round: 0 sats, nothing issued; that wait was
already communicated immediately last round and is unchanged, so it
is not re-notified. Per the milestone rule, this round attacks the
next attackable milestone instead of hunting edge cases: the
production verifier.

## The gap

Round 129's honest limit: the lab reads the chain from a single
public Esplora API. Headers are reconstructed and re-hashed, and the
checkpoint pins continuity with one known block — but a single API
still chooses which fork's headers to serve, and the "independent
tip read" pinning the checkpoint came from that same API. A fork
served consistently by one operator would pass every check.

## What was built

`proof-of-concept/signet_lab.py`:

- `cross_check_heights(heights, ...)`: fail-closed agreement check
  between the primary read source and a second, independently
  operated Esplora-compatible source over the heights the verdict
  rests on (freshness `h_F`, anchor `h_A`, tip). Disagreement
  raises; no second source configured raises; pointing the second
  source at the primary raises. It never degrades silently to one
  source.
- The second source is operator-named via
  `CRONOHASH_SECONDARY_ESPLORA_BASE` — no default is baked in, so
  whose chain view to cross-check against stays an explicit choice,
  and no operator name enters the repo.
- `verify` runs the cross-check when configured (and additionally
  requires the checkpoint hash to equal the second source's tip
  hash); when not configured it reports
  `second_source_checked: False` in its output — the same
  report-don't-hide pattern as `anchor_real_tx_checked`.
- `signet_lab.py crosscheck` CLI: checks the tip (plus freshness /
  anchor heights once issued).
- 4 new offline tests (agreeing sources, disagreement fails closed,
  missing second source refuses, same-source refuses) with injected
  hash readers. Suite 240 → **244/244**, demo clean.

## Live evidence

A second public Signet Esplora-compatible API was read live this
round: tip height 335279, tip hash
`00000001665a4c0f0ec09039993ca739f8882ea8767d8b28ce87fb81b64a1afe`,
identical from both sources; `crosscheck` with the second source
configured returned `second_source_checked: true` for that height.

## Honest limits

Two public APIs can still share an upstream or both be fooled; this
raises the fork cost from one operator to two, it does not replace
an own node / SPV header chain, which remains the production
verifier's end state. The cross-check covers block hashes at three
heights, not the anchor transaction or Merkle branch (those are
already bound to the header's Merkle root and re-checked by the
verifier). The live anchor itself remains unbroadcast, waiting on
faucet coins.

Nothing here touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the operator
did not fabricate it.

## What changed

- `proof-of-concept/signet_lab.py`: second-source cross-check,
  `crosscheck` command, honest `second_source_checked` reporting.
- `proof-of-concept/test_signet_lab.py`: 4 new offline tests.
- `proof-of-concept/README.md`: test count 240 → 244.
- Tests **244/244**, demo clean.

## Sources

- Round 129 log (single-source honest limit), this repo.
- Live reads 2026-12-15: primary and second Signet Esplora APIs,
  tip 335279, hashes identical (above).
