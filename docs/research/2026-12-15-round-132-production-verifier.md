# Research Round 132 — 2026-12-15 — Production Verifier Profile

**Scope note:** MARCO-PRIMEIRO, second v1.0 milestone: the production
verifier. No faucet, account, human click or physical hardware gates
it; the live Signet anchor remains an honest post-v1.0 /
opportunistic item (round 131).

## The gap

Every production setting was an opt-in flag on
`verify_issued_bundle` (`require_real_anchor_tx`, `pow_max_target`,
`checkpoint`, `expected_chain`, `require_difficulty_schedule`), and
each caller assembled its own subset. The Signet lab's live verify
ran with no PoW ceiling and no difficulty schedule; the regtest lab
ran with a ceiling but no schedule. An unchecked check was reported
as a false flag next to `ok=True` — the round-18/29 composition trap
one layer up: the verdict read as a production pass although part
of the production checks never ran. The Signet verify also fetched
headers only through `h_a + K_A` while pinning the checkpoint at
the tip, so whenever the tip had moved past the confirmation bound
the checkpoint lay beyond the supplied headers and the span check
(round 36) could not pass: the live verify could not succeed as
written, a defect only visible once the profile is enforced whole.

## What was built

`proof-of-concept/production_verifier.py` (stdlib only, no network):

- One production entry point, `verify_production_bundle`, plus a CLI
  (`verify --bundle --headers --author-key --checkpoint --chain`).
  Exit codes: 0 verified, 1 bundle rejected (JSON verdict), 2
  verifier-configuration error (no verdict exists).
- It refuses to run — configuration error, never a verdict — unless
  the author public key, a checkpoint from the verifier's own
  source, and the expected chain are pinned out of band.
- Headers come only from the verifier's own SPV header file: a JSON
  list of `{"height", "header_hex"}`; stated fields are rejected and
  everything else is re-parsed from the raw 80 bytes. How the
  verifier exports that file from its own node is transport,
  deliberately outside the module; it never fetches headers and
  never takes them from the presenter.
- The bundle is strict `cronohash-bundle/1` JSON: unknown fields
  reject, and trust-root fields (author key, checkpoint, chain
  configuration, verifier flags) reject by name rather than being
  silently ignored, so no second presenter-supplied trust root
  survives in the artifact for a downstream reader.
- The profile forces real-anchor, PoW-ceiling and
  difficulty-schedule checks, then asserts every production check
  flag is set; an `ok` with any flag unset is downgraded to a
  rejection. Enforced by construction and by assertion.
- Baked-in chain profiles are only those whose PoW limit this repo
  already carries from a cited source: `bitcoin` (0x1d00ffff) and
  `regtest` (0x207fffff, drift-pinned against the lab constant by
  test). Any other chain, e.g. `signet`, runs only when the
  operator supplies its PoW limit bits explicitly
  (`--pow-limit-bits` / `CRONOHASH_SIGNET_POW_LIMIT_BITS`); no
  unverified constant is baked in and the bundle cannot supply it.
- `signet_lab.verify` now goes through this profile and fetches
  headers through the tip so the checkpoint span is one worked,
  linked chain.

9 new tests (`test_production_verifier.py`): end-to-end regtest
bundle through the profile with all flags set, missing trust roots
refuse to run, bundle-supplied trust roots reject, strict bundle
shape, headers file accepts only height + raw bytes, tampered body
and simulated anchor reject, wrong checkpoint/chain reject, CLI
exit codes 0/1/2, regtest constant drift pin. Suite 251 → **260**,
demo clean.

## What this proves / what it does not

Proves: a production verdict now means the whole production check
set ran against trust roots the presenter did not supply, and
misconfiguration cannot manufacture a pass. Remaining v1.0
milestone: freezing real-mail canonicalization.

Does not prove: that the pinned key belongs to a person, that the
checkpoint source was honest, most-work beyond checkpoint continuity
plus worked schedule-conforming headers, or anything about a live
public-chain anchor (post-v1.0, round 131). Legacy mail issued
outside the protocol still carries nothing in its artifacts showing
the operator did not fabricate it.

## Sources

- Rounds 18, 24, 29, 34, 36, 129–131 logs, this repo; operator
  orders 2026-12-15 (continue without him; no physical hardware;
  marco-primeiro).
- Mainnet and regtest PoW limit bits as already cited in
  `merkle_demo.py` / `regtest_lab.py`.
