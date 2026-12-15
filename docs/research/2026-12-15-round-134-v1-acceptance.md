# Research Round 134 — 2026-12-15 — v1.0 Acceptance Run

**Scope note:** MARCO-PRIMEIRO closing round. The three v1.0
milestones — regtest lab (131), production verifier profile (132),
canonicalization freeze FE3 (133) — were each tested against their
own fixtures, but nothing had carried one presented message through
all three. This round builds that join and claims the v1.0
denominator complete only against it. No faucet, account, human
click or physical hardware gates it.

## The gap

`regtest_lab.run_lab` issued a hardcoded body and header dict and
verified through `verify_issued_bundle` directly; the strict
`cronohash-bundle/1` existed only as a fixture inside
`test_production_verifier.py`. A presenter-facing path from raw
mail to a production verdict did not exist as code, so "the three
milestones are done" was three separate claims, not one system.

## What was built

- `run_lab` generalized to issue any (body, headers, attachments)
  triple (defaults unchanged; a variable-shadowing trap on the
  chain-headers reassignment was caught and renamed).
- `proof-of-concept/acceptance_lab.py`: raw RFC 5322/MIME bytes →
  `canonicalize_mail` (FE3) → regtest issuance (freshness at
  h_F=111, OP_RETURN anchor at h_A=112 spending a mature coinbase,
  K_A confirmations, tip 118) → strict bundle + verifier-owned SPV
  headers file → `verify_production_bundle` under the regtest
  profile with author key, checkpoint and chain pinned out of
  band. Sample message is multipart: plain body, HTML alternative
  and a base64 attachment, the latter two bound as leaves in order.
- Tests (`test_acceptance_lab.py`, 4 new): production verdict ok
  with every production check flag set; transport redressing
  (LF endings, added Received/Authentication-Results, trailing
  newlines) still verifies; body, covered-header, leaf-swap and
  leaf-drop tampering each break the verdict; HTML-only mail is
  rejected before issuance. Suite 266 → **270**, demo clean,
  `acceptance_lab.py run` prints the ok verdict inside [F, A].

## v1.0 denominator, stated

Complete: bilingual thesis; hardened §8 verifier; real-chain
vectors; regtest issuance/verification lab; production verifier
profile; FE3 canonicalization freeze; the acceptance path joining
them. Honest post-v1.0 limits, none gating v1.0 and none waiting
on the operator: live public-chain anchor (Signet/mainnet — real
cost, third-party reorganization resistance), HTML-only mail form,
independent security review. The core claim is unchanged and
unweakened: legacy mail issued outside the protocol carries
nothing in its artifacts showing the server operator did not
fabricate it; this system makes fabrication detectable only for
mail issued inside it, inside a measured window.

## Sources

- Rounds 131–133 logs and the modules they shipped, this repo;
  operator orders 2026-12-15 (continue without him; no physical
  hardware; marco-primeiro).
