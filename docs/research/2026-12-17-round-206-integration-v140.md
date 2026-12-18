# Round 206 — one parallel round, integrated whole; v1.4.0 (2026-12-17)

Front F, the single integrator. Four fronts had been built in
parallel worktrees on the published v1.3.0+ base (`8b521c8`, 410
tests, checked against `origin/main` before anything moved — it had
not advanced, and the main tree was clean, so there was no race):
A, the internal adversarial code audit (round 201); B, the receipt
decoupled and Full in production (202); D, the Portuguese-first app
(204); E, the live calendar Bitcoin branch observed (205). Front C,
real-world mail diversity, stopped on an execution-risk check before
measuring anything. It is not in this release, no document claims
diversity measured, and round 203 is therefore absent from the log —
an honest gap, not a missing file.

## The merges, suite between each

Order: security corrections first, then the observation, then the
new format, then the window. A fast-forwarded (426/426). E merged
cleanly into `signed_bundle_verifier.py`, and both corrections were
checked present together rather than assumed: A's coverage bounded
by the headers held, E's confirmations as the checked span's own
depth (431/431). B, the feared conflict, auto-merged in
`production_verifier.py`, so the junction was read instead of
trusted: A's hardened `parse_strict_json` (recursion, `1e999`,
64-bit integers, lone surrogates) and `repr`-quoted `_shape_reason`
survived, B's `/3` shape goes through that same `_shape_reason`, and
every bundle and header file the CLI reads goes through that same
strict parser — there is no second `json.load` in the verifier, the
labs or the demo. Both sides hold: the strict form B depends on is
the form A hardened (445/445). D added only `app/` and its log.

Two integration decisions, no behaviour change. The three core
helpers the app used privately were given public names in
`cronohash.py` — `load_key`, `fingerprint`, `safe_display`, the same
functions — so no front end reaches into a name a refactor could
quietly move; a test pins that the app touches no private core name.
And `run_tests.py` now discovers `../app/test_*.py` beside its own:
the app is a front end over this core, so its 11 tests belong to the
same suite and the same count, never a second number nobody adds up.
456/456 at that point; 457 with this round's document pin.

## v1.4.0, and why minor

A new additive format (`cronohash-bundle/3`), a new surface (the
app), six security holes closed, one live observation. Minor, not
major, for the reason every release here has given: FE3 hashes, FE4
digests, `FE-RECEIPT-3` and honest bundles and sidecars keep their
meaning, and nothing already signed changes meaning. Behaviour
changes, said out loud: SHA-1/RIPEMD-160 proof steps, a receipt
authorising its own host, redirects leaving the named host, invented
calendar labels as corroboration, four hostile JSON spellings, a
hostile field name in the verdict's voice, confirmations counted
past the checked span, and lab blocks that double-spend — none of
which an honest artifact ever carried. `VERSION`, `cronohash.py
--version` and `cronohash_app.py --version` (added here, reading the
core's number) are equal, pinned by test.

## The documents, sentence by sentence

Every current document was checked — READMEs EN and PT-BR, EXPLAINER
both, WHITEPAPER both, ARCHITECTURE, HASH_TIME_BINDING both,
THREAT_MODEL, LEGAL, LEGACY_EMAIL both, FE4.md, OTS_ANCHOR.md, the
proof-of-concept README, AUDIT_RESPONSE.md, the app README;
IMPLEMENTATION, MANIFESTO both and CONTRIBUTING carried no false
status and were left alone. The claims, with their ceilings kept in
the same sentence wherever they appear: the Bitcoin branch observed
and checked offline for an **unsigned** test leaf (980581, one
calendar of four, non-circular checkpoint 979574), never a signed
anchor, §8 never live, a live signed sidecar still unobserved; the
receipt and Full in the production verifier in a regtest laboratory
only, server receipt only, pins both ways, caps, non-delivery, no
reason code, the lying-server passing test as the ceiling; a
Portuguese-first app with no Windows installer; six holes from an
internal audit that is not an independent one; diversity unmeasured;
no adoption, no independent review. New commands documented where
commands live (`run-full`, `emit-full` with `--recipient`/`--status`,
`--receipt-key`, `--expected-receipt-status`, the app), and
`test_doc_consistency.py` now requires those commands and flags to
exist in the code, bans the old sentences in every current document,
and requires the new claims with their ceilings. AUDIT_RESPONSE.md
keeps its v1.3.0 section as written, labelled, with a dated v1.4.0
update — history corrected by addition, not by erasure. No new PDF.

## Still open

Real-world mail diversity, unmeasured (front C stopped; it needs a
fresh decision, not a quiet resume). A Windows installer for the app
(embedded Python, Portuguese step-by-step, desktop icon, own window,
SHA-256, a real Windows 11 retest). A live signed sidecar end to end
and a live §8 anchor, in any format. A client (Level 2) receipt and
a non-delivery reason code under a new receipt tag. Script and
signature validation in the lab chain. HTML-only mail. Adoption, and
an independent audit of the code. Possession is not identity, a
window is never an instant, a receipt is an attestation, pending is
not anchored — in every mode and every verdict.
