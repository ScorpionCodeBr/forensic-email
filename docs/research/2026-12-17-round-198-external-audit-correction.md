# Research Round 198 — 2026-12-17 — External-Audit Correction (v1.3.0)

Written when it landed, unlike retrospectives 194–197. An eight-page
external audit of the documents as a PDF of v1.2.0 (commits `1c93820`
/ `409a03e`) returned thirteen findings, F-01 to F-13, with the
audit's own severities — three critical, five high, four medium, one
low; `AUDIT_RESPONSE.md` is the public table (verdict, evidence,
correction, test). All thirteen confirmed, two with a stated
qualification that reduced no correction: F-02's "clear-signing,
preferred" is not a literal quotation of this repository and its
substance was real, and F-10 carried one minor imprecision —
HASH_TIME_BINDING.md §8.5 did mention v1.2.0, and did not carry the
386 count. The auditor is not named — this project does not know who
they are. Documents were audited, not code, and the audit ran no
code; no independent code audit has been done.

## Code

- `cronohash-bundle/2`: raw message under FE4 inside the §8 issuance
  form, exact keys (format, `message_hex`, `salt_hex`,
  `author_signature_hex`, `merkle_proof`, `anchor`, `freshness`,
  `claimed_send_time`), `B_F` mandatory, Standard only. A receipt,
  mode or digest-format field rejects as unknown. Same
  `verify_issued_message` composition and production profile as `/1`,
  asserted flag by flag; no second window implementation.
- `cronohash-lite/1`: leaf payload
  `SHA-256("FE-LITE-1" || 0x00 || H)`, FE3 or FE4, freshness
  mandatory, `verify-lite` with no author key. Existence of the
  committed form inside `[F, A]` only. One-sided Lite is deliberately
  not a production path — it would be a second copy of the anchor,
  checkpoint and schedule composition.
- The `/1` neighbor hole, found here and reproduced first: nested
  junk, a nested trust root, `confirmations: 999`, uppercase and
  space-embedded anchor hex all verified. Closed in
  `production_verifier.py` (exact nested keys, nested trust roots by
  name, canonical nested hex); the honest lab bundle was checked
  exact and canonical before closing, and verifies with the same
  meaning. `anchor.confirmations` cannot honestly be checked —
  time-varying, the verifier's headers are a chosen span, and the
  honest producer writes 1 with K_A blocks already past the anchor —
  so it is shape-checked and reported stated-but-unchecked beside
  the verifier's own inclusive header count. Covered headers needed
  no rule: every one is hashed, so an added header breaks the
  signature.
- Lab: `run-v2`, `run-lite`, `emit-v2`, `emit-lite` on the same
  regtest issuance path, refusing to overwrite an exhibit, printing
  the exact verify command. One anchor per chain: no UTXO set, so a
  receipt anchor beside the issuance anchor is not modeled and was
  not faked.
- Doc-consistency tests pin tags, defined headers, quoted errors and
  status titles against `VERSION` — never prose, never the test
  count (circular inside the suite; counts were closed after the
  run: **407 passed, 0 failed**).

## Version

v1.3.0, minor: the new formats are additive, FE3 hashes, FE4 digests
and honest bundles and sidecars keep their meaning, and nothing
already signed changes meaning. The one behavior change is the `/1`
nested shape above — an exhibit with nested junk, a nested trust
root or a second hex encoding stops passing — said in the README,
the proof-of-concept README and `AUDIT_RESPONSE.md`, not only here.
`VERSION` and `cronohash.py --version` agree, kept equal by test.

## Clean-copy user run

From a copy of the tree without `.git`, following only
`proof-of-concept/README.md`, on a realistic multipart `.eml` with a
named PDF attachment (all addresses `example.org`):

- `acceptance_lab.py run` / `run-v2` / `run-lite`: exit 0 each,
  `h_F=111 h_A=112 gap=1 tip=118`, modes standard/FE3,
  standard/FE4 and lite/FE4 respectively, Lite's reason claiming
  existence only.
- `emit-v2 --message mail.eml --bundle bundle.json --headers
  headers.json`, then the printed `production_verifier.py verify`
  command verbatim: exit 0, `ok`, standard, FE4, attachment metadata
  bound, `receipt_checked: false`. The same bundle with
  `invoice.pdf` renamed `invoice.pdf.exe` in the raw message: exit 1,
  signature does not verify over the recomputed FE4 digest.
- `emit-lite` then the printed `verify-lite`: exit 0, lite, FE4, no
  signature checked, first `not_proved` line refusing authorship.
- `cronohash.py --version` (1.3.0), `keygen`, `sign mail.eml`,
  `verify`: exit 0, possession-not-identity in the verdict; the
  renamed-attachment message against the same bundle: exit 1.

The lab chain is local and worthless; none of this is a real-world
time, and the keys and checkpoints a lab prints beside its own
bundle are the opposite of trust roots pinned out of band.

## Honest limits, remaining

No delivery receipt and no Full verdict in the production verifier
(receipt composition coupled to FE3 in `merkle_demo`, lab without a
UTXO set — the honest remaining slice, not a claim). One-sided Lite
not a production path. One leaf per lab chain. No §8 anchor live in
any format, no adoption, no independent code audit, no real-world
mail diversity, a command line in English. F-03's companion
repository, frozen at round 5 and contradicting v1.2.0 in seven
rules, has been restructured into a discussion door with one
normative pointer to this repository; its publication accompanies
this correction, and no commit of that repository is cited here.
Round 129's log was edited only to remove company and product names
under the project's rule, facts unchanged; technical endpoints and
citations elsewhere (public header APIs, calendar hosts the code
actually contacts, standards bodies) were left as what they are.
