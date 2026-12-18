# External audit response — v1.3.0 (2026-12-17)

An eight-page external audit read this project's documents as a PDF
of v1.2.0 (commits `1c93820` / `409a03e`) and returned thirteen
findings, F-01 to F-13. This file is the public answer: what was
confirmed, what was imprecise in detail, what changed, and which
test pins it where a test exists. The auditor is not named here —
this project does not know who they are, and inventing an
attribution would be exactly the kind of claim the audit caught
elsewhere.

The audit was of documentation. It did not run the code, and it was
not an independent audit of the code; none has been done. Several
findings turned out to be real in the code too, and those were fixed
in code, not reworded.

The numbering, categories and severities below are the audit's own,
not this project's reassessment. "Confirmed" means the finding held
against the code and documents as they stood at v1.2.0. Two verdicts
carry a stated qualification — F-02 and F-10 — and neither
qualification reduces the correction that was made.

| ID | Severity (audit's) | Verdict | Finding, correction, test |
|----|--------------------|---------|----------------------------|
| F-01 | Critical — protocol | Confirmed | Forensic-Lite was offered with no signature, beside an absolute prohibition of raw-`H` leaves — read literally, the prohibited leaf with a friendlier name, and no Lite code anywhere. Correction: a narrow Lite, implemented — `cronohash-lite/1`, leaf payload `SHA-256("FE-LITE-1" \|\| 0x00 \|\| H)` over a salted FE3/FE4 digest, freshness mandatory, verified by `production_verifier.py verify-lite` with no author key. Existence of the committed form inside `[F, A]` only: anyone holding `H` can anchor one, a salt-holder tests candidates at one SHA-256 each, and no key obtained later upgrades it into a signed claim (ARCHITECTURE.md §5.1, §8.1). Tests: `test_lite_*` (confusion with signed and raw leaves, downgrade, a key obtained after the anchor), `test_leaf_payload_formulas_and_golden_vectors`. |
| F-02 | Critical — protocol / MIME | Confirmed in substance, citation inexact | The audit's words "clear-signing, preferred" are not a literal quotation of this repository; the contradiction underneath them was real. S/MIME `multipart/signed` was named the production mechanism while FE3 rejects a `multipart/signed` entity at any depth (round 185) and FE4 inherits the rejection, so an implementer following the draft built a message the canonicalizer refuses. Correction: canonicalization on the inner message before any encapsulation, the recommended mechanism a detached signature over the FE4 digest; S/MIME/PGP at most an outer transport envelope removed first. The proof of concept is detached Ed25519, not S/MIME; certificates and CMS remain production design, not shipped code (ARCHITECTURE.md §3.2, FE4.md, IMPLEMENTATION.md). Test: `test_multipart_signed_envelope_rejected_inner_message_verifies`. |
| F-03 | Critical — synchronization | Confirmed | A standalone companion repository was frozen at round 5 and contradicted v1.2.0 in seven rules — a second, stale copy of the specification an implementer could build from in good faith. Correction: that repository has been restructured into a discussion door with a single normative pointer to this repository, carrying no second copy of the spec; its publication accompanies this correction. No commit for that work is cited in this file, because it is not this repository's to cite. This repository is the only normative text, and CONTRIBUTING.md says to implement from it. No test in this repository can pin another repository's contents. |
| F-04 | High — headers | Confirmed | §8 required a message to declare its mode and §3.4 defined no `X-Forensic-Mode` to declare it with; the covered-headers header also appeared under two prefixes, `Forensic-Covered-Headers` and `X-Forensic-Covered-Headers`. Correction: ARCHITECTURE.md §3.4 defines `X-Forensic-Mode: lite \| standard \| full` and, beside it, `X-Forensic-Format: FE3 \| FE4`, which headers each mode carries, one `X-Forensic-` prefix everywhere, and the discipline that governs both declarations — unsigned, informational, outside the covered set, the bundle authoritative, the mode and format a verdict reports derived from the artifacts actually checked, never guessed and never believed. The proof of concept still emits none of these headers; that is said, not hidden. Test: `test_forensic_headers_are_defined_where_they_are_required`. |
| F-05 | High — cryptography / notation | Confirmed | ARCHITECTURE.md §5.2 hashed the leaf as `SHA-256(0x00 \|\| H)` while §5.1 required the signature-bound payload, and high-level documents called any of these "the leaf". Correction: one `leaf_payload` per type in §5.1 — signed, receipt, Lite — each checked against the code that computes it, `leaf_hash = SHA-256(0x00 \|\| leaf_payload)` in §5.2, `H` itself never entering the tree, the old form kept only as a cited error, terminology aligned where a formula is stated. Tests: `test_leaf_payload_formulas_and_golden_vectors`, `test_no_old_copyable_formula_in_current_documents`, `test_lite_leaf_payload_is_identical_in_docs_and_code`. |
| F-06 | High — formulas | Confirmed | The hash formula printed in README.md and WHITEPAPER.md had the fields in the wrong order and none of the framing, domain tag or freshness flag of the frozen FE3/FE4 digests — copyable, and wrong in every way that makes a digest implementable. Correction: the whitepaper now prints the FE3 and FE4 formulas as frozen, framing, tags, counts and freshness flag included; the README carries no one-line formula at all, prose pointing at the normative files instead, because a copyable wrong formula in a showcase is worse than none; the leaves `L_1 … L_n` / `L_i` of WHITEPAPER.md §3.4 are the §5.1 payloads per type, never a raw `H`. Research logs keep the old text as history. Test: `test_no_old_copyable_formula_in_current_documents`. |
| F-07 | High — legal | Confirmed | LEGAL.md §2.2 said the bundle is not a chain of custody and §6.2 called it "a chain of custody that verifies itself" — the same document on both sides of CPP arts. 158-A–158-F. Correction: one position in §2.2, §6.2 and §6.5 — the bundle is one verifiable cryptographic link inside a documented chain of custody, never the chain: it records no handlers, no collection, no storage and no transfers, and people still have to document those. The old sentence survives only quoted as the error it was. Test: `test_overclaims_stay_quoted_errors`. |
| F-08 | High — legal | Confirmed | LEGAL.md §§3.2/6.1 still carried the pre-correction reading of FRE 901(b)(9) and 902(13)–(14) that round 4 had already corrected in §6.5/§6.6 — a bundle presented as if it supplied its own foundation, or certified itself. Correction: the §6.5 position propagated through §§3.2/6.1, including a loose sentence left in §6.6 itself: Rule 901(b)(9) still needs evidence describing the process or system, a 902(13)–(14) certification still needs a qualified person because a protocol cannot certify, and "self-authenticating" is a status a rule confers, not a property cryptography has. Possession is not identity and personal authorship stays a rebuttable inference. No test pins legal prose, and none is claimed. |
| F-09 | Medium — architecture / product | Confirmed | Fragmentation: FE4 bound attachment names, types and the MIME tree, the §8 issuance form gave the two-sided window `[F, A]`, and no flow combined them — the strict verdict either exhibited what it did not bind or gave up the window. Correction: `cronohash-bundle/2`, FE4 inside the §8 issuance form (exact keys: format, raw message, salt, author signature, Merkle proof, anchor, freshness, claimed send time; `B_F` mandatory; FE4 recomputed from the raw bytes; the same §8 composition and production profile), checked by the production verifier and exercised on a locally mined regtest chain, never anchored live. `/1` keeps FE3 and its limits in the verdict. The remaining slice is honest and unclaimed: no delivery receipt and no Full verdict (see below). Tests: `test_bundle_v2_*`, `test_downgrade_and_relabeling_between_formats`, `test_cli_v2_and_lite_*`, `test_emit_cli_*`. |
| F-10 | Medium — staleness | Confirmed, with one minor imprecision | ARCHITECTURE.md §2.5 omitted rounds 176 and 178–193, and HASH_TIME_BINDING.md and `proof-of-concept/README.md` carried old counts and an old narrative of what existed. The minor imprecision: HASH_TIME_BINDING.md §8.5 did mention v1.2.0; it did not carry the 386 count. Correction: §2.5 now covers rounds 176 and 178–193, HASH_TIME_BINDING.md §7 and the proof-of-concept README were brought to the tree as it stands, every current status line was checked against it (v1.3.0, 407 tests, the count closed after the suite ran), historical counts are labeled with the release they belonged to, and the whitepaper's document version (0.1) is explicitly not the software release. Test: `test_status_titles_carry_the_release_in_version` — the test count itself is pinned by no test, deliberately, since a test inside the suite cannot state it without circularity. |
| F-11 | Medium — traceability | Confirmed | The research log stopped at round 193 (333 tests) and v1.2.0 arrived at 386 with no log in `docs/research/` for the work between — in a project whose logs are its evidence, a gap, not a formatting lapse. Correction: retrospective logs 194–197, marked as written after the fact from the commits, and round 198 for this correction, written when it landed. Round 196's log also records the arithmetic the gap had hidden: a commit message said 354 tests where the tree held 373 test functions (354 is 333 plus the 21 new, skipping the round between), and the log states the tree, not the message. Retrospective is labeled retrospective; nothing was backdated. |
| F-12 | Medium — bilingual drift | Confirmed | WHITEPAPER.pt-BR.md omitted three rigor qualifications the English carried — in the abstract, in §2.2's Fragility 3, and in §3.1 on certificates — so the Portuguese reader was sold a slightly stronger system than the English one. Correction: the three restored, and the further drifts found while comparing the two texts line by line corrected with them, the gravest in the Portuguese §3.3, where the delivery receipt read as observed delivery rather than the key holder's signed attestation; LEGACY_EMAIL.pt-BR.md and the other Portuguese documents were brought along where the same drift appeared. No test pins bilingual prose; the doc-consistency tests pin tags and banned formulas in both languages, which is the part a test can hold. |
| F-13 | Low — editorial | Confirmed | A sentence truncated where rounds 81→82 met, in three files; a comma left stranded where rounds 111→112 met; "It it refuses"; and a fair-weather window of "tens of minutes" in IMPLEMENTATION.md, surviving a correction that had measured more. Correction: the truncated and stranded passages reconstructed from the round 81/82 and 111/112 logs rather than guessed at, "It it" fixed, and the time quantities stated separately and not confused — one to three hours for the basic form, about one to two hours for `[F, A]` in the reference configuration, with block-stamp slop, confirmation delay and congestion; the old words survive only negated. Test: `test_no_old_copyable_formula_in_current_documents` pins the "tens of minutes" negation; the rest is editorial and no test is claimed for it. |

## Found while correcting, not in the audit

Closing the new formats' nested shape exposed the neighbor hole in
`cronohash-bundle/1`, reproduced before it was fixed: unknown nested
freshness/anchor/inclusion fields, a nested trust root,
`anchor.confirmations: 999`, and uppercase or space-embedded anchor
hex all verified, because the §8 composition reads the fields it
needs and `bytes.fromhex` is generous. v1.3.0 closes it: exact nested
keys, nested trust roots rejected by name, canonical nested hex. An
honest lab `/1` bundle is unaffected — its nested keys are exactly
those and its hex is canonical, pinned by test — and a `/1` exhibit
carrying nested junk that passed before no longer passes. That is a
behavior change, and it is why it is written here and in the README,
not buried in a diff.

`anchor.confirmations` is the one legacy field that cannot honestly
be checked against the verifier's headers: confirmations grow with
time, so any exact count is stale when the next block lands; the
verifier's header file is a span it chose, not a promise to hold the
tip; and the only producer this repository ever had writes the
default 1 while the lab chain already holds K_A blocks past the
anchor, so an exact check would reject the honest bundle itself. It
is shape-checked (a positive integer), reported in the verdict as
stated-but-unchecked, beside `anchor_blocks_in_own_headers_inclusive`,
the count from the verifier's own headers. The new formats do not
carry the field at all. Test:
`test_v1_nested_junk_trust_roots_and_hex_closed_in_v1_3_0`.

Three more, all in the documents the audit pointed at and none of
them findings it made. The receipt leaf was written
`SHA-256(receipt)` over a signed JSON object — a second,
presenter-controlled encoding (key order, spacing, number spellings)
of the same claim; the implemented form is now stated everywhere,
`SHA-256("FE-RECEIPT-LEAF-3" || 0x00 || receipt_payload ||
receipt_signature)` over the canonical `FE-RECEIPT-3` payload, and no
JWS/CMS receipt exists here. ARCHITECTURE.md §5.4 let a deployment
anchor each message hash directly on-chain, which in a signed mode
dates the content and not the signature and in Lite discards the
domain separation; what may go on-chain directly is the §5.1 leaf
payload, never a raw `H`. And the 354-versus-373 test count of F-11
above was found by writing the retrospective, not by the audit,
which had no log to find it in.

## What still did not exist at v1.3.0

(Kept as written then; v1.4.0's update is at the end.)

No delivery receipt and no Full verdict in the production verifier:
`/1`, `/2` and Lite carry no receipt field (a presented one rejects
as unknown), the receipt composition lives only in
`merkle_demo.verify_issued_bundle`, coupled to the FE3 form, and the
lab models no UTXO set, so a receipt anchor beside the issuance
anchor is not modeled. One-sided Lite is deliberately not a
production path. The lab anchors one leaf per locally mined chain;
no §8 anchor has ever been run live, in any format. No adoption, no
deployment, no independent audit of the code — this audit read
documents and ran nothing — no real-world mail diversity, no button
in a mail client. Possession is not identity, in every mode and
every verdict.

## Update, v1.4.0 (2026-12-17): the named slice, closed; the rest, still open

The receipt slice the section above left named and unclaimed is
closed, in a regtest laboratory and nowhere live.
`cronohash-bundle/3` is `/2` plus exactly three mandatory fields
(a server, Level 1, receipt under the unchanged `FE-RECEIPT-3`,
its Merkle proof and its anchor); the composition was extracted
into `verify_receipt_against_issued`, decoupled from FE3 without
changing a signed byte; the lab chain carries a real UTXO set, so
the receipt anchor spends the issuance anchor's change instead of
re-spending its coin (scripts and signatures still unmodeled).
Pins are enforced in both directions, claimed time is mandatory
under the 7-day/24-hour caps, non-delivery verifies as its own
attestation, and `FE-RECEIPT-3` has no reason code — named, not
filled with unsigned prose. The ceiling is a passing test: the lab
delivers no mail, a pinned server key signs "delivered" anyway and
every check passes, so Full credits a signed attestation, never
delivery observed, reading, identity or operator independence. No
client (Level 2) receipt in production yet.

Beside it, honestly labeled: an **internal** adversarial code
audit executed real attacks with the code open and closed six real
holes, each reproduced before fixing (a 10^12 attestation height
hanging the strict verifier; SHA-1/RIPEMD-160 steps replaying to a
checked anchor; a receipt authorising its own host, and redirects
leaving the named host; invented calendar labels counting as
independent groups; a hostile JSON field name speaking in the
verdict's voice; four hostile strict-JSON spellings). It is not an
independent audit of the code, and none has been done — this
external audit read documents, that one was the project attacking
itself. The live calendar Bitcoin branch was observed for an
unsigned test leaf (height 980581, one calendar of four, checked
offline against a checkpoint frozen before the digest existed);
that is not a signed anchor and not §8, and no §8 anchor has ever
been run live, in any format. A Portuguese-first local app exists
in `app/`; there is no Windows installer and no button in a mail
client. Real-world mail diversity remains unmeasured — that front
stopped before measuring anything, so nothing about it is claimed.
No adoption, no deployment. 457 tests at v1.4.0, the app's included
in the same runner.

## Update, v1.5.0 (2026-12-17, round 203): diversity counted, synthetically

The v1.4.0 paragraph above is kept as written; its one stale
sentence is the unmeasured diversity. Round 203 measured it on
a synthetic corpus of 2,326 messages in 36 classes, per-class
table in `docs/research/2026-12-17-round-203-mail-diversity.md`
— a synthetic corpus measures the shapes it was told about, so
that is not a percentage of real mail, and no licensed
representative sample exists here. Five unambiguous shapes
falsely rejected were admitted with adversarial tests, digests
of everything already signed identical; HTML-only stays refused
by decision until a new versioned format can say raw bytes were
bound and no rendering was. Still: no Windows installer (the app
runs with `python3 app/cronohash_app.py`), no live section-8
anchor, no live signed sidecar, no adoption, no independent
review of the code. 466 tests at v1.5.0.

## Update, v1.6.0 (2026-12-17, round 207): the app installs on Windows

The paragraphs above are kept as written; their one stale
sentence is the missing installer. Round 207 built it on the
pipeline already proven by the sibling projects: an unsigned
Portuguese step-by-step wizard, embedded Python pinned by
SHA-256, a desktop icon, a windowless launcher and the exact
same app in its own window, in `download/` with its size, hash
and SmartScreen explanation. The exact artifact was installed
and driven as a user under Wine in Windows 11 mode — clean
prefix, wizard page by page, shortcut, sign, OK verdict,
tampered and renamed failures in Portuguese, the time screen
with nothing submitted, uninstall — and it is not yet retested
by the author on real Windows 11, which remains the final proof.
Formats, digests and verdicts are intact; possession of a key is
never identity, a window never an instant, a receipt never
delivery observed. Still: no live section-8 anchor, no live
signed sidecar, no adoption, no independent review of the code,
no non-technical user yet. 476 tests at v1.6.0.
