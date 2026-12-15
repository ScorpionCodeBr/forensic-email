# Research Round 147 — 2026-12-15 — Bidi/Format Controls

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path; candidate recorded
in round 142, the last one open). The v1.0 denominator stays
complete at 100%; the live Signet anchor remains an opportunistic
post-v1.0 item and nothing waits on the operator.

## The defect: a bound claim that renders as a different claim

Round 142 rejected C0/DEL/C1 controls decoded from encoded-words.
Probing the rest of the format-control space reproduced the same
class one layer up: a Subject encoded-word decoding to
`pay <U+202E>txt.exe`, embeddings U+202A–U+202D, isolates
U+2066–U+2069, U+FEFF or U+2060 all canonicalized fine. Explicit
bidi formatting reorders the rendered string arbitrarily — the
Trojan Source class (CVE-2021-42574) — so the exhibit a reader
sees is not the string the hash binds: two readings under one
hash, which is what the freeze exists to refuse. U+FEFF and
U+2060 are invisible no-break format hiding inside the claim.

## The fix

`mail_canonical.py` `_checked_header_text` (every covered field,
subject and address display names alike): reject embeddings/
overrides U+202A–U+202E, isolates U+2066–U+2069, and invisible
no-break U+FEFF/U+2060. The implicit bidi algorithm (UAX #9)
renders RTL text without explicit controls, so no legitimate
script loses its claim. Deliberately still binding as written:
directional marks U+200E/U+200F/U+061C, joiners U+200C/U+200D
(load-bearing in Persian/Indic orthographies), U+200B and
U+00AD — none of them can reorder text. Rejecting the whole Cf
category would have made real legacy mail unhashable, the
opposite failure. The bound string is otherwise unchanged, so
no well-formed message changes hash and the FE3 golden vector
is untouched. `ARCHITECTURE.md` section 2.5 records the rule
(that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound, in Subject
  and in a From display name. After: all reject; marks, joiners,
  U+200B and ordinary non-ASCII text bind byte-identically.
- 1 new test (`test_mail_canonical.py`):
  `test_bidi_and_invisible_format_controls_reject`.
- Full suite 284/284 (1 new), demo clean (exit 0).

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The round-142 bidi/format candidate is now closed;
no acceptance-path candidate remains recorded. The core claim
is unchanged: legacy mail issued outside the protocol carries
nothing in its artifacts showing the server operator did not
fabricate it.

## Sources

- Unicode UAX #9 (bidirectional algorithm), explicit formatting
  characters: https://www.unicode.org/reports/tr9/
- Trojan Source, CVE-2021-42574:
  https://trojansource.codes/
- Rounds 133–146 logs and modules, this repo.
