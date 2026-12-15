# Research Round 149 — 2026-12-15 — Invisible Math Operators

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path, continuing rounds
142/147/148). The v1.0 denominator stays complete at 100%; the live
Signet anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: the gap between U+2060 and U+2066

Round 147 rejected U+2060 and U+2066–U+2069; round 148 rejected
U+206A–U+206F. Probing the remaining gap in that block reproduced
the same class: a Subject encoded-word decoding to
`3<U+2064>1/2`, `m<U+2062>c`, `f<U+2061>(x)` or `i<U+2063>j`
canonicalized fine. U+2061–U+2064 (function application, invisible
times, invisible separator, invisible plus) are non-displaying by
design — Unicode Technical Report #25 section 2.14 defines them to
denote an implied operator "without altering the appearance" of
the expression. In a header claim they therefore bind a semantic
operator no reader sees in the exhibit (`3<U+2064>1/2` and `31/2`
exhibit identically yet hash differently, and the bound reading is
not the exhibited one), or, as a four-symbol alphabet, hidden data
inside an apparently plain subject — the same hash-binds-more-
than-the-exhibit-shows defect as rounds 147/148.

## The fix

`mail_canonical.py` `_checked_header_text` (every covered field,
subject and address display names alike): reject U+2061–U+2064.
Their legitimate home is math markup, where a typesetter consumes
them; a mail header has no such consumer, and a subject that means
multiplication or addition can write the visible operator, so
rejecting them costs no visible claim its hash. Deliberately still
binding as written: visible math signs (`×`, `+`, parentheses) and
the soft hyphen U+00AD (a visible hyphen where the break falls,
legitimate hyphenation), plus the round-147/148 keepers
(directional marks, joiners, U+200B, variation selectors). The
bound string is otherwise unchanged, so no well-formed message
changes hash and the FE3 golden vector is untouched.
`ARCHITECTURE.md` section 2.5 records the rule (that file has no
PT-BR twin).

## Verification

- Reproduced before the fix: all four operators bound in Subject.
  After: all reject, in Subject and in a From display name;
  visible operators, soft hyphen and ordinary non-ASCII text bind
  byte-identically.
- 1 new test (`test_mail_canonical.py`):
  `test_invisible_math_operators_reject`.
- Full suite and demo: see commit message.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- Unicode Technical Report #25, section 2.14 (invisible
  operators): http://www.unicode.org/reports/tr25/tr25-7.html
- Rounds 133–148 logs and modules, this repo.
