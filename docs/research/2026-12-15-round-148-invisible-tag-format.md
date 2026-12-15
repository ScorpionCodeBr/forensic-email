# Research Round 148 — 2026-12-15 — Invisible Tag/Deprecated Format

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path, continuing rounds
142/147). The v1.0 denominator stays complete at 100%; the live
Signet anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: a whole hidden second text inside the bound claim

Round 147 rejected explicit bidi formatting and invisible no-break
format. Probing the rest of the purely invisible format space
reproduced the same class: a Subject encoded-word decoding to
`pay<U+E0041>now` canonicalized fine. Tag characters
(U+E0001, U+E0020–U+E007F) render as nothing yet mirror ASCII
one-for-one, so a bound subject can carry an entire hidden second
text that no reader sees in the exhibit — the hash binds more
than the exhibit shows, the mirror image of the Trojan Source
defect. Interlinear annotation anchors/separators/terminators
(U+FFF9–U+FFFB) and the deprecated format controls
(U+206A–U+206F) bound the same way.

## The fix

`mail_canonical.py` `_checked_header_text` (every covered field,
subject and address display names alike): reject tag characters
U+E0001 and U+E0020–U+E007F, interlinear annotation
U+FFF9–U+FFFB, and deprecated format controls U+206A–U+206F.
Unicode deprecated the tag and interlinear-annotation mechanisms,
and U+206A–U+206F are deprecated since Unicode 6.3; none has a
legitimate use in a header claim, so rejecting them costs no real
legacy mail its hash. Deliberately still binding as written:
variation selectors (U+FE00–U+FE0F, U+E0100–U+E01EF) — they
select a visible glyph form (emoji presentation, CJK variants)
and cannot hide text — plus the round-147 keepers (directional
marks, joiners, U+200B). The bound string is otherwise unchanged,
so no well-formed message changes hash and the FE3 golden vector
is untouched. `ARCHITECTURE.md` section 2.5 records the rule
(that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound in Subject.
  After: all reject, in Subject and in a From display name;
  variation selectors and ordinary non-ASCII text bind
  byte-identically.
- 1 new test (`test_mail_canonical.py`):
  `test_invisible_tag_and_deprecated_format_controls_reject`.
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

- Unicode tag characters and deprecation:
  https://www.unicode.org/faq/ligature_digraph.html and
  https://www.unicode.org/reports/tr28/ (tag mechanism deprecated)
- Deprecated format controls U+206A–U+206F:
  https://www.unicode.org/versions/Unicode6.3.0/
- Rounds 133–147 logs and modules, this repo.
