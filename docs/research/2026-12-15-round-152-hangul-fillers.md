# Research Round 152 — 2026-12-15 — Hangul Fillers

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path, continuing rounds
142/147–151). The v1.0 denominator stays complete at 100%; the
live Signet anchor remains an opportunistic post-v1.0 item and
nothing waits on the operator.

## The defect: a blank letter binds hidden data

Rounds 147–151 closed the invisible/format space by category and
range: bidi and invisible format controls, tag/deprecated format,
invisible math operators, unassigned/private-use code points, and
the Unicode line/paragraph separators. Probing what renders blank
outside those classes reproduced their defect in letter dress: the
four Hangul fillers — U+115F HANGUL CHOSEONG FILLER, U+1160 HANGUL
JUNGSEONG FILLER, U+3164 HANGUL FILLER and U+FFA0 HALFWIDTH
HANGUL FILLER — canonicalized fine in a covered header. They are
category Lo (letters), so no format, unassigned or separator check
reaches them, yet a filler is a placeholder for a missing jamo
with no glyph of its own: it renders blank (wide, narrow or
zero-width depending on the code point), it is not whitespace, and
NFC keeps all four distinct. A Subject encoded-word decoding to
`approved<U+3164><U+115F>` therefore bound a four-symbol hidden
alphabet inside an apparently plain claim, and `two<U+3164>words`
exhibited as two space-separated words while binding one
unseparated token. Either way the exhibit is not the bound
string: the hash-binds-more-than-the-exhibit-shows defect of
rounds 142/147–151, at the one place category-based checks do not
reach.

## The fix

`mail_canonical.py` `_checked_header_text` (every covered field,
subject and address display names alike): reject the four Hangul
fillers by code point. No header claim needs a missing-jamo
placeholder. Real Hangul syllables and jamo still bind as written
(jamo NFC-compose to the syllable), as does the braille blank
U+2800 — a real braille cell, readable as such, not a
placeholder. No well-formed message changes hash and the FE3
golden vector is untouched. `ARCHITECTURE.md` section 2.5 records
the rule (that file has no PT-BR twin). The body is deliberately
unchanged: the header claim is what the exhibit argument governs,
as in rounds 142–151.

## Verification

- Reproduced before the fix: all four fillers bound in Subject.
  After: all four reject, in Subject (including a lone filler,
  trailing fillers, and a filler exhibiting as a word separator)
  and in a From display name; Korean syllables, real jamo
  (NFC-composing), the braille blank and accented Latin bind as
  before.
- 1 new test (`test_mail_canonical.py`):
  `test_hangul_fillers_reject`.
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

- Hangul filler code points, category Lo, blank rendering and
  placeholder role: https://www.unicode.org/reports/tr44/
  (UAX #44, Unicode Character Database) and
  https://dawid.dev/sec/unicode/invisible-unicode-characters
- Rounds 133–151 logs and modules, this repo.
