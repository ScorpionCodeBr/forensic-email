# Research Round 153 — 2026-12-15 — Default-Ignorable Structural Format

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path, continuing rounds
142/147–152). The v1.0 denominator stays complete at 100%; the
live Signet anchor remains an opportunistic post-v1.0 item and
nothing waits on the operator.

## The defect: notation layout controls bind hidden data

Rounds 147–152 closed the invisible/format space around
U+2000–U+206F, the tags, unassigned/private-use code points, the
Unicode line separators and the Hangul fillers. Probing the
remaining default-ignorable code points reproduced their defect
in notation dress. Three later format blocks still canonicalized
fine in a covered header: the Egyptian hieroglyph format controls
U+13430–U+1343F (joiners, insert-at, overlay, segment/enclosure
begin/end), the shorthand format controls U+1BCA0–U+1BCA3
(overlap, step) and the musical begin/end format controls
U+1D173–U+1D17A (beam, tie, slur, phrase) — category Cf layout
instructions for two-dimensional notation, with no glyph of their
own in a one-line header claim. Two invisible marks bound with
them: the combining grapheme joiner U+034F (Mn, default
ignorable, affects only grapheme segmentation) and the Khmer
inherent vowels U+17B4/U+17B5 (Mn, deprecated since Unicode 4.0,
render as nothing). Together they are a 31-symbol hidden alphabet
inside an apparently plain claim: `approved<U+034F><U+1D173>`
exhibits as "approved" while binding two extra symbols no reader
sees. Either way the exhibit is not the bound string — the
hash-binds-more-than-the-exhibit-shows defect of rounds 142/147–152.

## The fix

`mail_canonical.py` `_checked_header_text` (every covered field,
subject and address display names alike): reject the three format
blocks and the three invisible marks by range/code point. No
header claim is hieroglyph quadrat layout, shorthand positioning
or musical beaming, and none needs a grapheme joiner or a
deprecated inherent vowel. Script marks that render or are
load-bearing in an orthography still bind as written — Arabic and
Syriac format marks, the Mongolian vowel separator U+180E,
variation selectors and the soft hyphen — as rounds 147/148
already decided for directional marks and joiners. No well-formed
message changes hash and the FE3 golden vector is untouched.
`ARCHITECTURE.md` section 2.5 records the rule (that file has no
PT-BR twin). The body is deliberately unchanged: the header claim
is what the exhibit argument governs, as in rounds 142–152.

## Verification

- Reproduced before the fix: all 31 code points bound in a
  covered header. After: representative members of each block
  (including both range ends) and all three marks reject in
  Subject, and the grapheme joiner rejects in a From display
  name; the Arabic letter mark, Syriac abbreviation mark,
  Mongolian vowel separator, a variation selector, the soft
  hyphen and accented Latin bind as before.
- 1 new test (`test_mail_canonical.py`):
  `test_default_ignorable_structural_format_rejects`.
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

- Default ignorable code points and the format-control blocks:
  https://www.unicode.org/reports/tr44/ (UAX #44, Unicode
  Character Database) and
  https://www.unicode.org/versions/Unicode15.0.0/ (chapter 23,
  special characters / format controls)
- Rounds 133–152 logs and modules, this repo.
