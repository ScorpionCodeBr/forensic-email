# Research Round 156 — 2026-12-15 — Body Unassigned, Fillers, Invisible Marks

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-134 acceptance path,
continuing rounds 154–155). The v1.0 denominator stays
complete at 100%; the live Signet anchor remains an
opportunistic post-v1.0 item and nothing waits on the
operator.

## The defect: the main exhibit could bind code points with no character

Rounds 154–155 rejected display-rewriting controls and
bidi/invisible format in the body, but the rounds 150/152/153
header sets still bound there. Reproduced before the fix: a
body carrying U+0378 (unassigned), U+FDD0 or U+1FFFE
(noncharacters), a Hangul filler (U+3164 etc.), the combining
grapheme joiner U+034F or a deprecated Khmer inherent vowel
canonicalized fine. An unassigned code point exhibits as a
box or a blank today — and, worse for a long-term archive, a
future Unicode version may assign it a character, so the same
verified body would exhibit different text decades later
under the same hash. Fillers render blank without being
whitespace, and the two marks render as nothing: a hidden
alphabet inside an apparently plain body, the exhibit not the
bound body.

## The fix

`mail_canonical.py` `canonicalize_mail`: after charset
decoding and NFC, the body text also rejects category Cn/Cs
(unassigned and noncharacters; judged against this runtime's
Unicode database, as round 150 — a character assigned only in
a newer Unicode rejects rather than guessing), the Hangul
fillers U+115F/U+1160/U+3164/U+FFA0, and the invisible marks
U+034F and U+17B4/U+17B5. Private-use quotation still binds
(a body may quote a private agreement, which has an agreed
glyph for its readers, unlike Cn), as do Unicode
line/paragraph separators and the hieroglyph/shorthand/
musical notation format rounds 151–153 deliberately left.
Attachment leaves stay raw bytes. No well-formed message
changes hash and the FE3 golden vector is untouched.
`ARCHITECTURE.md` section 2.5 records the rule (that file has
no PT-BR twin).

## Verification

- Reproduced before the fix: unassigned, noncharacter,
  filler, grapheme-joiner and Khmer-inherent bodies accepted.
  After: all reject; real Hangul text, private-use quotation,
  U+2028 line separator, hieroglyph format and accented text
  bind as written.
- 1 new test (`test_mail_canonical.py`):
  `test_body_unassigned_fillers_invisible_marks_reject`.
- Full suite 293/293 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- Rounds 150, 152–155 logs and modules, this repo.
- Unicode noncharacters and unassigned code points:
  https://www.unicode.org/faq/private_use.html
