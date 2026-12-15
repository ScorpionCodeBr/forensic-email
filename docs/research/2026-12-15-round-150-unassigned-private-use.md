# Research Round 150 — 2026-12-15 — Unassigned and Private-Use Code Points

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path, continuing rounds
142/147/148/149). The v1.0 denominator stays complete at 100%; the
live Signet anchor remains an opportunistic post-v1.0 item and
nothing waits on the operator.

## The defect: code points with no shared meaning

Rounds 147–149 closed the invisible-format space code point by
code point, leaving U+2065 — unassigned, the last gap in the
U+2060 block — binding in a Subject. Probing the general class
behind it reproduced the defect at full width: a Subject
encoded-word decoding to any unassigned code point (category
Cn — U+2065, U+0378, the noncharacters U+FDD0–U+FDEF and
U+FFFE/U+FFFF of every plane) or any private-use code point
(category Co — U+E000–U+F8FF, U+F0000–U+FFFFD,
U+100000–U+10FFFD) canonicalized fine. Unicode assigns the
first no character at all and the second only whatever a
private agreement between two parties says, so no reader of
the exhibit can read the bound claim as written: the exhibit
shows a box, a blank or a vendor glyph while the hash binds
the exact code point. As an alphabet that is over a hundred
thousand hidden symbols inside an apparently plain subject —
the hash-binds-more-than-the-exhibit-shows defect of rounds
147–149, no longer four symbols wide.

## The fix

`mail_canonical.py` `_checked_header_text` (every covered field,
subject and address display names alike): reject categories Cn,
Co and Cs (surrogates, for completeness). A header claim must be
readable by any reader of the exhibit; a sender who means
something by a private-use glyph can write the assigned
character that carries that meaning publicly. The check is
judged against the runtime's Unicode database, so a character
assigned only in a newer Unicode rejects here rather than
guessing — the freeze's standing rule — and adopting a newer
Unicode is a deliberate freeze decision, not drift. Every
assigned character (rare scripts, symbols, emoji) and the
round-147/148/149 keepers (directional marks, joiners, U+200B,
variation selectors, visible operators, soft hyphen) bind as
written, so no well-formed message changes hash and the FE3
golden vector is untouched. `ARCHITECTURE.md` section 2.5
records the rule (that file has no PT-BR twin). The body is
deliberately unchanged: body text may legitimately quote
private-use or unassigned code points as content, and the
header claim is what the exhibit-readability argument governs,
as in rounds 142–149.

## Verification

- Reproduced before the fix: U+2065, U+0378, U+FDD0, U+FFFE,
  U+FFFF, U+1FFFE, U+E000, U+F8FF, U+F0000 and U+10FFFD all
  bound in Subject. After: all reject, in Subject and in a
  From display name; assigned non-ASCII text binds
  byte-identically.
- 1 new test (`test_mail_canonical.py`):
  `test_unassigned_and_private_use_reject`.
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

- Unicode general categories Cn/Co/Cs and noncharacters:
  https://www.unicode.org/reports/tr44/ (UAX #44, sections
  5.4 and 5.7)
- Rounds 133–149 logs and modules, this repo.
