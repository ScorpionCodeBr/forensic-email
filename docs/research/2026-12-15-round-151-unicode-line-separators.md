# Research Round 151 — 2026-12-15 — Unicode Line and Paragraph Separators

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path, continuing rounds
142/147–150). The v1.0 denominator stays complete at 100%; the
live Signet anchor remains an opportunistic post-v1.0 item and
nothing waits on the operator.

## The defect: a one-line claim that exhibits as two lines

Round 142 rejected the C0/C1 controls in a decoded covered
value, including CR, LF, VT, FF and NEL — a decoded CRLF
re-serializes as a forged extra header line in the exhibit.
Probing what line-break characters remained reproduced that
defect in Unicode dress: a Subject encoded-word decoding to
U+2028 LINE SEPARATOR or U+2029 PARAGRAPH SEPARATOR
(categories Zl/Zp, the only members of each) canonicalized
fine. A covered header is one logical line whose only folding
whitespace is space/tab, but the bound claim renders as two
lines, and exhibit tooling that splits on Unicode line
boundaries — Python `str.splitlines` among it — presents the
tail as a separate line, readable as a forged extra header
line (`ok<U+2028>From: mallory@example.org`), while tooling
that does not split shows one line with an invisible break in
it. Either way the exhibit is not the bound string: the
hash-binds-more-than-the-exhibit-shows defect of rounds
142/147–150, at the one place the control check did not reach.

## The fix

`mail_canonical.py` `_checked_header_text` (every covered
field, subject and address display names alike): reject
categories Zl and Zp. Unicode space separators (Zs — NBSP,
en/em spaces, ideographic space) still bind as written: they
are content spaces, not line breaks, and the freeze already
records Unicode whitespace as content; only the two
characters whose whole function is to break the line reject.
No well-formed message changes hash and the FE3 golden vector
is untouched. `ARCHITECTURE.md` section 2.5 records the rule
(that file has no PT-BR twin). The body is deliberately
unchanged: line and paragraph separators are legitimate body
text, and the header claim is what the one-line argument
governs, as in rounds 142–150.

## Verification

- Reproduced before the fix: U+2028 and U+2029 bound in
  Subject. After: both reject, in Subject (including a forged
  `From:` tail, a lone separator, and a trailing separator)
  and in a From display name; NBSP, em space and ideographic
  space bind byte-identically.
- 1 new test (`test_mail_canonical.py`):
  `test_unicode_line_separators_reject`.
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

- Unicode general categories Zl/Zp and line-boundary
  behaviour: https://www.unicode.org/reports/tr14/ (UAX #14)
  and https://www.unicode.org/reports/tr44/ (UAX #44)
- Rounds 133–150 logs and modules, this repo.
