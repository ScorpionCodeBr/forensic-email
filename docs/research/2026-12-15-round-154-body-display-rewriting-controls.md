# Research Round 154 — 2026-12-15 — Body Display-Rewriting Controls

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path; candidate recorded
in rounds 140/141). The v1.0 denominator stays complete at 100%;
the live Signet anchor remains an opportunistic post-v1.0 item and
nothing waits on the operator.

## The defect: the main exhibit could rewrite itself

Rounds 142–153 closed the exhibit-is-not-the-bound-string defect
in covered headers — controls, bidi, invisible format, unassigned
and private-use code points, line separators, fillers and
default-ignorable structural format all reject there. The body,
the main exhibit a reader actually reads, still bound
display-rewriting controls as-is (noted as a candidate in rounds
140/141 and deliberately left then). Reproduced before the fix:
a `text/plain` body `approved<ESC>[2Kdenied` canonicalized fine —
a terminal exhibit erases the line, showing "denied" under a
verified hash that binds "approved" too; `approved<BS×8>denied`
overstrikes the first word; NUL, BEL, DEL and C1 controls
(including U+0085 NEL and U+009B CSI via a UTF-8/base64 body)
bound although readers strip or replace them. Either way the
exhibited body is not the bound body — the rounds 142–153 defect
in the largest field of all.

## The fix

`mail_canonical.py` `canonicalize_mail`: after charset decoding
and NFC, the body text rejects C0 controls other than tab, CR,
LF, VT and FF, plus DEL and C1 controls. Tab and VT/FF bind as
written: they are the line/page structure RFC 5322 section 3.5
`text` admits, rendering as structure rather than rewriting what
precedes them. Attachment leaves stay raw transfer-decoded bytes,
unchanged — a binary attachment is not a text exhibit. No
well-formed message changes hash and the FE3 golden vector is
untouched. `ARCHITECTURE.md` section 2.5 records the rule (that
file has no PT-BR twin).

## Verification

- Reproduced before the fix: ESC, BS, NUL, BEL and DEL bodies
  accepted. After: ESC erase-line, BS overstrike, NUL, BEL, DEL,
  U+0085, U+009B and other C0 controls reject; tab, CRLF lines,
  FF page break, VT and accented text bind as written.
- 1 new test (`test_mail_canonical.py`):
  `test_body_display_rewriting_controls_reject`.
- Full suite 291/291 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- RFC 5322 section 3.5 (body `text` grammar):
  https://www.rfc-editor.org/rfc/rfc5322
- Rounds 140–153 logs and modules, this repo.
