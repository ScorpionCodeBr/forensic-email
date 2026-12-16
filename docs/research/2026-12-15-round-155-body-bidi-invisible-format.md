# Research Round 155 — 2026-12-15 — Body Bidi and Invisible Format

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-134 acceptance path,
continuing round 154). The v1.0 denominator stays complete at
100%; the live Signet anchor remains an opportunistic
post-v1.0 item and nothing waits on the operator.

## The defect: the main exhibit could still reorder and hide text

Round 154 rejected display-rewriting controls in the body, but
the Unicode format set rounds 147–149 rejected in covered
headers still bound in the body — the main exhibit a reader
actually reads. Reproduced before the fix: a body
`pay <U+202E>txt.exe approved` canonicalized fine, exhibiting
with its tail reversed (the Trojan Source class); `approved`
followed by tag characters mirroring `DENIED` bound a whole
hidden second text no reader sees; a leading U+FEFF (BOM)
exhibited as nothing yet hashed differently from no BOM;
U+2060, interlinear annotation, deprecated format controls
and invisible math operators (`3<U+2061>1/2` exhibiting as
`31/2`) all bound inside an apparently plain body. Either way
the exhibited body is not the bound body.

## The fix

`mail_canonical.py` `canonicalize_mail`: after charset
decoding and NFC, the body text also rejects the rounds
147–149 set — bidi embeddings/overrides (U+202A–U+202E) and
isolates (U+2066–U+2069), U+FEFF/U+2060, tag characters
(U+E0001, U+E0020–U+E007F), interlinear annotation
(U+FFF9–U+FFFB), deprecated format (U+206A–U+206F) and
invisible math operators (U+2061–U+2064). The implicit bidi
algorithm renders RTL body text without explicit formatting,
so no legitimate script loses its body; directional marks,
joiners (emoji ZWJ sequences), variation selectors and the
soft hyphen bind as written. Body contents rounds 150–153
deliberately left still bind — private-use quotation, Unicode
line/paragraph separators, hieroglyph/shorthand/musical
notation format — because a body may quote or be such
notation, which a header claim may not. Attachment leaves
stay raw bytes. No well-formed message changes hash and the
FE3 golden vector is untouched. `ARCHITECTURE.md` section 2.5
records the rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: RLO, tag-hidden text, BOM,
  word joiner, invisible plus, annotation and deprecated
  format bodies accepted. After: all reject; Hebrew implicit
  RTL, directional marks, emoji ZWJ sequence, variation
  selector, soft hyphen, private-use quotation, U+2028 line
  separator and accented text bind as written.
- 1 new test (`test_mail_canonical.py`):
  `test_body_bidi_and_invisible_format_reject`.
- Full suite 292/292 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- Trojan Source (bidi control reordering):
  https://trojansource.codes/
- Rounds 147–154 logs and modules, this repo.
