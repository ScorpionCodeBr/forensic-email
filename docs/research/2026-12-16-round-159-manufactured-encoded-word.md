# Research Round 159 — 2026-12-16 — Decoding Must Not Manufacture an Encoded-Word

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 140/157/158). The
v1.0 denominator stays complete at 100%; the live Signet
anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: the bound string decodes again

Rounds 157/158 closed where an encoded-word may sit in an
address field and what it may decode to there. Neither asked
what decoding may manufacture in any covered field.
Reproduced before the fix:

- `Subject: =?UTF-8?Q?=3D=3FUTF-8=3FQ=3Fhello=3F=3D?=`
  bound the literal `=?UTF-8?Q?hello?=`.
- Re-presenting that bound string as a subject header
  canonicalized it to `hello` — a different claim, a
  different hash.

Canonicalization was not idempotent on its own output: the
exhibit shows the inner word as text, while a re-reading of
the bound string treats it as an instruction to decode. A
presenter could exhibit one subject and have the hash bind
a string whose own reading is another. The same inner word
could also be assembled across two adjacent encoded-words
(`=?UTF-8?Q?=3D?= =?UTF-8?Q?=3F...?=`) whose separating
whitespace RFC 2047 section 6.2 drops, so checking each
decoded word in isolation would miss it.

## The fix

`mail_canonical.py`: `_checked_header_text` — which already
runs on the joined decoded value of every covered header —
rejects a value still containing `=?` after decoding, per
the freeze's ambiguity-rejects rule. A raw literal `=?`
already rejected as a malformed encoded-word, so only a
manufactured one can reach the check and no well-formed
message changes hash; the FE3 golden vector is unchanged.
Ordinary decoding binds as before, `=` and `?` apart
included, and every bound value now re-presents unchanged.
`ARCHITECTURE.md` section 2.5 records the rule (that file
has no PT-BR twin).

## Verification

- Reproduced before the fix: the subject above bound
  `=?UTF-8?Q?hello?=`, and that bound string re-presented
  as a header bound `hello`. After: both the single-word
  and the assembled-across-words forms reject, as do the
  base64 form and an address phrase manufacturing one.
- 1 new test (`test_mail_canonical.py`):
  `test_decoding_must_not_manufacture_an_encoded_word`.
- Full suite 296/296 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- RFC 2047 sections 2, 5 and 6.2 (encoded-word grammar,
  placement, adjacent-word whitespace):
  https://datatracker.ietf.org/doc/html/rfc2047
- Rounds 140/157/158 logs and module, this repo.
