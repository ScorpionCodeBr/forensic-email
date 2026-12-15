# Research Round 142 — 2026-12-15 — Controls Smuggled Through Encoded-Words

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path). The v1.0 denominator
stays complete at 100%; the live Signet anchor remains an
opportunistic post-v1.0 item and nothing waits on the operator.

## The defect: the control check only saw the raw bytes

`_decode_header_value` rejects control characters in the raw
covered value, but never re-checked the text after RFC 2047
decoding. Probing reproduced it: a `Subject:` encoded-word
decoding to `hi\0there`, `hi<ESC>[31mred`, `hi<DEL>`, a vertical
tab, or even `hi\r\nFrom: mallory@example.org` canonicalized
fine, binding those controls under the hash (B and Q forms alike;
a single-byte charset also yields C1 controls, e.g. iso-8859-1
0x85 = U+0085 NEL). No conforming reader displays such a value as
written — readers strip, replace or reject the controls — so the
exhibit a human reads and the value the hash binds are two
different readings of the same presented bytes. A decoded CRLF is
worse: re-serializing the verified headers prints a forged extra
header line under the ok verdict. RFC 5322 section 2.2 limits a
header field body to printable ASCII plus folding whitespace;
RFC 2047 encoded-words exist to carry non-ASCII *text*, not to
smuggle the controls the raw grammar forbids.

Also probed, no change this round: a comment-only `From:
(nobody)` still binds its literal non-empty text (candidate
recorded in round 141), and Unicode bidi/format controls
(U+202A–U+202E, U+2066–U+2069) decoded from an encoded-word
still pass — display-spoofing surface, recorded as a candidate
for a future round rather than silently widening this one.

## The fix

`mail_canonical.py`: both return paths of `_decode_header_value`
now pass through `_checked_header_text`, which rejects any C0
control except tab, DEL, and the C1 range U+0080–U+009F in the
decoded covered value, then NFC-normalizes as before. A decoded
tab remains legitimate folding whitespace. No well-formed message
changes hash; the FE3 golden vector is untouched.
`ARCHITECTURE.md` section 2.5 records the rule (that file has no
PT-BR twin).

## Verification

- Reproduced before the fix: B- and Q-encoded NUL, ESC, DEL, VT
  and CRLF subjects all canonicalized with the controls bound.
  After: all reject, including the C1 and address-phrase forms;
  a decoded tab still binds.
- 1 new test (`test_mail_canonical.py`):
  `test_encoded_word_decoding_to_controls_rejects`.
- Full suite 279/279 (1 new), demo clean (exit 0).

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
the FE4 candidate (binding preamble/epilogue and part
metadata), the comment-only covered-field candidate (round
141), and now the bidi/format-control candidate above. The core
claim is unchanged: legacy mail issued outside the protocol
carries nothing in its artifacts showing the server operator did
not fabricate it.

## Sources

- RFC 5322 section 2.2 (header field bodies: printable ASCII and
  folding whitespace): https://www.rfc-editor.org/rfc/rfc5322
- RFC 2047 (encoded-words carry non-ASCII text in headers):
  https://www.rfc-editor.org/rfc/rfc2047
- Rounds 133–141 logs and modules, this repo.
