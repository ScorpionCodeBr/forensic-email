# Research Round 140 — 2026-12-15 — Encoded-Word Placement Grammar

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path's claim that one
presented message hashes one way). The v1.0 denominator stays
complete at 100%; the live Signet anchor remains an opportunistic
post-v1.0 item and nothing waits on the operator.

## The defect: decoded where no reader decodes

Probing the FE3 canonicalizer reproduced a two-readings defect.
`_decode_header_value` decoded RFC 2047 encoded-words wherever
they appeared in a covered header:

- `Date: =?UTF-8?Q?Mon=2C_15_Dec_2026?=` canonicalized to the
  decoded date, and likewise `Message-ID:` / `References:`.
  RFC 2047 section 5 lists the only locations an encoded-word
  may appear — `*text` fields (Subject), comments, and a word
  within a phrase (address display names) — and forbids one in
  a structured field body except within a comment or phrase.
  Date/Message-ID/In-Reply-To/References carry neither in the
  freeze, so every conforming reader shows the literal
  encoded-word (or an invalid field) while this extractor hashed
  the decoded value: the exhibit a human reads is not the value
  under the hash.
- `Subject: x=?UTF-8?Q?y?=z` decoded to `xyz`. Section 5 rules
  (1)/(3) require linear-whitespace separation from adjacent
  text, and section 6.1 readers only examine a sequence for
  encoded-word recognition at the start of the field body or
  immediately after whitespace — glued, the whole token is
  ordinary text to them.
- A 100-character encoded-word decoded although section 2 caps
  one at 75 characters including delimiters (section 6.1 readers
  examine sequences of up to 75), and `=?UTF-8?Q??=` decoded to
  empty although encoded-text is `1*` printable.

Also probed, no change this round: empty `From:`/`Date:` values
are accepted as present-but-empty (binds the empty string; a
candidate for a later round, recorded here), and control bytes
in a 7bit body pass into the body text (bound as-is, one
reading).

## The fix

`mail_canonical.py` treats placement as grammar:

- An encoded-word in `date`, `message-id`, `in-reply-to` or
  `references` rejects. Subject and the address fields
  (`from`/`to`/`cc`, whose phrases are a frozen location) still
  decode.
- An encoded-word must be separated from adjacent text by
  space/tab (start/end of value count as separated), be at most
  75 characters, and carry non-empty encoded-text.
- Stricter than RFC 2047 in one recorded place: an encoded-word
  inside a comment glued to the parentheses rejects under the
  separation rule, although section 5 rule (2) would allow it.
  The freeze rejects ambiguity rather than growing a comment
  parser; whitespace-separated comment forms still decode.

No well-formed message changes hash; the FE3 golden vector is
untouched. `ARCHITECTURE.md` section 2.5 records the rule (that
file has no PT-BR twin).

## Verification

- Reproduced before the fix: encoded-word Date/Message-ID,
  glued Subject, 100-character and empty encoded-words all
  canonicalized to decoded values. After: all reject; Subject
  and address-phrase forms still decode.
- 1 new test (`test_mail_canonical.py`):
  `test_encoded_word_placement_grammar`.
- Full suite 277/277 (1 new), demo clean.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
the FE4 candidate (binding preamble/epilogue and part
metadata), and now the present-but-empty required-header
question above. The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- RFC 2047 section 2 (75-character cap, encoded-text grammar),
  section 5 (only locations; whitespace separation; structured
  field prohibition), section 6.1 (recognition after
  whitespace): https://www.rfc-editor.org/rfc/rfc2047
- Rounds 133–139 logs and modules, this repo.
