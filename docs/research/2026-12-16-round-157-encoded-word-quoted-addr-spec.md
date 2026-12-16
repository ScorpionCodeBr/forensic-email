# Research Round 157 — 2026-12-16 — Encoded-Word in Quoted-String / Addr-Spec

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing round 140). The v1.0
denominator stays complete at 100%; the live Signet anchor
remains an opportunistic post-v1.0 item and nothing waits on
the operator.

## The defect: forbidden placements still decoded

RFC 2047 section 5 allows an encoded-word in an address
field only as a `word` within a `phrase` (rule 3) or within a
`comment` (rule 2): "An 'encoded-word' MUST NOT appear in any
portion of an 'addr-spec'" and "MUST NOT appear within a
'quoted-string'". Round 140 enforced separation, the
75-character grammar and the structured covered fields, but
placement inside the address fields themselves was unchecked.
Reproduced before the fix — each of these canonicalized with
the encoded-word decoded:

- `From: " =?UTF-8?Q?alice?= " <alice@example.org>`
  (quoted display name)
- `From: " =?UTF-8?Q?alice?= "@example.org` (quoted local part)
- `From: =?UTF-8?Q?alice?= @example.org` and
  `From: alice@ =?UTF-8?Q?example.org?=` (either side of `@`)
- `From: Alice < =?UTF-8?Q?alice?= @example.org >`
  (angle brackets)
- `From: alice@[ =?UTF-8?Q?127.0.0.1?= ]` (domain literal)

A conforming reader exhibits every one of those as the
literal encoded-word text (or rejects the field), so the hash
bound an author/mailbox claim no reader of the exhibit sees —
the exhibit-is-not-the-bound-string defect of rounds 140–156,
in the author claim itself, the claim the whole design exists
to bind.

## The fix

`mail_canonical.py`: for `from`/`to`/`cc`,
`_check_address_encoded_words` runs before decoding.
Comments are removed first (rule 2: an encoded-word there
still decodes), then each remaining encoded-word must sit
outside any quoted-string (quoted-pair aware), angle
brackets and domain-literal brackets, and not adjacent to
`@` modulo folding whitespace — otherwise the message
rejects, per the freeze's ambiguity-rejects rule. Phrase
encoded-words, comment encoded-words and a quoted display
name beside a phrase encoded-word bind exactly as before;
`subject` (unstructured `*text`, rule 1) is untouched. No
well-formed message changes hash and the FE3 golden vector
is unchanged. `ARCHITECTURE.md` section 2.5 records the rule
(that file has no PT-BR twin).

## Verification

- Reproduced before the fix: all six forbidden placements
  decoded. After: all reject; phrase, comment and
  quoted-name-plus-phrase forms bind as written.
- 1 new test (`test_mail_canonical.py`):
  `test_encoded_word_in_quoted_string_or_addr_spec_rejects`.
- Full suite 294/294 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- RFC 2047 section 5, use of encoded-words in message
  headers: https://datatracker.ietf.org/doc/html/rfc2047
- Round 140 log and module, this repo.
