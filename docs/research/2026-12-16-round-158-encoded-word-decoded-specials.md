# Research Round 158 — 2026-12-16 — Encoded-Word Decoding to Address Specials

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 140/157). The v1.0
denominator stays complete at 100%; the live Signet anchor
remains an opportunistic post-v1.0 item and nothing waits on
the operator.

## The defect: decoded text re-read as address structure

Round 157 enforced where an encoded-word may sit in an
address field (phrase/comment only, RFC 2047 section 5), but
not what it may decode to. Reproduced before the fix — each
of these canonicalized, binding the decoded string:

- `From: =?UTF-8?Q?Alice_=3Cceo=40example.org=3E?= <mallory@example.net>`
  bound `Alice <ceo@example.org> <mallory@example.net>`
- `From: =?UTF-8?Q?Alice=2C_ceo=40example.org?= <mallory@example.net>`
  bound `Alice, ceo@example.org <mallory@example.net>`

The exhibit shows a display name; the bound string re-reads
as a mailbox claim for `ceo@example.org`, a second address
(a comma), a group (`:`/`;`), a quoted-string (`"`), or a
broken comment (`(`/`)` inside a comment encoded-word). Raw
phrase atoms cannot carry RFC 5322 specials and a
quoted-string keeps them quoted; a decoded encoded-word
loses that protection, so the hash bound an author claim
different from the one exhibited — the
exhibit-is-not-the-bound-string defect of rounds 140–157,
again in the author claim itself.

## The fix

`mail_canonical.py`: an encoded-word in `from`/`to`/`cc`
decoding to any RFC 5322 special (`()<>[]:;@\,"`) rejects,
per the freeze's ambiguity-rejects rule. The dot still binds
(obs-phrase admits it: `J. R. R. Tolkien`), ordinary decoded
names bind as before, and `subject` (unstructured `*text`)
may still decode to specials. A display name that genuinely
contains a comma must arrive quoted in the raw field, where
the quotes survive into the bound string. No well-formed
message changes hash and the FE3 golden vector is unchanged.
`ARCHITECTURE.md` section 2.5 records the rule (that file has
no PT-BR twin).

## Verification

- Reproduced before the fix: both forms above bound the
  re-readable string. After: they reject, as do the
  group/quote/comment forms; dotted and ordinary names and
  a specials-bearing subject bind as written.
- 1 new test (`test_mail_canonical.py`):
  `test_encoded_word_decoding_to_address_specials_rejects`.
- Full suite 295/295 (1 new), demo exit 0.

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
- RFC 5322 section 3.2.3 (specials) and section 4.1
  (obs-phrase): https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 140/157 logs and module, this repo.
