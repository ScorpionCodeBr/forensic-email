# Research Round 144 — 2026-12-15 — Phrase-Only Address Headers

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path; candidate recorded
in round 143). The v1.0 denominator stays complete at 100%; the
live Signet anchor remains an opportunistic post-v1.0 item and
nothing waits on the operator.

## The defect: a display name with no mailbox

Rounds 141/143 made present-but-empty and comment-only covered
headers reject. Probing reproduced the same empty claim one
layer up: `From: Alice`, `From: "Alice"`, `From: ""`,
`From: alice`, `From: "alice@example.org"`, `From: <alice>`,
`To: Alice` and `Cc: "Bob"` all canonicalized fine. But `from`
is a mailbox-list and `to`/`cc` are address-lists (RFC 5322
section 3.6): a phrase is only a display name, and without an
addr-spec there is no author/recipient claim for the hash to
bind — the "required" author was a bare name anyone could type,
which is exactly the shape the freeze exists to refuse. An
encoded-word decoding to `alice@example.org` bound the same
way: an encoded-word is phrase text (RFC 2047 section 5), so
the mailbox it displayed was not one any conforming reader
finds in the field.

## The fix

`mail_canonical.py`: for `from`/`to`/`cc`, each top-level
address in the raw value must carry a mailbox — an `@` outside
comments, quoted-strings and encoded-words — or, in `to`/`cc`
only, be a group. The per-field syntax care round 143 flagged
is handled: `undisclosed-recipients:;` is a legitimate empty
group in `To:` and still binds, a non-empty group must carry
mailboxes inside (`team: Alice;` rejects), and `from` admits
no group, so `From: undisclosed-recipients:;` rejects.
Segment splitting respects quoted-strings, angle brackets and
group `:`/`;`, so `Alice, bob@example.org` rejects on the
phrase-only first address while a group mailbox-list does not
split. The check runs on the raw value so an encoded-word
phrase cannot supply the mailbox it merely displays; an
encoded-word display name beside a real mailbox binds as
before. This is a presence check, not a full address grammar:
a malformed addr-spec containing `@` still binds as written,
so no well-formed message changes hash and the FE3 golden
vector is untouched. `ARCHITECTURE.md` section 2.5 records the
rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: phrase-only `from`/`to`/`cc` in
  the forms above all canonicalized. After: all reject,
  including the quoted-address, comment-carried-address,
  mixed-list and encoded-word forms; real mailboxes, the
  empty group in `To:`, a populated group in `Cc:` and an
  encoded-word display name beside a mailbox still bind.
- 1 new test (`test_mail_canonical.py`):
  `test_phrase_only_address_header_rejects`.
- Full suite 281/281 (1 new), demo clean (exit 0).

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
the FE4 candidate (binding preamble/epilogue and part
metadata), and the bidi/format-control candidate (round 142).
Also probed, no change this round: `Date: garbage` and
`Message-ID: abc` (no angle brackets) still bind — the same
structured-claim shape in the date/msg-id fields, recorded as
candidates rather than folded into this round. The core claim
is unchanged: legacy mail issued outside the protocol carries
nothing in its artifacts showing the server operator did not
fabricate it.

## Sources

- RFC 5322 section 3.6 (field definitions: mailbox-list,
  address-list, group) and section 3.4 (address specification):
  https://www.rfc-editor.org/rfc/rfc5322
- RFC 2047 section 5 (encoded-words in phrases):
  https://www.rfc-editor.org/rfc/rfc2047
- Rounds 133–143 logs and modules, this repo.
