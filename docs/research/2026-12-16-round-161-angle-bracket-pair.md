# Research Round 161 — 2026-12-16 — Angle Brackets Must Form One Balanced Pair

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 144/160). The v1.0
denominator stays complete at 100%; the live Signet anchor
remains an opportunistic post-v1.0 item and nothing waits on
the operator.

## The defect: brackets nobody counted

Round 160 made the `@` separate a mailbox: exactly one
separator outside comments, quoted-strings, encoded-words
and domain literals, with non-empty sides. It never looked
at the angle brackets around that mailbox. Reproduced before
the fix, all bound under the hash:

- `From: Alice <alice@example.org` — pair never closed;
- `From: Alice alice@example.org>` — pair never opened;
- `From: Alice <<alice@example.org>>` and
  `Alice ><alice@example.org>` — doubled / reversed pairs;
- `From: <> alice@example.org` and
  `alice@example.org <>` — an empty angle-addr beside a bare
  mailbox, two candidate mailboxes in one address;
- `From: Alice <alice@example.org> Mallory` — phrase text
  trailing the bracketed mailbox;
- a stray bracket in a group display name
  (`To: te<am: alice@example.org;`).

RFC 5322 section 3.4 defines angle-addr as one balanced
`<` addr-spec `>` pair; anything else leaves each reader to
decide whether the bracketed text, the bare text, or neither
is the claimed author/recipient — the exhibit-is-not-the-
bound-string defect of rounds 141–160 in bracket form. A
hash that binds a string no two readers parse as the same
mailbox proves authorship by an ambiguous party.

## The fix

`mail_canonical.py`: in `_segment_has_mailbox`, after the
round-160 separator count and on the same skeleton
(quoted-strings and domain literals already placeholders,
comments and encoded-words already removed by
`_address_segments`), any angle bracket present must be
exactly one `<` and one `>`, enclosing the `@`, with nothing
but folding whitespace after the close. A stray bracket in a
group display name rejects the same way. Brackets inside a
quoted display name (`"Alice <CEO>" <alice@example.org>`) or
a comment bind as the display text they are, a comment after
the closing bracket binds as CFWS, a domain-literal domain
still binds, and a bracket-free bare addr-spec is unchanged.
No well-formed message changes hash; the FE3 golden vector
is unchanged. `ARCHITECTURE.md` section 2.5 records the rule
(that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound. After:
  all reject, in `from`, in a `to` list element, and inside
  a `to` group (member and display name); the legitimate
  forms listed above bind as before.
- 1 new test (`test_mail_canonical.py`):
  `test_angle_brackets_must_form_one_balanced_pair`.
- Full suite 298/298 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- RFC 5322 sections 3.4 (address specification: mailbox is
  name-addr or addr-spec; angle-addr is one balanced pair),
  3.6 (originator/destination fields):
  https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 144/160 logs and module, this repo.
