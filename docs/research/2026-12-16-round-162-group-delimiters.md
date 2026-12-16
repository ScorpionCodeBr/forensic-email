# Research Round 162 — 2026-12-16 — Group Delimiters Must Form One Group

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 144/160/161). The
v1.0 denominator stays complete at 100%; the live Signet
anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: delimiters nobody counted

Rounds 144/160/161 made an address field carry a mailbox,
made the `@` separate it, and made its angle brackets form
one balanced pair. None looked at the group punctuation.
Reproduced before the fix, all bound under the hash:

- `From: team: alice@example.org;` — a group in the one
  address field that admits none (RFC 5322 section 3.6:
  `from` is a mailbox-list, `to`/`cc` are address-lists);
- `To: team: alice@example.org` — group never terminated;
- `To: team: alice@example.org;;` — doubled terminator,
  silently eaten by `rstrip(";")`;
- `To: team:: alice@example.org;` and a nested
  `outer: inner: alice@example.org;;`;
- `To: : alice@example.org;` — group with no display name;
- `From: alice@example.org;`, `Alice: alice@example.org`,
  `; alice@example.org` — stray delimiters beside a bare
  mailbox.

RFC 5322 section 3.4 defines group as display-name `:`
[mailbox-list] `;` and gives `:`/`;` no other role in an
address field. Each form above leaves readers to decide
whether the bound string claims a group, a mailbox, or
neither — the exhibit-is-not-the-bound-string defect of
rounds 141–161 in delimiter form. A hash that binds a
string no two readers parse as the same recipient set
proves delivery to an ambiguous party.

A sibling defect fell out of the same scan: splitting a
recipient list treated the colon inside a domain literal
as a group opener, so `To: alice@[IPv6:::1],
bob@example.org` never split at the comma and rejected a
legitimate two-recipient list.

## The fix

`mail_canonical.py`: in `_segment_has_mailbox`, structural
delimiters — `:`/`;` outside quoted-strings and domain
literals, comments and encoded-words already removed by
`_address_segments` — must be either exactly the one
`:` ... `;` pair of a group in `to`/`cc` (non-empty
display name first, terminator last, members checked
recursively as before) or absent entirely. The group parse
is now position-based, so a quoted display name carrying a
delimiter (`"team: x": alice@example.org;`) parses at its
real colon instead of the quoted one. `_address_segments`
likewise tracks domain literals, so their colons open no
group and their commas separate nothing. Delimiters inside
a quoted display name, a comment or a domain literal bind
as the text they are; the empty group
(`undisclosed-recipients:;`) is unchanged. No well-formed
message changes hash; the FE3 golden vector is unchanged.
`ARCHITECTURE.md` section 2.5 records the rule (that file
has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound (and
  the IPv6-literal recipient list wrongly rejected).
  After: all reject, in `from`, in `to`/`cc`, and nested;
  the legitimate forms listed above bind as before.
- 1 new test (`test_mail_canonical.py`):
  `test_group_delimiters_must_form_one_group`.
- Full suite 299/299 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts
showing the server operator did not fabricate it.

## Sources

- RFC 5322 sections 3.4 (address specification: group is
  display-name `:` [mailbox-list] `;`), 3.6 (originator /
  destination fields: `from` is a mailbox-list, `to`/`cc`
  address-lists): https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 144/160/161 logs and module, this repo.
