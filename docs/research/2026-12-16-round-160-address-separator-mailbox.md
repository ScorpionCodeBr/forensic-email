# Research Round 160 — 2026-12-16 — The Address Separator Must Separate a Mailbox

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 141/143/144/146).
The v1.0 denominator stays complete at 100%; the live Signet
anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: an `@` with nothing on one side

Round 144 made an address field carry a mailbox by requiring
an `@` outside comments, quoted-strings and encoded-words in
each top-level address. It never asked what stands on either
side of that separator. Reproduced before the fix, all bound
under the hash:

- `From: @` — neither local part nor domain;
- `From: alice@` and `From: @example.org` — one side empty;
- `From: Alice <@>` — a display name around an empty
  addr-spec;
- `From: alice@@example.org` and
  `alice@example.org@evil.example` — two separators, leaving
  each reader to choose which one divides local part from
  domain, hence which mailbox the exhibit claims.

That is the empty author/recipient claim of rounds
141/143/144 with the separator left in, and round 146
already rejects the same empty-sided forms in msg-ids
(`<a@>`, `<@b>`). A forensic exhibit whose author field
carries no mailbox proves authorship by nobody in
particular, however well the hash binds the string.

## The fix

`mail_canonical.py`: `_segment_has_mailbox` now requires,
per top-level address (group members included), exactly one
`@` outside comments, quoted-strings, encoded-words and
domain literals, with a non-empty local side (at least one
atom character) and a non-empty domain side (at least one
letter/digit, or a domain literal). Quoted-strings and
domain literals are replaced by placeholders before the
check, so a quoted local part (`"a@b"@example.org`, whose
inner `@` separates nothing) and a domain-literal domain
(`alice@[127.0.0.1]`) still bind, as do folding whitespace
around the separator, an encoded-word display name beside a
real mailbox, and the legitimate empty group in `to`/`cc`.
This stays a presence check, not a full address grammar: a
malformed-but-non-empty addr-spec binds as written, exactly
as round 144 recorded. One deliberate narrowing: an obsolete
route address (`<@relay.example:alice@example.org>`, two
separators) now rejects as outside the freeze rather than
being read as route-plus-mailbox by one reader and as a
single odd mailbox by another — ambiguity rejects, per the
freeze's standing rule. No well-formed message changes hash;
the FE3 golden vector is unchanged. `ARCHITECTURE.md`
section 2.5 records the rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound. After:
  all reject, in `from`, in a `to` list element, and inside
  a `to` group; the legitimate forms listed above bind as
  before.
- 1 new test (`test_mail_canonical.py`):
  `test_address_separator_must_separate_a_mailbox`.
- Full suite 297/297 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- RFC 5322 sections 3.4 (address specification: addr-spec is
  local-part, `@`, domain), 3.6 (originator/destination
  fields), 3.6.4 (msg-id, the round-146 parallel):
  https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 141/143/144/146 logs and module, this repo.
