# Research Round 163 — 2026-12-16 — Quoting Containers Must Terminate

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 144/160–162). The
v1.0 denominator stays complete at 100%; the live Signet
anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: containers nobody closed

Rounds 144/160–162 read the mailbox through placeholders
for quoted-strings, comments and domain literals, but
never asked whether those containers terminate. Reproduced
before the fix, all bound under the hash:

- `From: "Alice <alice@example.org>` — quote never closed:
  the mailbox is display text to one reader, the author
  claim to another (and `al"ice@example.org` likewise);
- `From: alice@example.org (the author` and the nested
  `(a (b) c` — comment never closed;
- `From: alice@example.org author)` and
  `alice@127.0.0.1]` — stray closers closing nothing;
- `From: alice@[]` and `alice@[ ]` — the empty domain
  side of round 160 wearing brackets; the placeholder
  counted as a domain although no dtext stood inside.
  (Unterminated/nested literals already rejected, by
  accident of the placeholder regex rather than by rule.)

RFC 5322 sections 3.2.1, 3.2.4 and 3.4.1 define comment,
quoted-string and domain-literal as closed constructs, the
literal holding at least one dtext. An unterminated
container leaves where phrase text ends and the mailbox
begins to each reader — the exhibit-is-not-the-bound-string
defect of rounds 141–162 in container form.

## The fix

`mail_canonical.py`: new `_check_address_containers`, run
by `_check_address_field` on the raw value with
encoded-words removed first (phrase/comment text, round
157, as in `_address_segments`). One pass tracks
quoted-string, comment nesting and domain literal,
quoted-pair aware: a container left open at end of field,
a stray `)`/`]` closer, a nested `[`, or a literal with
no dtext rejects. Delimiters inside another container are
its content — a quote or bracket in a comment, parens or
brackets in a quoted display name, either in a domain
literal — and bind as before, as do an escaped quote, a
nested comment, IPv6 literals and an escaped `]` literal.
`subject` (`*text`, where a quote is ordinary text) is
untouched. No well-formed message changes hash; the FE3
golden vector is unchanged. `ARCHITECTURE.md` section 2.5
records the rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound.
  After: all reject, in `from`, in `to`/`cc`, and inside a
  group; the legitimate forms listed above bind as before.
- 1 new test (`test_mail_canonical.py`):
  `test_quoting_containers_must_terminate`.
- Full suite 300/300 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts
showing the server operator did not fabricate it.

## Sources

- RFC 5322 sections 3.2.1 (quoted-string), 3.2.4
  (comments), 3.4.1 (addr-spec: domain-literal is `[`
  `*([FWS] dtext) [FWS]` `]`):
  https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 144/157/160–162 logs and module, this repo.
