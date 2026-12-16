# Research Round 164 — 2026-12-16 — The Mailbox Must Fill Its Place

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 144/160–163). The
v1.0 denominator stays complete at 100%; the live Signet
anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: a mailbox somewhere in the segment

Rounds 144/160–163 asked that a mailbox-shaped string occur
somewhere in each top-level address — a search, not a
match. Reproduced before the fix, all bound under the hash:

- `From: Alice alice@example.org` and
  `alice@example.org Mallory` — phrase text beside a bare
  addr-spec, with no angle brackets to say which text is
  the display name and which the claimed mailbox; a quoted
  (`"Alice" alice@example.org`) or encoded-word display
  name likewise (the encoded-word was removed outright
  before segmenting, hiding the phrase entirely);
- `From: Alice <alice@example.org garbage>` and
  `<garbage alice@example.org>` — junk inside the brackets
  round 161 balanced;
- `From: alice@exam_ple.org`, `alice@example.org/path`,
  `alice@example.org#x`, `al ice@example.org`,
  `alice@exam ple.org` — the search matched a prefix or a
  fragment and ignored the rest of the token.

RFC 5322 section 3.4 admits a phrase only in a name-addr,
whose angle-addr holds the addr-spec alone; a bare mailbox
is the whole address. Anything else leaves which text is
the author/recipient claim to each reader — the
exhibit-is-not-the-bound-string defect of rounds 141–163
in placement form.

## The fix

`mail_canonical.py`: `_segment_has_mailbox` now matches the
addr-spec end to end — the whole segment for a bare
mailbox, the bracketed content for a name-addr — folding
whitespace around the `@` aside. `_address_segments`
replaces each encoded-word with the placeholder `w`
instead of removing it, so phrase text beside a bare
mailbox is visible to the check (an encoded-word in a
comment is still removed with the comment). Comments
beside the mailbox bind as CFWS as before; dot placement
and other malformed-but-whole addr-specs still bind as
written, as round 160 decided. No well-formed message
changes hash; the FE3 golden vector is unchanged.
`ARCHITECTURE.md` section 2.5 records the rule (that file
has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound.
  After: all reject, in `from`, in `to`/`cc`, and inside a
  group; the mailbox alone, in brackets with a phrase, and
  beside a comment bind as before.
- 1 new test (`test_mail_canonical.py`):
  `test_mailbox_must_fill_its_place`.
- Full suite 301/301 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts
showing the server operator did not fabricate it.

## Sources

- RFC 5322 section 3.4 (address: mailbox is name-addr /
  addr-spec; angle-addr holds the addr-spec):
  https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 144/160–163 logs and module, this repo.
