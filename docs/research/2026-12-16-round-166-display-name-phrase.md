# Research Round 166 — 2026-12-16 — The Display Name Must Be a Phrase

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 144/160–165). The
v1.0 denominator stays complete at 100%; the live Signet
anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: the one part of the segment no round had read

Rounds 160–165 checked the mailbox, its `@`, its brackets,
its group delimiters, its quoting containers, its place in
the segment and the list separator — but never the display
name itself. Reproduced before the fix, all bound under
the hash:

- `Alice \ <alice@example.org>` and
  `Alice [foo] <alice@example.org>` — a name carrying the
  specials RFC 5322 section 3.2.5 keeps out of a phrase
  (a backslash is a quoted-pair only inside a quoted-string
  or comment; brackets open a domain literal);
- `. <alice@example.org>`, `... <alice@example.org>` and
  `.Alice <alice@example.org>` — a name with no word in
  it, or a dot before the first word, where obs-phrase
  (section 4.1) is a word followed by words and dots;
- a group named with a whole mailbox claim —
  `alice@example.org: bob@example.org;` — or with a
  domain literal — `[team]: bob@example.org;` — and
  `team\: bob@example.org;`, `.: bob@example.org;`.

Readers disagree whether such a name is display text, a
second mailbox claim, a domain literal or a broken field —
the exhibit-is-not-the-bound-string defect of rounds
141–165 in the display name, the part of the claim a human
reader actually reads first.

## The fix

`mail_canonical.py`: new `_is_phrase` — `1*word` /
obs-phrase (a word, then words and dots) checked on the
placeholder skeleton, where quoted-strings and
encoded-words already stand in as the words they are and
comments are already removed as CFWS. It gates the display
name before `<...>` when one is present (no name at all,
`<alice@example.org>`, still binds) and the group name
always, replacing round 161's narrower angle-bracket check
there. Plain, dotted (`J. R. R. Tolkien`), quoted and
encoded-word names bind as before; no well-formed message
changes hash and the FE3 golden vector is unchanged.
`ARCHITECTURE.md` section 2.5 records the rule (that file
has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound.
  After: all reject, in `from` and in group names in
  `to`/`cc`; plain/dotted/quoted/encoded-word phrases, a
  nameless angle-addr and a named group bind as before.
- 1 new test (`test_mail_canonical.py`):
  `test_display_name_must_be_a_phrase`.
- Full suite 303/303 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts
showing the server operator did not fabricate it.

## Sources

- RFC 5322 section 3.2.5 (phrase, word, atom, specials),
  section 3.4 (name-addr, group) and section 4.1
  (obs-phrase): https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 144/160–165 logs and module, this repo.
