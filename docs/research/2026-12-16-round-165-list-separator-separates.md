# Research Round 165 — 2026-12-16 — The List Separator Must Separate Addresses

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 144/160–164). The
v1.0 denominator stays complete at 100%; the live Signet
anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: a list slot holding no address

Rounds 160–164 checked the mailbox, its `@`, its brackets,
its group delimiters, its quoting containers and its place
in the segment — but an empty list element still bound.
Reproduced before the fix, all bound under the hash:

- `To: bob@example.org,,carol@example.org`, and the same
  inside a group (`team: bob@example.org,,carol@example.org;`);
- a leading comma (`,bob@example.org`) and a trailing one
  (`bob@example.org,`);
- a comment-only element — `(nobody), alice@example.org` in
  `from`, `alice@example.org, (nobody)` — comments being
  CFWS, removed before segmenting, leaving an empty segment
  that the check explicitly waved through.

That is the obsolete `obs-addr-list` form (RFC 5322
section 4.5.3), which admits empty elements. The freeze
already rejects the obsolete route address (round 160) as
outside its grammar; here readers that silently drop the
empty element and readers that reject the field disagree on
the author/recipient list the exhibit claims — the
exhibit-is-not-the-bound-string defect of rounds 141–164 in
list form. A comma claims another address follows or
preceded; if none does, the bound string asserts a list
slot no reader can fill.

## The fix

`mail_canonical.py`: an empty segment in
`_segment_has_mailbox` now returns `False` instead of
`True`, so every comma-separated element of `from`, `to`
and `cc` — a group's mailbox-list included, through the
same recursion — must carry an address. The empty group
(`undisclosed-recipients:;`) is not an empty list element
and still binds, as does a comment inside it (removed as
CFWS before the inner list is read, so the group is simply
empty). No well-formed message changes hash; the FE3 golden
vector is unchanged. `ARCHITECTURE.md` section 2.5 records
the rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound.
  After: all reject, in `from`, in `to`/`cc`, and inside a
  group; a plain list and the empty group bind as before.
- 1 new test (`test_mail_canonical.py`):
  `test_list_separator_must_separate_addresses`.
- Full suite 302/302 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts
showing the server operator did not fabricate it.

## Sources

- RFC 5322 section 3.4 (address-list / mailbox-list) and
  section 4.5.3 (obs-addr-list, the obsolete empty-element
  form): https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 144/160–164 logs and module, this repo.
