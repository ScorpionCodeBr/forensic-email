# Research Round 167 — 2026-12-16 — The Dots Must Join Atoms

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 144/160–166). The
v1.0 denominator stays complete at 100%; the live Signet
anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: dot placement bound as written

Rounds 160/164 deliberately left a malformed-but-whole
addr-spec binding as written, dot placement included.
Reproduced before the fix, all bound under the hash:

- `.alice@example.org`, `alice.@example.org`,
  `alice..bob@example.org`, `"a"..b@example.org` — an
  empty atom on one side of a local-part dot;
- `alice@example..org`, `alice@example.org.` — an empty
  domain label;
- `alice@example-.org`, `alice@example.org-` — a domain
  label ending in a hyphen.

Round 146 already rejects the same dot placement in a
msg-id (`<a..b@example.org>`, `<a@example..org>`), whose
id-left/id-right are the same dot-atom: the freeze read
one identifier strictly and the author claim loosely. An
empty label is not a mailbox any reader resolves; readers
that reject the field and readers that bind it as written
disagree on the claimed author/recipient — the
exhibit-is-not-the-bound-string defect of rounds 141–166
inside the addr-spec itself.

## The fix

`mail_canonical.py`: the addr-spec match in
`_segment_has_mailbox` is now dot-joined non-empty atoms
on the local side (RFC 5322 sections 3.2.3/3.4.1:
dot-atom / obs-local-part, the quoted-string placeholder
standing as a word) and dot-joined labels on the domain
side, each label starting and ending in a letter/digit
(RFC 5321 section 4.1.2 sub-domain: Let-dig [Ldh-str]),
or the domain-literal placeholder as before. Dotted and
plus-tagged local parts, quoted local parts, hyphenated,
single-label and domain-literal domains bind as before;
no well-formed message changes hash and the FE3 golden
vector is unchanged. `ARCHITECTURE.md` section 2.5
records the rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound.
  After: all reject, bare, inside angle brackets and
  inside a group mailbox-list; the well-formed forms
  above bind as before.
- 1 new test (`test_mail_canonical.py`):
  `test_addr_spec_dots_join_atoms`.
- Full suite 304/304 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts
showing the server operator did not fabricate it.

## Sources

- RFC 5322 sections 3.2.3 (atom, dot-atom), 3.4.1
  (addr-spec, local-part, domain) and 4.4 (obs-local-part,
  obs-domain):
  https://datatracker.ietf.org/doc/html/rfc5322
- RFC 5321 section 4.1.2 (Mailbox, sub-domain):
  https://datatracker.ietf.org/doc/html/rfc5321
- Rounds 146/160/164/166 logs and module, this repo.
