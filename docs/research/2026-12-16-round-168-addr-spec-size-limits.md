# Research Round 168 — 2026-12-16 — A Mailbox Must Fit

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, continuing rounds 144/160–167). The
v1.0 denominator stays complete at 100%; the live Signet
anchor remains an opportunistic post-v1.0 item and nothing
waits on the operator.

## The defect: shape checked, size never

Rounds 160–167 checked the addr-spec's separator, brackets,
place, list separator, display name and dot placement, but
never its size. Reproduced before the fix, all bound under
the hash:

- a 65-octet local part, bare, in angle brackets, and in
  quoted form (`"` + 63 octets + `"`);
- a 64-octet domain label;
- a 319-octet domain (five 63-octet labels).

RFC 5321 section 4.5.3.1 caps the local-part at 64 octets
and the domain at 255; RFC 1035 section 2.3.4 caps a label
at 63. Past those limits no SMTP/DNS reader carries the
mailbox as written — readers truncate, reject, or bind as
written, and disagree on the claimed author/recipient: the
exhibit-is-not-the-bound-string defect of rounds 141–167 at
the size boundary.

## The fix

`mail_canonical.py`: the quoted-string and domain-literal
placeholders in `_segment_has_mailbox` now preserve the
replaced length, and after the addr-spec matches end to end
its sides are measured as transmitted — local part at most
64 octets (a quoted local part counting its quotes), domain
at most 255 (a domain literal counting its brackets), each
domain label at most 63. Folding whitespace around the `@`
is CFWS and not counted. Exactly-at-the-limit mailboxes
bind as before; no well-formed message changes hash and the
FE3 golden vector is unchanged. `ARCHITECTURE.md` section
2.5 records the rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound.
  After: all reject, bare, inside angle brackets and inside
  a group mailbox-list; the at-limit forms bind.
- 1 new test (`test_mail_canonical.py`):
  `test_addr_spec_size_limits`.
- Full suite 305/305 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts
showing the server operator did not fabricate it.

## Sources

- RFC 5321 section 4.5.3.1 (size limits: local-part 64
  octets, domain 255 octets):
  https://datatracker.ietf.org/doc/html/rfc5321
- RFC 1035 section 2.3.4 (label at most 63 octets):
  https://datatracker.ietf.org/doc/html/rfc1035
- Rounds 160–167 logs and module, this repo.
