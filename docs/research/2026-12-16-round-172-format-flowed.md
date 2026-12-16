# Research Round 172 — 2026-12-16 — Flowed Text Is Not Fixed Text

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path). The v1.0 denominator stays complete
at 100%; the live Signet anchor remains an opportunistic
post-v1.0 item and nothing waits on the operator.

## The defect: a parameter that re-reads the body, ignored

`Content-Type: text/plain; format=flowed` (RFC 3676) was
parsed and then ignored: the leaf bound exactly as the same
bytes labelled `format=fixed`. Reproduced before the fix:
`approved \r\nand paid` under no parameter, `format=fixed`,
`format=flowed` and `format=flowed; delsp=yes` all
canonicalized to the identical two-line body. But a flowed
reader does not exhibit two lines: a trailing space before
the CRLF is a soft line break it joins (section 4.1),
space-stuffing is removed (section 4.4), and with
`delsp=yes` the space before the break is deleted. The
exhibit reads "approved and paid" as one paragraph while
the hash binds the fixed two-line reading — the
exhibit-is-not-the-bound-string defect in the main exhibit,
carried by a parameter no round had read. The trailing
space that carries the whole mechanism is precisely what
the frozen canonical body strips per line, so the bound
form cannot even record that the break was soft.

## The fix

`mail_canonical.py`: a `text/plain` leaf whose `format`
parameter is `flowed` (any case, quoted or not) rejects
with `ValueError`, whether it is the body leaf or a later
attachment leaf — either is exhibited as text. The freeze
defines no unflowing, so, like HTML-only mail, a form it
does not define rejects rather than binding the other
reading. `format=fixed` and no parameter bind as before,
and an unrecognized format value binds as fixed, which is
exactly what RFC 3676 section 4 tells a reader to assume
for it — the deterministic reading every conforming reader
shares, so no ambiguity is admitted there. `delsp` without
flowed binds as before (section 4: ignored on reception
outside flowed text). `ARCHITECTURE.md` section 2.5 records
the rule (that file has no PT-BR twin). No well-formed
fixed message changes hash; the FE3 golden vector is
unchanged.

## Verification

- Reproduced before the fix: flowed and fixed forms of the
  same bytes canonicalized identically. After: flowed
  (bare, quoted, upper-case, with `delsp=yes`, and as a
  second multipart leaf) rejects; absent, `fixed` and
  unrecognized values bind identically.
- 1 new test (`test_mail_canonical.py`):
  `test_flowed_text_plain_rejects`.
- Full suite and demo: see the commit message.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain
anchor (Signet/mainnet, opportunistic, no faucet click
gating anything), HTML-only mail form, flowed text now
joining it as a rejected form a future freeze could define
unflowing for under a new tag, independent security
review, and the FE4 candidate (binding preamble/epilogue
and part metadata). The core claim is unchanged: legacy
mail issued outside the protocol carries nothing in its
artifacts showing the server operator did not fabricate
it.

## Sources

- RFC 3676 sections 4, 4.1, 4.4 (format/delsp parameters,
  interpreting flowed text, space-stuffing):
  https://datatracker.ietf.org/doc/html/rfc3676
- Rounds 133/134, 170, 171 logs and module, this repo.
