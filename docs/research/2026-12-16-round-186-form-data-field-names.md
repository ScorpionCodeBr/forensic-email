# Round 186 — 2026-12-16: a form binds no field names

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-185 built, and the candidate
round 185 noted.

A `multipart/form-data` nested beside a plain body bound
its field values as attachment bytes, in order. But the
labels that say which field each value fills are outside
the hash. RFC 7578 section 4.2 requires each part to carry
a `Content-Disposition: form-data` header with a `name`
parameter identifying the field; section 4.3 adds
`filename` for file fields; section 4.6 even reserves the
field name `_charset_` to declare the charset the other
values are read in, so one unbound name can re-read every
value. Verified by probe before the fix: the same nested
form bound the identical `(body, headers, attachments)`
triple with the values `100` and `999999` named
`approved`/`rejected` and with the names swapped — which
field each value fills inverted, hash unchanged — and
flipping a file part's `filename` from `approved.txt` to
`rejected.txt` re-labelled the upload the same way. At top
level the entity already rejected for want of a body, its
`form-data` dispositions reading as attachment under round
175, but nesting beside a plain part slipped it past that
guard: the round 183/185 defect (role labels a reader acts
on, unbound) arriving through form fields.

`_leaves` now rejects any `multipart/form-data` entity, at
any nesting depth, in any type case, attachment-marked or
not. Deliberately unchanged: a `name` parameter on any
other multipart, where RFC 7578 gives it no meaning, binds
as the unknown parameter it is. No message that bound with
an unambiguous reading changes its hash; the FE3 golden
vector is unchanged.

Honest cost, recorded rather than hidden: form submissions
forwarded as mail have no FE3 canonical form after this
round, joining HTML-only and clear-signed mail as a
recorded limit. Binding the field metadata instead would
change hash inputs, which belongs to a future freeze under
a new tag (the FE4 candidate already noted for
preamble/epilogue, part metadata and security metadata),
never a silent FE3 edit. Rejecting is the freeze's standing
answer to a reading it cannot bind unambiguously:
ambiguity rejects; it does not get normalized away.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

326/326 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 7578 sections 4.2, 4.3, 4.6 (`multipart/form-data`:
  each part carries a `form-data` disposition with a
  required `name` parameter identifying the field;
  `filename` for file fields; the reserved `_charset_`
  field name declaring the charset of the other values):
  https://datatracker.ietf.org/doc/html/rfc7578
- Round 175, round 183 and round 185 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only, clear-signed and form-submission mail have no
frozen canonical form; independent review; FE4 candidate
for binding preamble/epilogue, part metadata, security
metadata and field metadata. Next hardening candidate:
`message/news` / `message/global` header semantics inside
an attachment leaf, or remaining registered multipart
subtypes (`multipart/voice-message`, `multipart/fax`).
Nothing waiting on the maintainer.
