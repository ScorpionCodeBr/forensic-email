# Round 181 — 2026-12-16: an external body is a reference, not data

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-180 built.

A `message/external-body` leaf bound as attachment bytes
over its encapsulated headers, like any other leaf. But
that subtype carries no data: RFC 2046 section 5.2.3
defines it as body data "not included, but merely
referenced", the Content-Type parameters describing the
access mechanism — `access-type` (ftp, anon-ftp, tftp,
local-file, mail-server), `name`, `site`, `server`, and,
under RFC 2017, `access-type=URL` with a `URL` parameter
naming the object to retrieve. Verified by probe before
the fix: a `multipart/mixed` carrying a `text/plain`
"denied" part and an external-body part bound body
"denied" with the encapsulated headers as attachment
bytes, identically — same hash — whether the `URL`
parameter named `https://server-x.example/denied.txt` or
`https://server-y.example/approved.txt`; the anon-ftp,
local-file and mail-server forms bound the same way.
Worse than the round 180 root flip, where the exhibited
part was at least among the bound leaves: here the
parameters are unbound part metadata (round 136), so
flipping them changes what a retrieving reader exhibits
under an unchanged hash, and the exhibited data is not
in the presented bytes at all — nothing in the bundle
binds it, and it stays mutable at a fixed address even
if the address were bound.

`_leaves` now rejects any `message/external-body`
entity, at any nesting depth and in any type case,
attachment-marked or not — user action retrieves the
same unbound data. The freeze binds presented bytes; a
reference whose target lies outside them has no frozen
form, like HTML-only mail and flowed text.
Deliberately unchanged: self-contained `message/*`
leaves (`message/rfc822`, `message/global`,
`message/delivery-status`) bind as attachment bytes as
before — their content is the presented bytes, so
flipping anything inside them, an external-body
reference included, moves the hash — and an
`access-type` parameter on any other type, where
RFC 2046 gives it no meaning, binds as the unknown
parameter it is. No message that bound with an
unambiguous reading changes its hash; the FE3 golden
vector is unchanged.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

321/321 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 2046 section 5.2.3 (the external-body subtype; the
  actual body data are not included, but merely
  referenced; the parameters describe a mechanism for
  accessing the external data; access-types ftp,
  anon-ftp, tftp, local-file, mail-server):
  https://www.rfc-editor.org/rfc/rfc2046.txt
- RFC 2017 section 3 (the URL access-type; a `URL`
  parameter stores the URL string; the phantom body is
  not used):
  https://www.rfc-editor.org/rfc/rfc2017.txt
- Round 136 and round 180 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and
part metadata. Nothing waiting on the maintainer.
