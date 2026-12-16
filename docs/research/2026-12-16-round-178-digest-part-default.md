# Round 178 — 2026-12-16: a digest part defaults to message/rfc822

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-176 built.

Every entity without a `Content-Type` defaulted to
`text/plain`, wherever it sat. That is the general MIME
default, but not the only one: RFC 2046 section 5.1.5
changes the default Content-Type of a `multipart/digest`
part from `text/plain` to `message/rfc822` — a headerless
digest part is an encapsulated message, not plain text.
Verified by probe before the fix: a digest whose first
part was headerless (an inner message) and whose second
part was explicitly `text/plain` bound the inner message
as the body and demoted the explicit plain part to
attachment bytes; a digest with only a headerless part
bound that message as the body; and a base64 label on the
headerless part decoded, although RFC 2045 section 6.4
allows a `message/*` entity only identity transfer
encodings — the check never saw the type it governs. A
reader honouring the digest default exhibits the
encapsulated message and takes the explicit plain part
as the body, so the exhibit and the bound triple
disagreed about which text is the body, the round 175
defect arriving through the default instead of a
disposition.

`_leaves` now takes the default type for the entity from
its parent: `message/rfc822` for a direct part of a
`multipart/digest`, `text/plain` everywhere else. A
headerless digest part therefore binds as attachment
bytes exactly like an explicit `message/rfc822` leaf, a
digest with no explicit `text/plain` part rejects for
want of a body, and a non-identity encoding on it
rejects under section 6.4. Deliberately unchanged: the
headerless default at the top level, in
`multipart/mixed`, and in a `mixed` nested inside a
digest (only direct digest parts change default), and an
explicitly typed part anywhere. No message that bound
with an unambiguous reading changes its hash; the FE3
golden vector is unchanged.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

318/318 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 2046 section 5.1.5 (the digest subtype; "the default
  Content-Type value for a body part is changed from
  "text/plain" to "message/rfc822""):
  https://www.rfc-editor.org/rfc/rfc2046.txt
- RFC 2045 section 6.4 (identity transfer encodings only
  for multipart and message entities), section 5.2 (the
  general text/plain default):
  http://www.ietf.org/rfc/rfc2045.txt
- Round 175 and round 136 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and part
metadata. Nothing waiting on the maintainer.
