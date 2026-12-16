# Round 180 — 2026-12-16: a related root is the part `start` names

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-179 built.

The `start` parameter of a `multipart/related` entity was
ignored: leaves recursed in document order and the first
`text/plain` leaf bound as the body. But RFC 2387 section
3.2 makes `start`, when given, the content-ID of the
compound object's "root" — the part a reader exhibits —
and the first part is the root only by default, when
`start` is absent. Verified by probe before the fix: a
related entity whose two parts were both `text/plain`
("denied" with `Content-ID: <first>`, then "approved"
with `Content-ID: <second>`) bound "denied" as the body
and "approved" as attachment bytes identically whether
`start` was absent, named `<first>`, or named `<second>`;
a related entity nested in a `multipart/mixed`, its
`start` naming an HTML root after a plain part, bound the
same way. Worse than the round 175/178/179 exhibit
mismatch, the selection itself is unbound: the parameter
and the parts' `Content-ID` fields are part metadata
outside the hash (round 136), so a presenter could flip
`start` from the first part to the second and change the
exhibited root under an unchanged hash — tampering the
verification cannot see.

`_leaves` now rejects any `multipart/related` entity
carrying a `start` parameter, at any nesting depth and
in any parameter-name case — even one naming the first
part, because flipping that value is exactly what the
hash cannot see. Deliberately unchanged: a related entity
without `start` binds as the freeze has always bound it
(the root is the first part by default, the order the
freeze binds), its `type` and `start-info` parameters
bind, and a `start` parameter on any other multipart —
where RFC 2387 gives it no meaning — binds as the unknown
parameter it is. No message that bound with an
unambiguous reading changes its hash; the FE3 golden
vector is unchanged.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

320/320 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 2387 section 3 (the `start` parameter, if given,
  points via a content-ID to the body part that contains
  the object root; the default root is the first body
  part) and section 3.2 (the start parameter):
  https://www.rfc-editor.org/rfc/rfc2387.txt
- Round 136, round 175, round 178 and round 179 logs,
  this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and part
metadata. Nothing waiting on the maintainer.
