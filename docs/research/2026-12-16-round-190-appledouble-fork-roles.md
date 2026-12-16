# Round 190 — 2026-12-16: a two-fork file binds no fork roles

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-189 built.

A `multipart/appledouble` nested beside a plain body bound
its two parts as attachment bytes in order — at top level a
`text/plain` data fork even bound as the body. But which
part is the header carrying the resource fork and which is
the data fork is said by each part's own type, and part
types are unbound metadata. RFC 1740 section 4 divides the
file into exactly those two parts — a header including the
resource fork and desktop information, and a data fork —
allows only two sub-parts, sends the header as
`application/applefile` and the data fork as whatever best
describes it; section 2b gives the entity an optional
`name` parameter. Verified by probe before the fix: the
same message bound the identical
`(body, headers, attachments)` triple with the first part
labelled `application/applefile` and the second
`application/octet-stream`, and with the labels swapped —
the resource header re-labelled as the file's data and the
data as its header under an unchanged hash — and flipping
the entity's `name` parameter re-named the reassembled
file the same way. This is the round 185/187 role-label
defect arriving through fork roles instead of security
protocols or voice roles.

`_leaves` now rejects any `multipart/appledouble` entity,
at any nesting depth, in any type case, attachment-marked
or not. Deliberately unchanged: an
`application/applefile` leaf in a `mixed`, whose content
is the presented bytes, binds as attachment bytes as
before. No message that bound with an unambiguous reading
changes its hash; the FE3 golden vector is unchanged.

Honest cost, recorded rather than hidden: a two-fork file
sent as mail has no FE3 canonical form after this round,
joining HTML-only, clear-signed, form-submission,
voice-message, multilingual and byte-range mail as a
recorded limit. Binding the fork metadata instead would
change hash inputs, which belongs to a future freeze under
a new tag (the FE4 candidate already noted for
preamble/epilogue, part metadata, security metadata, field
metadata, voice role metadata, language metadata and range
metadata), never a silent FE3 edit. Rejecting is the
freeze's standing answer to a reading it cannot bind
unambiguously: ambiguity rejects; it does not get
normalized away.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

330/330 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 1740 sections 2b and 4 (`multipart/appledouble`:
  only two sub-parts, the header including the resource
  fork sent as `application/applefile`, the data fork as
  whatever best describes it, optional `name` parameter):
  https://datatracker.ietf.org/doc/html/rfc1740
- Round 185, round 187 and round 189 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only, clear-signed, form-submission, voice-message,
multilingual, byte-range and two-fork mail have no frozen
canonical form; independent review; FE4 candidate for
binding preamble/epilogue, part metadata, security
metadata, field metadata, voice role metadata, language
metadata, range metadata and fork metadata. Next
hardening candidates: `multipart/x-mixed-replace`
replacement-stream semantics and `multipart/header-set`
inside an attachment leaf. Nothing waiting on the
maintainer.
