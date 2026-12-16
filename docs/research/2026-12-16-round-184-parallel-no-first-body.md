# Round 184 — 2026-12-16: a parallel entity has no first body

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-183 built, and the candidate
round 183 noted.

A `multipart/parallel` bound like a `multipart/mixed`:
the first `text/plain` part as the body, the second as
attachment bytes. But the subtype denies that reading.
RFC 2046 section 5.1.6 defines `parallel` for parts
intended to be viewed simultaneously and states that in a
parallel entity the order of body parts is not
significant; a common presentation displays all of the
parts simultaneously. Verified by probe before the fix: a
parallel entity carrying `text/plain` "denied" then
"approved" bound body "denied" with attachment
`approved`, and the same two parts swapped bound body
"approved" with attachment `denied` — two hashes, two
bound bodies, for one co-equal exhibit a conforming
reader shows the same way either way. "First" is an
accident of presentation order, not a reading readers
share, so the freeze's first-plain-leaf rule has nothing
unambiguous to bind: the round 179 defect (which text is
the body is not settled by the subtype) arriving through
simultaneity instead of preference order.

`_leaves` now rejects a `multipart/parallel` entity when
more than one direct part carries a non-attachment
`text/plain` leaf, counted per direct part as in round
179, at any nesting depth and in any type case; a
headerless part (defaulting to `text/plain`) and a direct
part carrying the plain leaf nested both compete.
Deliberately unchanged: a single plain part binds as
before, the other simultaneous part as attachment bytes;
two plain parts of a `mixed` bind, their order being the
presentation order; one parallel part that is itself a
`mixed` of two plain leaves binds, its internal order
being significant; and a later plain part marked
attachment binds as attachment bytes, its disposition
separating it from the co-equal display. No message that
bound with an unambiguous reading changes its hash; the
FE3 golden vector is unchanged.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

324/324 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 2046 section 5.1.6 (the parallel subtype: parts
  intended to be viewed simultaneously; the order of body
  parts is not significant; a common presentation displays
  all parts simultaneously, though many readers show them
  serially):
  https://www.rfc-editor.org/rfc/rfc2046.txt
- Round 179 and round 183 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and
part metadata. Next hardening candidate:
`multipart/signed` and `multipart/encrypted` (RFC 1847:
the `protocol` parameter and the second part's role are
unbound part metadata, against the freeze binding only
body and attachment bytes). Nothing waiting on the
maintainer.
