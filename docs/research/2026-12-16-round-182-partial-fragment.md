# Round 182 — 2026-12-16: a fragment binds no whole

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-181 built, and the candidate
round 181 noted.

A `message/partial` leaf bound as attachment bytes over
the fragment alone, like any other leaf. But that subtype
is not a message: RFC 2046 section 5.2.2 defines it to
allow large entities to be "delivered as several separate
pieces of mail and automatically reassembled by a
receiving user agent", three Content-Type parameters
placing the piece — `id`, a unique identifier used to
match the fragments together; `number`, the fragment
number; and `total`, the number of fragments, required on
the final fragment. Verified by probe before the fix: a
`multipart/mixed` carrying a `text/plain` "denied" part
and a partial part bound body "denied" with the fragment
bytes as the attachment, identically — same hash —
whether the parameters read `id="x"; number=1; total=2`,
`id="y"; number=2; total=2`, or `id="x"; number=1;
total=99`. The parameters are unbound part metadata
(round 136), so flipping them moves the same bytes from
fragment 1 of one message to fragment 2 of another under
an unchanged hash; and worse, as with round 181's
external body, the rest of what a reassembling reader
exhibits — the other fragments, and the header set
section 5.2.2.1 rebuilds from the enclosing messages —
was never in the presented bytes at all. Nothing in the
bundle binds the reassembled whole, and a presenter
holding one fragment of a denied message and one of an
approved one could exhibit either whole under the hash of
the piece.

`_leaves` now rejects any `message/partial` entity, at
any nesting depth and in any type case, attachment-marked
or not — reassembly exhibits the same unbound whole, and
a nominal 1-of-1 is no exception, its reassembly still
rewriting the enclosing headers under rules the hash does
not bind. The freeze binds one presented message whole; a
piece whose completion lies outside it has no frozen form,
like the external-body reference. Deliberately unchanged:
self-contained `message/*` leaves (`message/rfc822`,
`message/global`, `message/delivery-status`) bind as
attachment bytes as before — their content is the
presented bytes, so flipping anything inside them, a
fragment included, moves the hash — and `id`/`number`/
`total` parameters on any other type, where RFC 2046
gives them no meaning, bind as the unknown parameters
they are. No message that bound with an unambiguous
reading changes its hash; the FE3 golden vector is
unchanged.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

322/322 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 2046 section 5.2.2 (the partial subtype; large
  entities delivered as several separate pieces of mail
  and automatically reassembled; the id/number/total
  parameters, total required on the final fragment) and
  section 5.2.2.1 (fragmentation and reassembly, the
  header set rebuilt from the enclosing messages):
  https://www.rfc-editor.org/rfc/rfc2046.txt
- Round 136 and round 181 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and
part metadata. Next hardening candidate: `multipart/report`
(its `report-type` parameter and human/machine part roles
are unbound metadata). Nothing waiting on the maintainer.
