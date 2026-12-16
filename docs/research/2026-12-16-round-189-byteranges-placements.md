# Round 189 — 2026-12-16: a byte-range entity binds no placements

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-188 built.

A `multipart/byteranges` bound its range parts as
attachment bytes in order — nested beside a plain body —
and at top level the first range even bound as the body.
But the labels that say where each part sits in the
selected representation are outside the hash. RFC 9110
section 15.3.7.2 requires a `Content-Range` field in the
header area of each body part, corresponding to the range
enclosed in that part; section 14.4 makes that field state
where the enclosed octets sit in the selected
representation and the complete length of that
representation. Part order alone does not place a part:
the label does, and the whole the parts are fragments of
is never in the presented bytes. Verified by probe before
the fix: the same message bound the identical
`(body, headers, attachments)` triple with the first part
labelled `bytes 0-7/16` and the second `bytes 8-15/16`,
and with the labels swapped — which half of the
representation each part fills inverted under an unchanged
hash. This is the round 182 fragment defect arriving
through range placement instead of fragment numbering.

`_leaves` now rejects any `multipart/byteranges` entity,
at any nesting depth, in any type case, attachment-marked
or not. Deliberately unchanged: a `Content-Range` field on
an ordinary part, whose content is the presented bytes,
binds as before. No message that bound with an
unambiguous reading changes its hash; the FE3 golden
vector is unchanged.

Honest cost, recorded rather than hidden: a ranged
response forwarded as mail has no FE3 canonical form
after this round, joining HTML-only, clear-signed,
form-submission, voice-message and multilingual mail as a
recorded limit. Binding the range metadata instead would
change hash inputs, which belongs to a future freeze under
a new tag (the FE4 candidate already noted for
preamble/epilogue, part metadata, security metadata, field
metadata, voice role metadata and language metadata),
never a silent FE3 edit. Rejecting is the freeze's
standing answer to a reading it cannot bind
unambiguously: ambiguity rejects; it does not get
normalized away.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

329/329 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 9110 sections 14.4 and 15.3.7.2
  (`multipart/byteranges`: a `Content-Range` field
  required in each body part corresponding to the range
  enclosed; the field states where the enclosed octets
  sit in the selected representation and its complete
  length): https://datatracker.ietf.org/doc/html/rfc9110
- Round 182 and round 188 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only, clear-signed, form-submission, voice-message,
multilingual and byte-range mail have no frozen canonical
form; independent review; FE4 candidate for binding
preamble/epilogue, part metadata, security metadata,
field metadata, voice role metadata, language metadata
and range metadata. Next hardening candidate:
`message/news` / `message/global` header semantics inside
an attachment leaf. Nothing waiting on the maintainer.
