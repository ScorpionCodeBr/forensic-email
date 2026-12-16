# Round 188 — 2026-12-16: a multilingual message binds no language labels

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-187 built, and a candidate
round 187 noted.

A `multipart/multilingual` bound its preface as the body
and its language parts as attachment bytes, in order. But
the preface is exactly the part a conforming reader
ignores, and the labels that say which version a reader
is shown are outside the hash. RFC 8255 section 2 makes
the part selected for rendering turn on the
`Content-Language` field (and optionally
`Content-Translation-Type`) instead of part order;
section 3.1 makes the preface a fallback for
non-conforming readers that a conforming one ignores;
section 3.2 requires every language part to carry
`Content-Language`; section 3.3 reserves `zxx` for the
language-independent part; section 4 has the reader
exhibit the single best language match. Verified by
probe before the fix: the same message bound the
identical `(body, headers, attachments)` triple with the
first version labelled `en` and the second `pt`, with
the labels swapped — which version a reader of either
language is shown inverted under an unchanged hash — and
with the first version marked `zxx`, re-labelling it the
language-independent fallback. The bound body was a part
no conforming reader exhibits: the round 175/178 exhibit
defect arriving through language selection.

`_leaves` now rejects any `multipart/multilingual`
entity, at any nesting depth, in any type case,
attachment-marked or not. Deliberately unchanged: a
`Content-Language` field on an ordinary part, whose
content is the presented bytes, binds as before. No
message that bound with an unambiguous reading changes
its hash; the FE3 golden vector is unchanged.

Honest cost, recorded rather than hidden: multilingual
mail has no FE3 canonical form after this round, joining
HTML-only, clear-signed, form-submission and
voice-message mail as a recorded limit. Binding the
language metadata instead would change hash inputs,
which belongs to a future freeze under a new tag (the
FE4 candidate already noted for preamble/epilogue, part
metadata, security metadata, field metadata and voice
role metadata), never a silent FE3 edit. Rejecting is
the freeze's standing answer to a reading it cannot bind
unambiguously: ambiguity rejects; it does not get
normalized away.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

328/328 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 8255 sections 2, 3.1, 3.2, 3.3, 4
  (`multipart/multilingual`: selection by
  `Content-Language` and optionally
  `Content-Translation-Type` rather than order, the
  preface a non-conforming-reader fallback a conforming
  reader ignores, `Content-Language` required on
  language parts, `zxx` reserved for the
  language-independent part, one best match exhibited):
  https://datatracker.ietf.org/doc/html/rfc8255
- Round 175, round 178 and round 187 logs, this
  directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only, clear-signed, form-submission, voice-message
and multilingual mail have no frozen canonical form;
independent review; FE4 candidate for binding
preamble/epilogue, part metadata, security metadata,
field metadata, voice role metadata and language
metadata. Next hardening candidate: `message/news` /
`message/global` header semantics inside an attachment
leaf. Nothing waiting on the maintainer.
