# Round 192 — 2026-12-17: a header set binds no descriptor as body

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-191 built; this was the candidate
the round 191 log left open, and it closes the registered
`multipart/*` subtypes: every IANA multipart subtype now
either binds with a reading the freeze can label (mixed,
alternative, digest, parallel, related without `start`) or
rejects.

A `multipart/header-set` at top level bound its first
`text/plain` part as the body and the second as attachment
bytes. But the first sub-part is descriptor information
about the remaining sub-parts, and the user data after it
is what a processor aware of the construct handles — even
when it does not understand the descriptor. The bound body
was therefore the descriptor, not the data it describes.
Nested beside a plain body it bound descriptor and data as
co-present attachment bytes in order, while the
descriptor's own type — which says how the following data
is to be read — is unbound part metadata, so swapping the
descriptor and data types re-labelled which bytes describe
and which are described under an unchanged hash. Verified
by probe before the fix: top level bound "DESCRIPTOR" as
the body with "USERDATA" as an attachment, and nested the
triple was identical with the types swapped. The subtype
is IANA-registered (an early registration with no
template); its specification is an expired 1993
Internet-Draft, never an RFC — recorded plainly, since the
rejection rests on the registered meaning, not on a
standards-track text.

`_leaves` now rejects any `multipart/header-set` entity,
at any nesting depth, in any type case, attachment-marked
or not. Deliberately unchanged: the same bytes as ordinary
parts of a `mixed` bind as before, their order being the
presentation order. No message that bound with an
unambiguous reading changes its hash; the FE3 golden
vector is unchanged.

Honest cost, recorded rather than hidden: a header set
forwarded as mail has no FE3 canonical form after this
round, joining HTML-only, clear-signed, form-submission,
voice-message, multilingual, byte-range, two-fork and
replacement-stream mail as a recorded limit. Binding
descriptor metadata instead would change hash inputs,
which belongs to a future freeze under a new tag (the FE4
candidate already noted for preamble/epilogue and part,
security, field, voice role, language, range, fork and
replacement metadata), never a silent FE3 edit. Rejecting
is the freeze's standing answer to a reading it cannot
bind unambiguously: ambiguity rejects; it does not get
normalized away.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

332/332 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- draft-crocker-headerset-00, "MIME Multipart/Header-Set"
  (expired Internet-Draft, 1993; first sub-part is the
  header providing descriptive information about the
  remaining sub-parts, which compose the user data):
  https://datatracker.ietf.org/doc/html/draft-crocker-headerset-00.txt
- IANA Media Types registry, multipart subtype list
  (`header-set` registered, early registration):
  http://www.IANA.org/assignments/media-types/media-types.txt
- Round 190 and round 191 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only, clear-signed, form-submission, voice-message,
multilingual, byte-range, two-fork, replacement-stream
and header-set mail have no frozen canonical form;
independent review; FE4 candidate for binding
preamble/epilogue, part metadata, security metadata,
field metadata, voice role metadata, language metadata,
range metadata, fork metadata, replacement semantics and
descriptor metadata. Next hardening candidate: the
`message/*` leaf subtypes beyond rfc822/global/
delivery-status (disposition-notification, feedback-report
and headers-only leaves inside an attachment). Nothing
waiting on the maintainer.
