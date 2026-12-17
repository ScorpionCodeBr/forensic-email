# Round 191 — 2026-12-17: a replacement stream binds no superseded body

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-190 built; this was the first
candidate the round 190 log left open.

A `multipart/x-mixed-replace` at top level bound its first
`text/plain` part as the body and the second as attachment
bytes. But the entity is a replacement stream, not a set of
co-present parts: each part replaces the previous one in
the rendering — the de facto server-push type the HTML
Standard loads by navigating to each additional part with
history handling "replace". The exhibited text is therefore
the last part, and the bound body was a version no
conforming reader still exhibits. Nested beside a plain
body it bound its parts as co-present attachment bytes in
order, exhibiting superseded parts a replacement reader
discards. Verified by probe before the fix: top level bound
"approved" as the body with "rejected" as an attachment,
although a conforming reader exhibits only "rejected".
This is the round 179 exhibit defect arriving through
replacement order instead of preference order.

`_leaves` now rejects any `multipart/x-mixed-replace`
entity, at any nesting depth, in any type case,
attachment-marked or not. Deliberately unchanged: the same
texts as ordinary parts of a `mixed` bind as before, their
order being the presentation order. No message that bound
with an unambiguous reading changes its hash; the FE3
golden vector is unchanged.

Honest cost, recorded rather than hidden: a replacement
stream forwarded as mail has no FE3 canonical form after
this round, joining HTML-only, clear-signed,
form-submission, voice-message, multilingual, byte-range
and two-fork mail as a recorded limit. Binding replacement
semantics instead would change hash inputs, which belongs
to a future freeze under a new tag (the FE4 candidate
already noted for preamble/epilogue and part, security,
field, voice role, language, range and fork metadata),
never a silent FE3 edit. Rejecting is the freeze's standing
answer to a reading it cannot bind unambiguously:
ambiguity rejects; it does not get normalized away.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

331/331 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- HTML Standard, "Loading `multipart/x-mixed-replace`
  documents" (each additional body part navigates with
  history handling "replace"; parts parsed per RFC 2046):
  https://html.spec.whatwg.org/multipage/document-lifecycle.html
- Round 179 and round 190 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only, clear-signed, form-submission, voice-message,
multilingual, byte-range, two-fork and replacement-stream
mail have no frozen canonical form; independent review;
FE4 candidate for binding preamble/epilogue, part
metadata, security metadata, field metadata, voice role
metadata, language metadata, range metadata, fork metadata
and replacement semantics. Next hardening candidate:
`multipart/header-set` inside an attachment leaf. Nothing
waiting on the maintainer.
