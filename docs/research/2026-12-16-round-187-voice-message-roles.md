# Round 187 — 2026-12-16: a voice message binds no voice roles

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-186 built, and the candidate
round 186 noted.

A `multipart/voice-message` nested beside a plain body
bound its audio parts as attachment bytes, in order. But
the labels that say what each audio part is are outside
the hash. RFC 3801 section 4.3.2 requires the
`Content-Disposition` field to allow the parsable
identification of the parts and defines the `voice`
disposition parameter values — `Voice-Message` (the
primary voice message), `Voice-Message-Notification`,
`Originator-Spoken-Name`, `Recipient-Spoken-Name`,
`Spoken-Subject`; section 4.4.1 requires the entity's
`version` parameter and makes a conforming reader
separate the spoken name and subject from the message;
section 16.2 makes an absent `version` the earlier
profile, whose positional identification differs.
Verified by probe before the fix: the same nested voice
message bound the identical `(body, headers,
attachments)` triple and hash with the first audio part
labelled `Originator-Spoken-Name` and the second
`Voice-Message`, with the labels swapped — the spoken
name re-labelled as the primary message and the message
as the name — with `Spoken-Subject` /
`Voice-Message-Notification`, and with `version` dropped.
At top level an audio-only entity already rejected for
want of a body, but nesting beside a plain part, or
carrying a `text/plain` part a voice reader may drop
(section 4.5.4), slipped it past that guard: the round
183/185/186 defect (role labels a reader acts on,
unbound) arriving through voice roles.

`_leaves` now rejects any `multipart/voice-message`
entity, at any nesting depth, in any type case,
attachment-marked or not, with or without `version`.
Deliberately unchanged: an audio leaf in a `mixed`,
whose content is the presented bytes, binds as
attachment bytes, and a `version` parameter on any other
multipart, where RFC 3801 gives it no meaning, binds as
the unknown parameter it is. No message that bound with
an unambiguous reading changes its hash; the FE3 golden
vector is unchanged.

Honest cost, recorded rather than hidden: voice messages
forwarded as mail have no FE3 canonical form after this
round, joining HTML-only, clear-signed and
form-submission mail as a recorded limit. Binding the
voice role metadata instead would change hash inputs,
which belongs to a future freeze under a new tag (the
FE4 candidate already noted for preamble/epilogue, part
metadata, security metadata and field metadata), never a
silent FE3 edit. Rejecting is the freeze's standing
answer to a reading it cannot bind unambiguously:
ambiguity rejects; it does not get normalized away.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

327/327 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 3801 sections 4.3.2, 4.4.1, 4.5.4, 16.1, 16.2
  (`multipart/voice-message`: the disposition field
  required for parsable identification of the parts, the
  `voice` parameter values distinguishing the primary
  message from the spoken name, subject and
  notification, the required `version` parameter, an
  absent `version` reading as the earlier profile, and
  `text/plain` inside the entity being droppable):
  https://datatracker.ietf.org/doc/html/rfc3801
- Round 183, round 185 and round 186 logs, this
  directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only, clear-signed, form-submission and
voice-message mail have no frozen canonical form;
independent review; FE4 candidate for binding
preamble/epilogue, part metadata, security metadata,
field metadata and voice role metadata. Next hardening
candidate: `message/news` / `message/global` header
semantics inside an attachment leaf, or
`multipart/multilingual` language selection.
Nothing waiting on the maintainer.
