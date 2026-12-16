# Round 183 — 2026-12-16: a report's roles bind nothing

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-182 built, and the candidate
round 182 noted.

A `multipart/report` bound like a `multipart/mixed`: the
human-readable part as the body, the machine-parsable part
as attachment bytes. But the entity is not ordinary mail.
RFC 6522 section 3 makes it a container for mail system
administrative reports, requires the `report-type`
parameter, makes that parameter identify the type of
report and the MIME subtype of the second body part, and
fixes the roles in order: (1) a human-readable message,
(2) a machine-parsable account of the reported message
handling event, (3) optionally the returned message or a
portion of it. Verified by probe before the fix: a report
carrying `text/plain` "denied" and a
`message/delivery-status` part "approved" bound body
"denied" with attachment `approved`, identically — same
hash — whether `report-type` read `delivery-status`,
`disposition-notification` or `feedback-report`, and
identically with no `report-type` at all. The parameter
and the second part's own type are unbound part metadata
(round 136), so the pair flips together unseen: the same
bytes re-label from a delivery failure to a read receipt
to an abuse report under an unchanged hash, labels mail
programs act on automatically (RFC 6522 section 7 warns
about automated use of report types). The freeze binds a
body and attachment bytes; it does not bind the role
labels that say what kind of administrative claim those
bytes make, so the report has no frozen form — the round
180 defect (an unbound parameter assigning what the
reader takes the parts to be) arriving through report
roles.

`_leaves` now rejects any `multipart/report` entity, at
any nesting depth and in any type case, attachment-marked
or not, with or without `report-type` — without the
required parameter readers guess the type from the second
part or treat the entity as `mixed`, which is the same
ambiguity, not a reading the hash can bind.
Deliberately unchanged: a `message/delivery-status` leaf
in a `mixed` binds as attachment bytes as before — its
content is the presented bytes — and a `report-type`
parameter on any other multipart, where RFC 6522 gives
it no meaning, binds as the unknown parameter it is. No
message that bound with an unambiguous reading changes
its hash; the FE3 golden vector is unchanged.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

323/323 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 6522 section 3 (the multipart/report container;
  required `boundary` and `report-type` parameters;
  `report-type` identifies the type of report and is the
  subtype of the second body part; two or three subparts
  in fixed role order — human-readable, machine-parsable,
  optionally the returned message) and section 7
  (automated use of report types):
  https://datatracker.ietf.org/doc/html/rfc6522
- Round 136 and round 180 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and
part metadata. Next hardening candidate:
`multipart/parallel` (parts intended to be viewed
simultaneously, order not significant, against the
first-plain-leaf body rule). Nothing waiting on the
maintainer.
