# Research Round 145 — 2026-12-15 — Garbage Date Headers

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path; candidate recorded
in round 144). The v1.0 denominator stays complete at 100%; the
live Signet anchor remains an opportunistic post-v1.0 item and
nothing waits on the operator.

## The defect: a required time claim that is not a time

Rounds 141/143 made present-but-empty and comment-only covered
headers reject, and round 144 required a mailbox in address
fields. Probing the remaining structured field reproduced the
same empty claim with letters in it: `Date: garbage`,
`Date: 2026-12-15`, `Date: x`, `Tue, 99 Dec 2026 99:99:99 -0300`,
`Tue, 15 Foo 2026 ...`, a date with no zone, and `25:04:35` all
canonicalized fine. `date` is one of the two required covered
headers and the claimed send time `S` the whole window logic
reads; binding a string no reader can read as an instant lets a
presenter claim the message carries a date claim while every
verifier either guesses at it or silently treats it as undated —
two readings under one hash, which is what the freeze exists to
refuse.

## The fix

`mail_canonical.py`: the decoded `date` value, with comments
(CFWS) removed, must match the RFC 5322 section 3.3 date-time
grammar — optional day-of-week, day, month name, year,
time-of-day and zone, all present — with a real calendar day
(30 Feb and 29 Feb in a non-leap year reject) and in-range
time/zone fields (second 60, the leap second, allowed; zone
offset bounded to 23:59). Obsolete forms the RFC still defines
deterministically bind as written: a two-digit year (section 4.3
pivot) and an alphabetic zone (`UT`/`GMT`, the named US zones, a
military letter read as `-0000`), so legacy mail is not made
unhashable by the check that exists to judge it. A missing zone
rejects: an instant without one is no instant at all. The
day-of-week name is checked for spelling, not against the
calendar — it is redundant to the instant and real senders get
it wrong across time zones, so cross-checking would reject real
mail without removing an ambiguity in the instant itself. The
bound string is unchanged, so no well-formed message changes
hash and the FE3 golden vector is untouched. `ARCHITECTURE.md`
section 2.5 records the rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every garbage form above
  canonicalized. After: all reject, including impossible
  calendar days, out-of-range time/zone, unknown month or
  day-of-week names, a three-digit year and a missing zone or
  time; well-formed dates bind byte-identically, including
  obsolete year/zone forms, a leap day with leap second, no
  day-of-week, no seconds, and a comment beside the value.
- 1 new test (`test_mail_canonical.py`):
  `test_garbage_date_header_rejects`.
- Full suite 282/282 (1 new), demo clean (exit 0).

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
the FE4 candidate (binding preamble/epilogue and part
metadata), and the bidi/format-control candidate (round 142).
Also probed, no change this round: `Message-ID: abc` (no angle
brackets) still binds — the same structured-claim shape in the
msg-id fields (`message-id`/`in-reply-to`/`references`),
recorded as the next candidate rather than folded into this
round. The core claim is unchanged: legacy mail issued outside
the protocol carries nothing in its artifacts showing the
server operator did not fabricate it.

## Sources

- RFC 5322 section 3.3 (date and time specification) and
  section 4.3 (obsolete date/time interpretation):
  https://www.rfc-editor.org/rfc/rfc5322
- Rounds 133–144 logs and modules, this repo.
