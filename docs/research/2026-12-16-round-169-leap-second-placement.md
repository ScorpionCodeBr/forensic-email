# Research Round 169 — 2026-12-16 — A Leap Second Must Sit Where Leap Seconds Sit

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, returning to the round-145 date
check after rounds 160–168 worked the address fields).
The v1.0 denominator stays complete at 100%; the live
Signet anchor remains an opportunistic post-v1.0 item
and nothing waits on the operator.

## The defect: second 60 anywhere

Round 145 made the `date` claim be a date, admitting
second 60 as the leap second — at any time of day.
Reproduced before the fix, all bound under the hash:

- `15 Dec 2026 10:00:60 -0300` — mid-morning;
- `31 Dec 2026 23:59:60 -0300` — 02:59:60 UTC, no leap
  second there either;
- `30 Dec 2026 23:59:60 +0000` — right clock, wrong day.

A leap second is inserted only as 23:59:60 UTC at a
month end; RFC 5322 section 3.3 admits 60 for that
second alone. Anywhere else the bound string names an
instant no clock ever showed, and readers normalize it
to the next minute, clamp it to :59, or reject it —
disagreeing on the claimed instant, the
exhibit-is-not-the-bound-string defect in the one
covered field whose whole claim is an instant.

## The fix

`mail_canonical.py`: `_check_date_field` now converts a
second-60 time by its zone and requires 23:59 UTC on a
month-end day. Numeric zones and the named zones
(`UT`/`GMT`, `EST`…`PDT`) carry known offsets; a
military letter is read as `-0000` with the offset
unknown (RFC 5322 section 4.3), so it cannot place the
second and rejects. The same instant in another zone
binds as before — 20:59:60 at `-0300`, 13:59:60 on
1 Jan at `+1400`, 18:59:60 `EST` on 31 Dec — as does
the round-145 leap-day form `29 Feb 2020 23:59:60
+0000`. Which month ends actually received a leap
second is IERS's table, not the freeze's; the shape is
what every reader agrees on, as with the day-of-week
spelling round 145 already checks only for form. No
well-formed message changes hash and the FE3 golden
vector is unchanged. `ARCHITECTURE.md` section 2.5
records the rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound.
  After: all reject; the at-placement forms bind.
- 1 new test (`test_mail_canonical.py`):
  `test_leap_second_sits_at_utc_month_end`.
- Full suite 306/306 (1 new), demo exit 0.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain
anchor (Signet/mainnet, opportunistic, no faucet click
gating anything), HTML-only mail form, independent
security review, and the FE4 candidate (binding
preamble/epilogue and part metadata). The core claim
is unchanged: legacy mail issued outside the protocol
carries nothing in its artifacts showing the server
operator did not fabricate it.

## Sources

- RFC 5322 sections 3.3 (time-of-day, second 00–60 for
  the leap second) and 4.3 (obsolete zone forms):
  https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 145 and 160–168 logs and module, this repo.
