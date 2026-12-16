# Round 177 — 2026-12-16: the year pivot is for the two-digit form only

Post-v1.0 hardening of the frozen canonicalization, in the
date check rounds 145 and 169 built.

Round 145 admitted the obsolete two-digit year under the
RFC 5322 section 4.3 pivot (00-49 read as 2000-2049, 50-99
as 1950-1999) so legacy mail stays hashable. The check keyed
on the year's *value* (`if year < 100`), not its form, so a
year written with four digits and a sub-100 value took the
pivot too. Verified by probe before the fix: `15 Dec 0099`
bound read as 1999, `15 Dec 0000` bound read as 2000, and
`29 Feb 0000` bound as the leap day of 2000 — although
section 3.3's year is `4*DIGIT`, "any numeric year 1900 or
later", section 4.3's pivot interprets a *two or three
digit* year, and 0000 names no year in the calendar the
date claims. A reader keying on form reads 0099 literally
or rejects it; the claimed instant splits by nineteen
centuries between readers, which is the ambiguity the
freeze rejects everywhere else.

The pivot now applies only when the year is written with
exactly two digits; a year written with four or more digits
and a value below 100 rejects. Deliberately unchanged: the
two-digit pivot itself (`29 Feb 00` binds as 2000's leap
day, `29 Feb 99` rejects as 1999), a three-digit year still
rejects as round 145 froze it, and a literal old year such
as 1899 still binds as written — it has only the one
reading, and the freeze rejects ambiguity, not age. No
message that bound with an unambiguous reading changes its
hash; the FE3 golden vector is unchanged.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

317/317 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 5322 sections 3.3 and 4.3 (year = `4*DIGIT` / obs-year;
  "The year is any numeric year 1900 or later"; the pivot
  interprets a two or three digit year):
  http://www.ietf.org/rfc/rfc5322.txt
- Round 145 and round 169 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and part
metadata. Nothing waiting on the maintainer.
