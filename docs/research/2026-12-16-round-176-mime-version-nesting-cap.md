# Round 176 — 2026-12-16: MIME-Version must not reset the nesting cap

Post-v1.0 hardening, and a self-inflicted regression caught by
re-reading the round 174 change against the round 171 cap.

Round 171 capped multipart nesting at 100 levels so a message
nested ~1500 multiparts deep rejects with `ValueError` instead
of crashing the extractor with `RecursionError` at a depth set
by the caller's stack. Round 174 added the MIME-Version check
inside the same function and reused the name `depth` for its
comment-parenthesis counter — resetting the nesting-depth
parameter to 0 at every entity carrying the field. Verified by
probe before the fix: with `MIME-Version: 1.0` asserted at every
level, 101 and 400 levels of nesting bound (the cap never
fired), and 1500 levels crashed with `RecursionError` — exactly
the failure round 171 exists to prevent, reintroduced by the
most ordinary header a real message carries. Without the field,
the cap behaved as frozen.

The counter is now named `comment_depth`, with a comment at the
site recording why the name matters. Asserting 1.0 at every
level changes nothing about the cap: exactly 100 levels bind,
101 and 1500 reject. No canonicalization rule changed — mail
that bound correctly before binds identically, and the FE3
golden vector is unchanged; the only presentations affected are
the over-deep ones that were crashing or binding past the cap.

The legacy-mail core claim is untouched: canonicalization makes
one presented message hash one way; it still shows nothing
about whether an operator fabricated mail issued outside the
protocol.

## Verification

316/316 tests passing (1 new), demo clean (exit 0), FE3 golden
vector unchanged. Diff scanned: no personal data, no company
names.

## Sources

- Round 171 log (multipart nesting cap) and round 174 log
  (MIME-Version asserts 1.0), this directory; the defect is in
  this code, not in a specification, so no external source
  applies.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and part
metadata. Nothing waiting on the maintainer.
