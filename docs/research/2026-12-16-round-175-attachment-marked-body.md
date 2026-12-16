# Round 175 — 2026-12-16: the body candidate is not marked an attachment

Post-v1.0 hardening. `Content-Disposition` was ignored entirely,
so in a multipart whose first `text/plain` part was marked
`attachment; filename="notes.txt"` and whose second part was the
inline body, the attached text bound as the body and the real
body bound as attachment bytes — verified by probe before the
change.

RFC 2183 section 2.2 designates a bodypart `attachment` to
indicate it is separate from the main body of the mail message
and its display should not be automatic, but contingent on user
action; section 2.1 marks `inline` parts for automatic display;
section 2.8 says unrecognized disposition types should be
treated as `attachment`; section 2.9 applies a multipart's
disposition to the multipart as a whole. A reader honouring the
field therefore exhibits the inline part as the body — the exact
inverse of what the hash bound. Some readers ignore disposition
and exhibit the first part, which is precisely the reader
disagreement the freeze rejects rather than arbitrating.

Now the first `text/plain` leaf rejects when it, or an enclosing
multipart, carries a disposition type other than `inline`
(case-insensitive, comments ignored as CFWS), and conflicting
disposition types on one entity reject. Only the type segment
before the first `;` is read: parameters such as `filename`
remain unbound part metadata (round 136, FE4 candidate), so a
raw non-ASCII filename never rejects. Absent and `inline`
dispositions bind identically to before, and an
attachment-marked leaf after the body binds as attachment bytes
as before — it is attachment under either reading.

The legacy-mail core claim is untouched: canonicalization makes
one presented message hash one way; it still shows nothing about
whether an operator fabricated mail issued outside the protocol.

## Verification

315/315 tests passing (1 new), demo clean (exit 0), FE3 golden
vector unchanged (no canonicalization change for mail whose
body candidate is inline or unmarked). Diff scanned: no
personal data, no company names.

## Sources

- RFC 2183, Communicating Presentation Information in Internet
  Messages: The Content-Disposition Header Field, sections
  2.1, 2.2, 2.8, 2.9
  (https://www.xmox.nl/xr/dev/rfc/2183.html).

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and part
metadata. Nothing waiting on the maintainer.
