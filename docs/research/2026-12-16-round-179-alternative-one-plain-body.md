# Round 179 — 2026-12-16: an alternative offers one plain body, not two

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-178 built.

The first `text/plain` leaf bound as the body wherever it
sat, and every later leaf bound as attachment bytes. That
is the freeze's rule for `multipart/mixed`, but not for
`multipart/alternative`: RFC 2046 section 5.1.4 orders
alternative parts in increasing order of preference, the
preferred format last, and tells receiving agents to pick
and display the last format they are capable of
displaying — "the best choice is the LAST part of a type
supported". Verified by probe before the fix: an
alternative whose two parts were both `text/plain`
("denied", then "approved") bound "denied" as the body
and "approved" as attachment bytes, although a reader
that can display plain text at all exhibits the second
part; plain+html+plain and a headerless part (defaulting
to `text/plain`) before an explicit plain part bound the
same way, as did a plain part followed by a `mixed` part
carrying the second plain leaf. The exhibit therefore
showed the text the hash binds as an attachment, and the
bound body was the version no conforming reader exhibits
— the round 175/178 defect arriving through preference
order instead of a disposition or a default.

`_leaves` now counts, per direct part of a
`multipart/alternative`, whether that part carries a
non-attachment `text/plain` leaf in its subtree; more
than one such part rejects for want of an unambiguous
body. Deliberately unchanged: plain+html and html+plain
bind exactly as the freeze has always bound them (the
HTML alternative bound as attachment bytes, so it cannot
be swapped under a verified plain text), two plain parts
of a `multipart/mixed` bind, a single alternative part
that is itself a `mixed` of two plain leaves binds, and
a later plain part marked `Content-Disposition:
attachment` binds as attachment bytes, not competing for
the body. No message that bound with an unambiguous
reading changes its hash; the FE3 golden vector is
unchanged.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol.

## Verification

319/319 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 2046 section 5.1.4 (the alternative subtype; parts
  in increasing order of preference, the preferred format
  last; receiving agents display the last format they
  can; "the best choice is the LAST part of a type
  supported"):
  https://www.rfc-editor.org/rfc/rfc2046.txt
- Round 175 and round 178 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail has no frozen canonical form; independent
review; FE4 candidate for binding preamble/epilogue and part
metadata. Nothing waiting on the maintainer.
