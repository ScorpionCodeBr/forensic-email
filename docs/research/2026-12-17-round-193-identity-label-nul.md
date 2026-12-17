# Round 193 — 2026-12-17: an identity label binds no NUL

Post-v1.0 hardening of the frozen canonicalization. The
round 192 log left the `message/*` leaf subtypes as the
next candidate; probing them first showed no defect of
the rounds 180-192 kind — a self-contained
machine-readable leaf binds as raw attachment bytes in
order and selects no body, so nothing exhibited changes
under an unchanged hash. The same probe pass over
transfer decoding found a real one instead, and this
round fixes that rather than inventing a rejection.

An attachment holding `a NUL b` bound under
`Content-Transfer-Encoding: 7bit`, under `8bit`, and
under the 7bit default when the field is absent. The
identity labels were checked only for high bits (7bit
rejecting octets above 127, round 136). But RFC 2045
section 2.7 forbids NULs in 7bit data, section 2.8
forbids them in 8bit data just the same, and section
2.9 reserves "any sequence of octets whatsoever" for
binary. A transport or reader honouring the label
strips the NUL, truncates at it, or rejects the leaf,
while the hash binds bytes past a point the exhibit
may not reach — the exhibit-is-not-the-bound-bytes
defect of rounds 142-156, arriving through the
transfer label instead of the text. Verified by probe
before the fix: all three spellings bound `[b'a\x00b']`
as the attachment.

`_transfer_decode` now rejects a NUL in a 7bit or 8bit
leaf, in any label case, the default included.
Deliberately unchanged: `binary` carries any octet
sequence, and base64 / quoted-printable leaves keep
binding a decoded NUL as the raw attachment bytes they
are — that is how real binary attachments travel, and
rejecting them would break ordinary mail for no
ambiguity. The CR/LF half of sections 2.7/2.8 is also
deliberately not enforced: this freeze accepts LF line
endings throughout, one reading every verifier shares,
so a bare LF splits no readers here. No message that
bound with an unambiguous reading changes its hash;
the FE3 golden vector is unchanged.

Honest cost: none for conforming mail. A sender that
labels raw binary 7bit/8bit was already outside the
definitions its own label asserts; relabelling the
leaf `binary`, or encoding it, is the conforming form
and binds as before.

The legacy-mail core claim is untouched:
canonicalization makes one presented message hash one
way; it still shows nothing about whether an operator
fabricated mail issued outside the protocol.

## Verification

333/333 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal
data, no company names.

## Sources

- RFC 2045, "Multipurpose Internet Mail Extensions
  (MIME) Part One", sections 2.7 (7bit data: no octets
  above 127, no NULs), 2.8 (8bit data: high octets
  allowed, no NULs), 2.9 (binary data: any sequence of
  octets whatsoever): https://rfc.dk/rfc2045.txt
- Round 136 and round 192 logs, this directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/
post-v1.0; HTML-only, clear-signed, form-submission,
voice-message, multilingual, byte-range, two-fork,
replacement-stream and header-set mail have no frozen
canonical form; independent review; FE4 candidate for
binding preamble/epilogue and part, security, field,
voice role, language, range, fork, replacement and
descriptor metadata. The `message/*` leaf subtypes
were probed this round and showed no exhibit defect.
Next hardening candidate: quoted-string parameters in
`Content-Type` (a quoted semicolon in a `name`
parameter is valid RFC 2045 grammar and currently
rejects — a usability limit, not an ambiguity, to be
weighed before any freeze change). Nothing waiting on
the maintainer.
