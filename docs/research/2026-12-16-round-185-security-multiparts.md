# Round 185 — 2026-12-16: a security multipart binds no protocol

Post-v1.0 hardening of the frozen canonicalization, in the
MIME structure rounds 171-184 built, and the candidate
round 184 noted.

A `multipart/signed` bound like a `multipart/mixed`: the
signed `text/plain` part as the body, the signature part
as attachment bytes. But the labels that say what the
signature *is* are outside the hash. RFC 1847 section 2
gives each security subtype exactly two body parts, one
for the protected data and one for the control
information, and makes the type and contents of the
control part determined by the required `protocol`
parameter of the enclosing entity — control second for
`signed`, first for `encrypted`. Section 2.1 additionally
requires `micalg` on `multipart/signed` and labels the
second part according to `protocol`. Verified by probe
before the fix: the same signed message bound the
identical `(body, headers, attachments)` triple with
`protocol="application/pgp-signature"`, `micalg=pgp-sha256`
and a matching signature-part type; with
`protocol="application/pkcs7-signature"`, `micalg=sha-256`
and that type; and with the digest alone flipped to
`pgp-sha1`. A presenter could therefore re-label which
security protocol — and which digest, a downgrade
included — a reader verifies the same bytes under, and
the verified hash would not move: the round 183 defect
(role labels a mail program acts on, unbound) arriving
through signature verification. The encrypted twin is
worse in one respect: nested beside a plain body, a
`multipart/encrypted` bound its control part and
ciphertext as attachment bytes, flipping `protocol`
re-labelled the decryption under an unchanged hash, and
the plaintext a key-holding reader exhibits was never in
the presented bytes at all — the round 181 shape (the
exhibited content is not the presented content) arriving
through decryption.

`_leaves` now rejects any `multipart/signed` or
`multipart/encrypted` entity, at any nesting depth, in
any type case, attachment-marked or not, with or without
the parameters — without them readers guess the protocol
from the control part or treat the entity as `mixed`, so
the reading splits either way. Deliberately unchanged: a
signature or ciphertext leaf inside a `mixed` binds as
attachment bytes as before, its content being the
presented bytes themselves; and `protocol`/`micalg`
parameters on any other multipart, where RFC 1847 gives
them no meaning, bind as the unknown parameters they
are. No message that bound with an unambiguous reading
changes its hash; the FE3 golden vector is unchanged.

Honest cost, recorded rather than hidden: clear-signed
mail (PGP/MIME, S/MIME clear-signing) has no FE3
canonical form after this round, joining HTML-only mail
as a recorded limit. Binding the security metadata
instead would change hash inputs, which belongs to a
future freeze under a new tag (the FE4 candidate already
noted for preamble/epilogue and part metadata), never a
silent FE3 edit. Rejecting is the freeze's standing
answer to a reading it cannot bind unambiguously:
ambiguity rejects; it does not get normalized away.

The legacy-mail core claim is untouched: canonicalization
makes one presented message hash one way; it still shows
nothing about whether an operator fabricated mail issued
outside the protocol. If anything this round sharpens
that claim's boundary — even a genuinely signed legacy
message cannot borrow the signature's authority into the
hash while the protocol that gives the signature meaning
sits outside it.

## Verification

325/325 tests passing (1 new), demo clean (exit 0), FE3
golden vector unchanged. Diff scanned: no personal data,
no company names.

## Sources

- RFC 1847 sections 2, 2.1, 2.2 (security multiparts:
  exactly two body parts, protected data plus control
  information whose type and contents the required
  `protocol` parameter determines; `multipart/signed`
  also requires `micalg`, second part labelled according
  to `protocol`; `multipart/encrypted` carries the
  control information first):
  https://datatracker.ietf.org/doc/html/rfc1847
- Round 181, round 183 and round 184 logs, this
  directory.

## Open (unchanged)

Live public-chain anchor remains opportunistic/post-v1.0;
HTML-only mail and now clear-signed mail have no frozen
canonical form; independent review; FE4 candidate for
binding preamble/epilogue, part metadata and security
metadata. Next hardening candidate: `multipart/form-data`
(RFC 7578: part `name`/`filename` disposition parameters
are unbound metadata a form reader keys values by,
against the freeze binding only body and attachment
bytes) or `message/news` / `message/global` header
semantics inside an attachment leaf. Nothing waiting on
the maintainer.
