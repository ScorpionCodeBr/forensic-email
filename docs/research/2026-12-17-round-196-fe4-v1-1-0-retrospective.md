# Round 196 — 2026-12-17: FE4, the signing command, v1.1.0 (retrospective)

**Retrospective record.** Written on 2026-12-17, after the
fact, from the two commits named below and the files they
created, for the reason stated in the round 194 record. The
numbering is assigned now; the two commits are one record
because the second exists to wire the first, and round 195's
client, into a flow a person can run. Test counts and user
runs are the commits' claims, quoted as recorded; the only
check made for this record is counting test functions in
each tree, which is what reconciles the counts below.

Sources: commit `1e4998aa38f8937609bfd76b199e7e2d35dba536`,
"FE4 and signing your own e-mail", and commit
`9b33128e7330b27da63457e44c2732055893b14f`, "v1.1.0
integration", after round 195. New files across both:
`proof-of-concept/mail_fe4.py`, `proof-of-concept/cronohash.py`,
`proof-of-concept/FE4.md`, three test files, and `VERSION`.

## FE4 and the signing command (`1e4998a`)

FE3 binds body, covered headers and attachment bytes, but a
reader exhibits a name, a type and a disposition for every
part, inside a container that says how the parts relate — so
the same signed bytes relabeled `invoice.pdf.exe`, re-typed,
re-dispositioned or moved from mixed to alternative verified
under FE3, reproduced as the first new test. Earlier rounds
had closed this class by rejecting the subtypes whose
unbound metadata changed the exhibit; the ordinary
attachment could not be rejected.

FE4 is a new format beside the freeze, not an edit to it:
the canonicalization and demo modules untouched, FE3 hashes,
rejections and golden vector byte-identical. The FE4 digest
binds the FE3 body and headers plus the whole MIME tree —
content type and all its parameters, unknown ones included,
except a multipart boundary and the body charset;
disposition and its parameters; Content-ID, Description,
Language and Location; child order and nesting; leaf byte
hashes and the body role — length-prefixed, with explicit
counts and presence flags, under its own tag, no downgrade
either way, the two extraction walks required to agree.
Extended and continuation disposition parameters decode
properly, so an accented filename is ordinary mail, while
encoded-words, raw non-ASCII, two forms of one parameter,
disagreeing name and filename, bidi or invisible format in a
displayed name, paths, colons, and blank, dot-terminated,
reserved or over-long names reject, each decision with its
evidence and cost in `FE4.md`. The honest unbound list —
uncovered headers, unknown part headers, preamble and
epilogue, external content, save-time sanitization,
homoglyphs — is pinned by a test so the claim cannot drift.

`cronohash.py` is the command a person uses on a real `.eml`:
key generation with owner-only permissions and no overwrite,
signing in FE4 by default with a random salt and a readable
JSON bundle, verification recomputing everything including
the unsigned summary, a pinned public key supported, every
verdict stating that possession is not identity and that
without an anchor there is no proof of time. No network in
that commit; refusals are sentences; FE4 not yet wired into
the anchored production bundle, said plainly. Signing a
realistic message as a user caught a real mailer emitting a
Content-ID without an `@`, so the identifier grammar is one
angle-bracketed token rather than a strict msg-id.

## The count in that commit message does not add up, and why

The message says 354/354 tests, 21 new. Its parent, round
195, already stood at 352, and the tree of `1e4998a` holds
373 test functions — 352 plus the 21 new. 354 is 333 plus 21:
the count of the FE4 work against round 193, before round
195's 19 tests were in the same tree. This record states the
arithmetic rather than repeating 354 as the suite's size at
that commit, and it does not claim a 373-test run the commit
message does not record. The next commit's count is
consistent with the tree: 373 plus 6 new is 379.

## v1.1.0 integration (`9b33128`)

The signing command, the opt-in client and FE4 existed in
three commits and no flow joined them, while the top-level
documents still described the world before them. The anchor
command became the one submission, and only because a person
ran it: it prints exactly what will leave and to which
calendars, asks before the first request, and sends 32 bytes,
the signature-bound leaf `SHA-256(digest || signature)`
rather than the raw digest a key obtained later could sign
later — never the message, headers, names, salt, signature
or a key, with the metadata leak that remains (those bytes,
the IP address, the timing) stated before the question. At
least two independent operator groups must answer, a partial
receipt is kept and named partial, and a bundle whose
signature does not verify is not submitted at all.

The receipt is a sidecar beside the bundle, never a bundle
edit, so old and unanchored bundles verify exactly as before.
Verification stays offline, recomputes the commitment and
replays the proof bytes, and refuses a receipt for another
digest, an edited label, a broken proof or a malformed list.
An upgrade sends only the commitment each calendar itself
produced, and a 404 keeps the promise untouched. No verdict
crosses the line: pending is a calendar promise and not proof
of time; a Bitcoin attestation was then present but unchecked
— the production verifier did that class of check for FE3
issuance bundles and did not consume the sidecar, which is
round 197 — and even checked, the command-line anchor is
one-sided, no freshness commitment, therefore not the
section-8 window, never an instant and never a person.

Status was made true everywhere it appeared, limits not
inflated away: FE4 binds names, types and the MIME tree while
FE3 still does not; an English command line, not a graphical
button; the anchor client tested live only as far as pending;
no adoption, no independent review, no real-world mail
diversity; FE4 not inside the anchored production bundle.
v1.1.0 in `VERSION` and in the command, kept equal by test;
minor, because FE3 hashes, bundles and the production
verifier were byte-identical and nothing already signed
changed meaning; no tag. 379/379 tests in the commit message
(6 new, calendars mocked, nothing submitted live in that
round, sockets banned while key generation, signing and
verification run), and a clean-copy user run that signed and
verified a realistic multipart message with an accented
attachment, failed the same message renamed, and refused to
anchor without confirmation, sending nothing.

## Open after it

A Bitcoin attestation in the sidecar present but unchecked
forever; FE4 outside the section-8 bundle, whose window
still carried FE3; no live section-8 anchor; the live
calendar Bitcoin branch not observed; HTML-only mail;
adoption, independent review, real mail diversity.

## Sources

- Commits `1e4998a` and `9b33128` and their full messages;
  `proof-of-concept/FE4.md` as created and revised there.
