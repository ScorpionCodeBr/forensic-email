# Round 195 — 2026-12-17: opt-in OpenTimestamps client (retrospective)

**Retrospective record.** Written on 2026-12-17, after the
fact, from the commit named below and the files it created,
for the reason stated in the round 194 record: the log had
stopped at round 193 while the repository moved on. The
numbering is assigned now. The live measurement below is the
commit's, quoted as recorded there; it was not repeated for
this record, and nothing was submitted anywhere to write it.

Source: commit `e54775e32050c9f2f9971b747e5c6c2ee7aba4e3`,
"Opt-in OpenTimestamps public anchor client: a pending
attestation is a promise, never an anchor", after round 194.
Three new files: `proof-of-concept/ots_anchor.py`,
`proof-of-concept/test_ots_anchor.py` and
`proof-of-concept/OTS_ANCHOR.md`.

## What the commit did

A standalone, standard-library-only module implementing the
reference anchor of the architecture and implementation
documents, wired into no existing flow at the time:
importing, parsing and status do no network I/O, and only an
explicit `submit()` or `upgrade()` call touches the network.
`submit()` sends only the raw 32-byte commitment to the four
public calendars and requires answers from at least two
independent operator groups by default — two of the four
share one operator, so those two alone are refused, with the
partial receipt attached; one calendar timing out or
answering garbage is recorded and never aborts the others.

The wire format — operation tags, 8-byte attestation tags,
varuint and varbytes, the fork grammar, the submission and
upgrade endpoints — follows the reference implementation,
cited in the module. Parsing is strict: trailing bytes,
non-minimal varuints and oversized or hostile proofs reject,
and one hash operation is refused because the standard
library's similarly named function is not the same function.
Status recomputes everything from the proof bytes, so edited
claim fields gain nothing.

There is deliberately no anchored state: `pending`, then
`bitcoin_attested_unverified` once a replayed path ends at a
height. The anchor exists only when a verifier matches the
commitment to a header it proof-of-work-checked itself, with
the raw-header and display Merkle-root byte orders both
returned and named. Recorded honestly in the commit: the
public pending attestation is unsigned, so the receipt
detects omission against the sender's own records and is not
third-party non-repudiation; pending URIs are fetched only
over HTTPS from allowed calendar hosts, so a rewritten
receipt cannot point an upgrade at an internal address.

## The live measurement, as the commit records it

Measured live on 2026-12-17 with obvious test content only:
all four calendars answered HTTP 200 (137, 240, 261 and 185
bytes), three operator groups, proofs round-tripping
byte-identically, 44-byte calendar tips, and an upgrade
minutes later still HTTP 404 — so the Bitcoin branch was
covered offline and not observed live. One calendar's test
proof was kept as a labeled fixture so anyone can upgrade
that same leaf later. 352/352 tests in the commit message
(19 new, all offline); 352 test functions in the tree,
counted again for this record.

## What it did not do

It joined no flow: nothing signed could be anchored with it
until round 196, and no verifier consumed its receipt until
round 197. It is one-sided in any case — no freshness
commitment, so never the section-8 window — and a pending
promise is not proof of time. No live section-8 anchor, no
adoption, no independent review of the code.

## Sources

- Commit `e54775e` and its full message;
  `proof-of-concept/OTS_ANCHOR.md` as created there.
