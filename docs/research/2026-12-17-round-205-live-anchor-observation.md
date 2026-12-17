# Round 205 — the live calendar Bitcoin branch, observed (2026-12-17)

Post-v1.0 maintenance, read-only. Round 195 submitted an
obvious test digest to the four public OpenTimestamps calendars
and kept alice's pending proof as a labelled fixture precisely
so the real continuation could be observed when the batch was
mined; rounds 195 and 197 record HTTP 404, still pending, and
every status since has said the live Bitcoin branch had not
been observed. This round asked again. Nothing was submitted,
broadcast or paid for, no account or identity was used, and no
new service was touched: one GET of the commitment that
calendar itself produced, then public headers from the same
read-only API `fetch_real_headers.py` already uses.

Current documents and status are deliberately not edited here;
the round that announces this batch owns those words, and until
it does, `OTS_ANCHOR.md` still says "not yet observed" of a
branch this log and its vectors now pin.

## What was observed, exactly

The test digest is `29753d6f…b2a269`, the SHA-256 of the
obvious test string spelled out in `test_ots_anchor.py`,
recorded as submitted 2026-12-17T17:17:11+00:00 by the local
clock's unproven claim. Only alice's pending proof was kept in
the repository — the other three calendars' proofs and pending
commitments were recorded nowhere, checked by searching the
tree — so only alice could be re-asked. Recovering the others
would mean submitting the digest again, which this round would
not do and did not need.

At 2026-12-17T23:31:08+00:00, `GET /timestamp/<the 44-byte
pending commitment>` on alice answered HTTP 200, 1,035 bytes,
SHA-256 `191eed44…b1a1f` (verbatim in the vector file, URL
included). Spliced at the pending leaf by the project's own
`ots_anchor.upgrade()` and replayed offline, the proof is
1,116 bytes, 77 operations (44 SHA-256, 18 prepend, 15 append),
round-trips byte-identically through the serializer, and ends
in exactly one attestation: Bitcoin, height **980581**,
commitment `b67dad3e…332a2` in header byte order. The client
alone still reports `bitcoin_attested_unverified` and
`anchored: False`, as designed — it checked no header.

The public tip observed at 23:31:27+00:00 was 980600, nineteen
heights past the attested block. Headers were then fetched
read-only (23:32:01 to 23:34:24+00:00) for exactly the design's
coverage, no more: 979574..980587 consecutive — the checkpoint
below through the attested height plus the six confirmations
the strict verifier waits for — plus 977760, the previous
difficulty period's first block, because the 979776 retarget
falls inside that span.

## Checked against a checkpoint older than the submission

The easy checkpoint would have been circular: a hash taken
from the same fetch that brought the headers proves only that
the fetch agrees with itself. The repository already held a
better one. The checkpoint is height 979574, hash
`00000000000000000000d88b…dcb4480`, from the frozen
2026-12-10 real-header vector — a week before the test digest
existed — and the header fetched this round at that height is
byte-identical to the frozen one, pinned by test.

Against those headers and that checkpoint, the strict
verifier's attestation core (`_check_bitcoin_attestation` in
`signed_bundle_verifier.py`) returns `checked`: one linked,
proof-of-work-checked, difficulty-schedule-conforming chain
over the whole checkpoint span, the 979776 retarget exact, and
the replayed commitment equal to bytes 36:68 of the header at
980581, block hash `000000000000000000010009…43aff1`. The
height is the hard bound. The stamps, with miner slop: block
stamp 2026-12-17T20:40:14+00:00 (3 h 23 min after the recorded
submission claim — a calendar batch on its own schedule, not
a latency promise), median-time-past 19:46:49+00:00, delayed
reading at +6 20:42:32+00:00. The PoC's median equals the
`mediantime` the public API reported for both real blocks, as
in the 2026-12-10 vectors.

Honest edges of that check. This project ran no node: the
headers are a public API's, and the checkpoint hash is the
trust root a reader must confirm out of band against their own
node — if it matches, chain identity transfers through the
checked span; the tests cannot confirm it for them. The period
start at 977760 is not linked into the span by consecutive
headers; its own proof of work is checked by test and its
stamp feeds a retarget the schedule check then requires
exactly, which is evidence, not linkage. And the vector ends
at +6 by design: nineteen heights of depth were observed at
the tip, six are pinned.

## What this proves, and what it still does not

Proved: the client's wire format, strict parser, upgrade
splice and replay work on a real public-calendar Bitcoin path,
not only synthetic ones; the strict verifier's header,
checkpoint, work and schedule code accepts a real calendar
block; and the committed 32 test bytes existed no later than
block 980581, given the checkpoint.

Not proved, and still unobserved: a live *signed* anchor. The
anchored bytes are a hash of a test string, not a message and
not the signature-bound leaf `cronohash.py anchor` submits, so
the full `verify-signed` cannot honestly be run on them — its
attestation core is what was exercised, and that core's reason
text, which speaks in its caller's context, is not asserted by
the tests. Section 8 has still never been anchored live, in
either bundle; there is no freshness commitment here, so the
bound is one-sided and no window follows. One calendar of four
was observed, not two independent groups. No instant, no
person, no sending, delivery or truth, no adoption, no
independent review. A pending promise elsewhere is still a
promise.

The alternative considered — an old public receipt of someone
else's, verified against public headers — was not needed once
our own leaf was mined, and would have proved less with more
questions: provenance and licence of a third party's file,
content known only by its claim, and the detached `.ots` form
this client deliberately does not read. Our own test digest
has clear provenance, no personal data and no licence
question; block headers are 80-byte public facts anyone can
compare with their own node.

## Defect found by the real vectors, reproduced before fixing

`confirmations_in_own_headers` counted mere presence past the
checked span. Chain, work and schedule are scoped to the span
(round 20's rule: headers outside it are not evidence), but
the count walked every height present: twenty all-zero headers
appended to the real vectors turned six checked confirmations
into twenty-six in a `checked` verdict. The status was never
wrong — six worked confirmations were required either way —
but the number a reader would quote was. Fix, minimal: the
count is the checked span's own depth, every height of which
is present, consecutive, linked and worked. Pinned by test on
the real vectors; this is the only core change in the round.

## Verification

Five new offline tests in `test_live_anchor_vectors.py` over
`test-vectors/live-anchor-2026-12-17.json` (the verbatim
continuation and 1,015 headers, 206 KB): the replay and
round-trip, the strict check with its times and the mediantime
cross-check, the same commitment one block earlier and one bit
flipped both `false`, five confirmations or a missing period
start both `present_unchecked` in those words, and the
zero-header tail inflating nothing. No test touches the
network; the transport is injected and the one GET it records
is the one this round made live. Full suite in the commit
message. FE3/FE4, every format and the section-8 path
unchanged; a maintenance round, so no version movement here.

## Still open

A live signed sidecar end to end and a live section-8 anchor
(both need a submission this round was not allowed to make),
the other three calendars' continuations (unrecorded
commitments, not recoverable read-only), no delivery receipt
or Full verdict in the production verifier, no adoption,
independent review or real-world mail diversity, English
command line, HTML-only mail rejected.
