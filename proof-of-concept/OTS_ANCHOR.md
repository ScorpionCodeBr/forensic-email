# OpenTimestamps public anchor — opt-in client (`ots_anchor.py`)

The reference-implementation half of ARCHITECTURE.md §5.4 (Bitcoin via
OpenTimestamps) and IMPLEMENTATION.md §4.1 point 5 (at least two
independent calendars), as a standard-library module. Since v1.1.0 it
is wired into exactly one flow, `cronohash.py anchor` /
`anchor-upgrade`, and nowhere else: importing, parsing and status do no
network I/O, signing and verifying never touch the network, and the
network is reached only when a person runs one of those two commands,
reads what it says will leave and to where, and confirms.

```bash
python3 cronohash.py anchor message.eml.cronohash.json          # asks first
python3 cronohash.py anchor-upgrade message.eml.cronohash.json  # hours later
python3 cronohash.py verify message.eml message.eml.cronohash.json  # offline
```

The CLI submits 32 bytes, the signature-bound leaf payload
`SHA-256(digest || signature)` (ARCHITECTURE.md §5.1), as it stands:
no `0x00` batch-leaf hashing, because no batch tree of §5.2 is being
built, and not the raw digest, which is a payload in no mode — a key
obtained later could sign a raw hash anchored today, and Forensic-Lite,
which has no signature, anchors its own tagged payload
`SHA-256("FE-LITE-1" || 0x00 || H)` and claims existence of the
committed form and nothing about who (ARCHITECTURE.md §8.1). This
client submits whichever 32 bytes its caller gives it and cannot tell
one payload type from another, which is exactly why the type is
recomputed from the artifacts at verification and never read off a
receipt. It keeps the
receipt in a sidecar, `<bundle>.ots.json`, naming the bundle digest and
the commitment. The bundle format does not change, so old bundles and
unanchored bundles verify exactly as before; `verify` recomputes the
commitment, replays the proof bytes offline, refuses a receipt for
another digest, and reports `pending` as a promise and
`bitcoin_attested_unverified` as an unchecked attestation — never a
proved time. What the CLI anchor is not: the HASH_TIME_BINDING.md §8 issuance form, in either bundle. It carries
no freshness commitment, so even a header-checked result is one-sided,
existence no later than the block. The two-sided window belongs to the
issuance bundles — `cronohash-bundle/1` over the FE3 triple, names and
types unbound, and `cronohash-bundle/2` over the raw message under FE4
with `B_F` in the digest and the full production checks
(ARCHITECTURE.md §7, `FE4.md`) — neither of which has been run against
a live chain: no issuance anchor transaction has been broadcast by this
project, the math is verified on frozen real headers and a locally
mined regtest chain, and there is no adoption or independent review.
A calendar sidecar is not a substitute for either bundle, and a
pending promise is not an anchor in any of them. Since v1.2.0
`production_verifier.py verify-signed` (`signed_bundle_verifier.py`)
does consume the sidecar, against the verifier's own headers, proof of
work, difficulty schedule and checkpoint -- see below; this client
itself still checks no header.

```python
import ots_anchor
receipt = ots_anchor.submit(root_32_bytes)          # network, explicit
receipt = ots_anchor.upgrade(receipt)                # network, hours later
verdict = ots_anchor.status(receipt, root_32_bytes)  # offline, always
checks  = ots_anchor.bitcoin_commitments(receipt, root_32_bytes)
```

Receipts and verdicts are plain JSON-serialisable dicts
(`cronohash-ots-receipt/1`): digest, local submission time, and per
calendar the URL, operator group, HTTP status and the verbatim proof
bytes in base64 with a corruption checksum.

## What it proves — and what it does not

| Claim | Verdict |
|---|---|
| The committed bytes existed **no later than** the anchoring block | **Yes** — once, and only once, the production verifier matches the replayed commitment to a header it proof-of-work-checked itself (ARCHITECTURE.md §5.7; block time is accurate to hours, median-time-past is the conservative bound) |
| An exact sending time | **No.** The message may have existed any time before the batch. Report the window, never a "sent at" instant |
| Which person sent anything | **No.** A hash has no author. At most, the signature-bound payload (§5.1) shows those signature bytes existed by then, and a Lite payload shows not even that; key possession is not personal authorship |
| Delivery, reading, truth, intent | **No** |
| A pending attestation is an anchor | **No.** It is a calendar's promise (§4.1 point 3). This module has no `anchored` state at all: `pending` → `bitcoin_attested_unverified` is as far as it goes |

## Where verification honestly stops

The public OpenTimestamps format has no standalone spec; the reference
implementation is authoritative (`calendar.py` for POST `/digest` and
GET `/timestamp/<hex commitment>` with `Accept:
application/vnd.opentimestamps.v1`
<https://sources.debian.org/src/python-opentimestamps/0.4.2-1/opentimestamps/calendar.py/>;
`core/op.py`, `core/notary.py`, `core/timestamp.py`, `core/serialize.py`
for operation tags, 8-byte attestation tags, varuint/varbytes and the
0xff-fork grammar, summarised at
<https://zatona.dev/blog/rfc-3161-vs-opentimestamps>). A Bitcoin
attestation deliberately carries **only a block height**, so that no
client can cheat by trusting supplied header data.

`cronohash.py verify` inherits that stop exactly: it shows the state,
the heights and the commitments to check, and declares no time proved.

Since v1.2.0 the stop is no longer the end of the road:
`production_verifier.py verify-signed` (`signed_bundle_verifier.py`)
checks the FE4 bundle end to end and this sidecar against the
verifier's own SPV header file (its node's 80-byte headers, never
fetched by this code, never accepted from the presenter or a calendar),
reusing merkle_demo's chain, proof-of-work, difficulty-schedule and
checkpoint checks over the whole checkpoint span. Coverage is explicit:
ten blocks before the attestation, six confirmations past it, the
checkpoint span consecutive, and a difficulty period's first block for
any boundary inside; updating is appending newer headers. Outside
coverage the attestation is present but unchecked, in those words;
inside it, a commitment that is not that block's Merkle root is false
and rejects. Checked, the leaf existed no later than that block --
height hard, time readings with block-stamp slop, one-sided, no
freshness, not the HASH_TIME_BINDING.md section-8 window, never an instant or a person.
Pending stays a promise however it is labeled, and
`--require-checked-anchor` refuses anything shorter. Offline-tested
with mined regtest-format headers and mocked calendars, and the
attestation core has checked one real live calendar block -- the
unsigned test leaf below, height 980581. The full `verify-signed` has
still never run on a live signed sidecar, because no signed leaf has
been anchored live, and section 8 has never been anchored live at all.

This client therefore proves, alone and offline: the proof bytes parse
strictly (no trailing bytes, no non-minimal varuints, capped sizes),
and replaying every operation from the submitted digest ends at exact
32 bytes per Bitcoin attestation. It does **not** fetch headers, check
proof of work, the difficulty schedule, median-time-past or continuity
with a checkpoint. That is `production_verifier.py`'s job, with the
verifier's own pinned checkpoint and SPV headers — never a header
supplied with the bundle or by a calendar. Integration trap, already
handled in `bitcoin_commitments()`: the commitment is in raw header
byte order (bytes 36:68), while `merkle_demo.parse_block_header`
returns `merkle_root` reversed; both spellings are returned, named.

Also not implemented, deliberately: detached `.ots` file read/write
(interoperability with the reference `ots` CLI), Litecoin verification
(parsed and reported as `litecoin_attested_unverified`, matching
ARCHITECTURE.md §5.4's candidate status), Keccak-256 operations
(`hashlib.sha3_256` is FIPS SHA-3, not Keccak; refused rather than
guessed — public Bitcoin calendar paths do not use it), SHA-1 and
RIPEMD-160 operations (recognised and refused since v1.4.0's internal
adversarial audit: a hand-built 160-bit step replayed to a checked
anchor, and demonstrated SHA-1 chosen-prefix collisions reopen exactly
the equivocation the SHA-256 signature-bound leaf exists to prevent;
the honest cost is that a proof some other client built with such a
step no longer verifies here, and no receipt this project recorded
carries one), and any automatic retry or scheduling.

## Trust in the calendars

Liveness only: that they submit the batch promptly and return the path.
They cannot backdate (the chain will not contain it) or alter an
anchored root (the replayed path would stop matching the header). They
can omit or delay, which is why submission requires answers from at
least two **independent operator groups** by default — alice and bob
are both run by the OpenTimestamps project, so alice+bob alone is
refused; the default set adds finney (eternitywall.com) and
btc.calendar.catallaxy.com
(<https://deepwiki.com/lacrypta/typescript-opentimestamps/3.1-creating-timestamps>).
One calendar timing out or answering garbage is recorded and never
aborts the others.

One correction to a natural reading of IMPLEMENTATION.md §4.1 point 3:
in the public format the pending attestation is **unsigned** — no
calendar key signs the submission receipt. Keeping it lets the sender
detect omission against its own records; it is not third-party
non-repudiation that a calendar received anything. The receipt's
`proof_sha256` is likewise a corruption checksum, not a signature, and
`submitted_at` is the local clock's unproven claim.

Pending URIs come out of proof bytes, so `upgrade()` fetches them only
over HTTPS and only if the host is an allowed calendar: a rewritten
receipt pointing at an internal address gets a recorded refusal, not a
request. Two holes there were real until v1.4.0, reproduced before
fixing: the receipt's own calendar entries were added to the allowed
list, so a receipt relabelled to an attacker host *and* pointed there
authorised itself -- only the caller's calendar list authorises a host
now, and a custom calendar must be named again to be upgraded -- and
the default opener followed redirects anywhere, so redirects now stay
on the named host over HTTPS. Offline corroboration was the same shape
of error: every distinct calendar *label* counted as an independent
operator group, so one proof copied under ten invented hosts reported
ten groups; only recognised groups count now, and even a known label
is only a label -- nothing offline proves that operator answered. That
audit is internal, not independent, and says so.

## Cost and privacy

Zero marginal cost to the submitter: calendars batch thousands of
digests into one Bitcoin transaction they pay for. That subsidy is a
liveness assumption about volunteers, not a law of nature — the fee
policy discussion in IMPLEMENTATION.md §4.1 still applies to any
deployment that needs guarantees, and a calendar that stops paying
shows up here as proofs that stay `pending`.

Only the raw 32 bytes are sent (plus, on upgrade, the commitment the
calendar itself produced). The calendar still learns the digest, the
source IP and the timing. Submit the Merkle root `R` — a commitment to
salted leaf payloads (§5.1: signature-bound, receipt, or Lite, never a
raw `H`), from which no message can be
recovered, and guessed only by whoever holds the salt and the headers,
at one SHA-256 per candidate body (round 14; the salt stops whoever
lacks it, nobody else) — never content, never an unsalted hash of
guessable content, and never a per-message hash when a batch root will
do (a lone hash also leaks that *something* was anchored at that
moment from that address). The CLI is the case where no batch exists —
one person, one signed message, no anchor service — so it submits the
per-message signature-bound payload, which is safe as a commitment
against the calendar (the digest inside it is salted with 32 random
bytes that never leave, so a calendar holding neither salt nor headers
can guess no content from it — a salt-holder can, round 14, which is
why the bundle is confidential even though these 32 bytes are not) and leaky as metadata in exactly
the way above. The command prints that leak, the IP address and the
timing included, before it asks; a deployment with a batch must submit
the root instead, and this paragraph is why. The reference client additionally fudges
file digests with a random nonce before submission; this client anchors
the root directly so the bundle's `H → leaf payload → proof → R → block`
chain stays
literal, which is safe exactly because `R` is already a salted batch
commitment. Do not reuse this module to anchor raw document hashes
without reconsidering that trade-off.

## Live measurement, 2026-12-17

Test content only: SHA-256 of an obvious test string
(`29753d6f…b2a269`, spelled out in `test_ots_anchor.py`), submitted
2026-12-17T17:17:11+00:00. All four calendars answered HTTP 200 with a
single pending attestation each — alice 137 bytes, bob 240, finney 261,
catallaxy 185 — three independent operator groups, every proof parsing
strictly and round-tripping byte-identically through the serializer.
Real calendar tips commit to 44 bytes (4 prepended + 32 + 8 appended),
not 32. An immediate upgrade round, and another minutes later, got
HTTP 404 from all four (batch not yet mined): state stayed `pending`,
promises kept untouched, errors recorded. First contact also measured
why the default timeout is 30 s: all four initially held `POST /digest`
past 15 s, then answered in about 1–2 s on retry.

At that point the Bitcoin branch had not been observed -- calendars
anchor on their own schedule and confirmations take hours; a read-only
re-check inside the first hours got HTTP 404 again, state still
`pending`. Alice's verbatim test proof was kept as a labeled fixture in
`test_ots_anchor.py` precisely so the same pending leaf could be
upgraded later and the real continuation observed, never invented.

## The branch, observed (2026-12-17, round 205)

It was mined. Read-only -- nothing submitted, broadcast or paid for, no
account or identity -- one GET of the commitment alice itself had
produced answered HTTP 200 at 2026-12-17T23:31:08+00:00, 1,035 bytes.
Only alice's pending proof had been kept, so only alice could be
re-asked: **one calendar of four**, the other three continuations not
recoverable read-only. Spliced at the pending leaf by this project's
own `upgrade()` and replayed offline, the proof is 1,116 bytes, 77
operations, round-trips byte-identically, and ends in exactly one
attestation: Bitcoin, height **980581**. The client alone still reports
`bitcoin_attested_unverified`, as designed -- it checked no header.

The strict verifier's attestation core then checked it `checked`
against headers fetched read-only for exactly the design's coverage
(979574..980587, plus 977760 for the 979776 retarget) and a
**non-circular checkpoint**: height 979574 from the frozen 2026-12-10
real-header vector, a week before the test digest existed, the fetched
header there byte-identical to the frozen one. One linked,
work-checked, schedule-conforming chain over the whole span, the
retarget exact, the replayed commitment equal to bytes 36:68 of the
header at 980581. The height is the hard bound; the stamps carry miner
slop (block stamp 20:40:14+00:00, 3 h 23 min after the recorded
submission claim -- a calendar batch on its own schedule, not a latency
promise). This project ran no node: the headers are a public API's, and
the checkpoint hash is the trust root a reader must confirm out of band
against their own node. Six confirmations are pinned; nineteen heights
of depth were observed at the tip. The real vectors also found a defect,
reproduced before fixing: confirmations counted mere header presence
past the checked span, so twenty all-zero headers turned six checked
confirmations into twenty-six; the count is now the checked span's own
depth.

What that proves: the wire format, strict parser, upgrade splice and
replay work on a real public-calendar Bitcoin path, the header,
checkpoint, work and schedule code accepts a real calendar block, and
the committed 32 test bytes existed no later than block 980581, given
the checkpoint. What it does not: a live *signed* anchor. The anchored
bytes are a hash of a test string, not a message and not the
signature-bound leaf, so the full `verify-signed` cannot honestly run
on them; section 8 has still never been anchored live, there is no
freshness commitment here, the bound is one-sided and no window follows,
one calendar is not two independent groups, and there is no instant, no
person, no sending or delivery, no adoption, no independent review. A
pending promise elsewhere is still a promise. Vectors:
`test-vectors/live-anchor-2026-12-17.json`, five offline tests in
`test_live_anchor_vectors.py`; no test touches the network.
