# Round 202 — the receipt, decoupled; Full, in production (2026-12-17)

The slice the external audit left named and unclaimed
(AUDIT_RESPONSE.md, "What still does not exist"): no delivery
receipt and no Full verdict in the production verifier, because the
receipt composition lived inside `merkle_demo.verify_issued_bundle`,
coupled to the FE3 triple, and the regtest lab modeled no UTXO set,
so a receipt anchor beside the issuance anchor would have re-spent
the same mature coinbase on paper. Both halves are closed here, and
the second had to be closed first: a Full lab run on a chain
consensus would have refused is a demonstration of nothing.

## The UTXO set

`RegtestChain` now carries the set, outpoint to value, script,
height and coinbase flag, and every block is applied to a copy of it
before any header is mined. Coinbase and change outputs enter;
OP_RETURN outputs are unspendable and never do. Each non-coinbase
input must name an unspent output; no output is spent twice in one
transaction, one block or the chain; a coinbase is spendable only
100 blocks after its block; outputs may not exceed inputs; a second
coinbase-shaped transaction and a recreated outpoint refuse the
block. A refused block changes nothing — chain and set unchanged,
asserted in the test — because a double spend is a block that never
existed, not a mined one a verifier is asked to overlook. What
consensus allows, the set allows: a later transaction in a block
spending an earlier one's change. The coinbase pays the flat lab
subsidy and claims no fees, which consensus allows.

One anchor path, `anchor_leaf_on_chain`, funds every anchor from the
set — the smallest spendable output that leaves non-dust change, so
the issuance anchor spends the oldest mature coinbase and the
receipt anchor spends its change. The test states the outpoints:
receipt spent `<issuance txid>:1`, never the coin the issuance
spent. `mature_coinbase_utxo` gained the word that matters: unspent.
Before the set it returned the oldest mature coinbase whether or not
an anchor had already spent it, which is exactly how the second
anchor would have double-spent it.

Honest limit: scripts and signatures are still not modeled. The
builder Schnorr-signs; the chain does not check the signature. The
set proves the lab chain is UTXO-consistent, never that an
independent node accepted it, and fees beyond non-negativity,
halving and block weight remain unmodeled at lab heights.

## The receipt, decoupled without changing a signed byte

Rounds 29–32 — pinning whole, anchored claimed time, the 7-day
generic cap, the 24-hour server sub-cap — were extracted from
`verify_issued_bundle` into `verify_receipt_against_issued`, over
the digest and author leaf the caller recomputed. No rule moved and
no copy was made: the FE3 bundle verifier calls it, the FE4
production verifier calls it, and the rounds' own tests pass against
the extraction unchanged. That this was possible at all is round
26's design: the `FE-RECEIPT-3` payload binds status, signer role,
the 32-byte digest, the signature-bound author leaf, the recipient,
the key and the claimed time, and the FE3/FE4 tag is inside the
digest, so a receipt over one format's digest is a receipt over no
other format's message — tested, with the FE3 receipt anchored on
the real lab chain and refused by the FE4 bundle. The receipt format
itself is unchanged; nothing already signed changes meaning.

Two additions, both statement rather than new rules. A configured
checkpoint is now checked over the whole span from it through the
receipt anchor's delayed bound, linkage, proof of work and schedule
included, the way round 36 widened the issuance work checks: chain
identity through the issuance beside a tail nobody tied to the
checkpoint would be two chains sharing a verdict. And the result
names the signed status and role, the receipt leaf, whether the
receipt anchor was a real transaction, and the delayed bound itself.
`expected_receipt_status` may be None, and only then is the status
derived from the signed bytes.

## `cronohash-bundle/3`, and why not /2 plus an optional receipt

/3 is /2 plus exactly three mandatory fields — `receipt`,
`receipt_merkle_proof`, `receipt_anchor` — same exact nested shape,
same canonical hex, same trust-root refusal at every level, the
receipt anchor through the one strict-anchor rule the issuance
anchor uses. An optional receipt on /2 would make one format name
two modes, let a stripped receipt keep the stronger name, and reopen
the exact-shape discipline every format here is built on; a versioned
receipt sidecar beside /2 would add a second artifact to lose,
mismatch or present alone. /1, /2 and Lite keep rejecting a
presented receipt as unknown.

Full is narrow, the way Lite is narrow. The receipt must be a server
receipt — ARCHITECTURE.md §4.2 Level 1, which Full requires; a
client receipt is additional, privacy-sensitive, and a future
additive format, never a substitute, and a genuine anchored one is
tested refusing. It must claim a receipt time: a time-less signed
statement has no delay to cap. The signed receipt must be anchored
on the issuance chain under the issuance's own discipline — the
verifier's headers, a real transaction, linkage, work, schedule and
checkpoint through the delayed bound — inside the published caps,
which the bundle cannot widen (a presenter-supplied cap is a trust
root and rejects by name; the caps are not a CLI setting, any more
than K_A is). Every Full flag must be set or the ok is a rejection.

The verifier pins the server key and the recipient out of band
(`--receipt-key`, `--recipient`), and the expectation is enforced in
both directions. A /3 without the pins is a configuration error, exit
2, no verdict manufactured from the key and recipient the receipt
names itself. Any receipt pin beside /1 or /2 rejects that bundle: a
verifier who expected Full is never quietly handed Standard by a
presenter who stripped the fields. What cryptography cannot do is
stated rather than papered over: a bundle stripped whole and
presented with no receipt expectation is honestly /2, claiming no
delivery, because the issuance leaf — the §5.1 leaf Standard and
Full share, so a message anchored before any receipt existed can
still receive one — commits to no future receipt, and no verifier
detects an artifact nobody presented. The protection is at the claim:
no delivery claim survives stripping, a bad receipt present fails
closed, and an expectation stated is an expectation enforced.

Status may be pinned (`--expected-receipt-status`) or derived. A
signed non-delivery verifies as Full attesting non-delivery, in the
reason and in `proved`; relabelling the status byte is a signature
over other bytes, and a verifier crediting only delivery refuses the
genuine bounce. There is no reason code: `FE-RECEIPT-3` carries none,
the §4.3 machine-readable reason would be a `FE-RECEIPT-4`, and
inventing one beside the signed object — unsigned, presenter-written
— was the one option worse than naming the gap.

## What the cryptography does not catch, as a passing test

The lab delivers no mail to anyone. A lab server key signs
"delivered" anyway, anchors promptly, and every check passes. That
test asserts the ok and asserts the verdict's ceiling beside it: the
receipt is the signed attestation of whoever held the pinned server
key, bounded in time by its anchor, with the measured delay stating
the backdating room the claim kept (4,200 s in the honest lab run,
64,200 s still passing inside the cap, 124,200 s refused past the
24-hour server cap though inside the 7-day ceiling). Not delivery
observed, not a person reading, not identity, not independence from
the sender's operator — one operator can hold both keys, and only the
verifier's knowledge of whose keys it pinned can judge that; the
pinned recipient is likewise the verifier's pin checked against the
signed receipt, not an address derived from the covered headers. What
is caught: another key, however honestly anchored; another message,
another salt, another format; a claim before the send or after the
bound; replay onto another bundle, another anchor, another chain, or
the same receipt re-anchored past its cap; a tampered tail past the
issuance checkpoint, which breaks Full and only Full; the simulated
stand-in transaction; nested trust roots, a `confirmations` snapshot
on the receipt anchor, a second hex encoding, a declared mode, and a
hostile recipient string, which the verdict never echoes unpinned and
prints ASCII-escaped when pinned (rounds 199–200).

## Verification

Fourteen new tests in `test_receipt_full.py`; full suite and the
clean-copy user run in the commit message. The lab emits and verifies
as a person would: `acceptance_lab.py emit-full` writes the bundle
and headers, says no mail was delivered, and prints the exact
`production_verifier.py verify` command, which the test runs as
printed (exit 0; exit 2 without the pins; exit 1 crediting only the
other status). `run-full` shows the heights and the two outpoints.
FE3/FE4 hashes, `FE-RECEIPT-3`, /1, /2 and Lite unchanged in meaning;
the one behavior change beside the new format is the lab chain
refusing blocks it used to mine — double spends, immature or ghost
inputs — which no honest lab run ever produced.

## Still open

A client (Level 2) receipt in production, as an additive format with
its privacy rules; a non-delivery reason code under a new receipt
tag; intra-tenant independence judged from anything but the
verifier's own knowledge of its pins; section 8 never anchored live,
in any format — the receipt anchor is a locally mined regtest
transaction, and fees, congestion and a real server's batching remain
unmeasured; script and signature validation in the lab chain; no
adoption, no deployment, no independent code audit, no mail client.
Possession is not identity, and an attestation is not an observation,
in every mode and every verdict.
