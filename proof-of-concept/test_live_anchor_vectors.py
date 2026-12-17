"""The live calendar Bitcoin branch, frozen and rechecked offline.

Round 195 submitted an obvious test digest to the public calendars
and kept alice's pending proof as a fixture in ``test_ots_anchor.py``
precisely so the real continuation could be observed later.  Round
205 asked, read-only, for the commitment that calendar itself had
produced -- nothing was submitted -- and got the mined continuation:
one Bitcoin attestation at height 980581.  The verbatim continuation
and the public headers around it are in
``test-vectors/live-anchor-2026-12-17.json``; every test here runs
offline from those bytes, through an injected transport.

What this pins, and the line it does not cross.  The client's replay
of a real calendar path ends at the Merkle root of a real header, in
one linked, worked, difficulty-schedule-conforming chain continuous
with a checkpoint taken from the frozen 2026-12-10 vector -- a file
that predates the submission, not from the same fetch that brought
the headers, so the chain identity is not the fetch agreeing with
itself.  This project ran no node: the checkpoint hash is the trust
root a reader must confirm out of band, and the difficulty period
start at 977760 is work-checked alone, not linked into the span by
consecutive headers (its stamp feeds the 979776 retarget, which the
schedule check then requires exactly).

The anchored bytes are a hash of an obvious test string.  They are
not a message, not the signature-bound leaf ``cronohash.py anchor``
submits, and not a section-8 issuance, so the full
``verify-signed`` cannot honestly be run on them: what is exercised
is its attestation core, ``_check_bitcoin_attestation``, whose
reason text speaks in its caller's context and is therefore not
asserted here.  A live signed sidecar and a live section-8 anchor
remain unobserved, one calendar of four is all the fixture kept
(the other pending commitments were never recorded, and recovering
them would mean a new submission), and existence no later than a
block is never an instant, a person, sending or delivery.
"""

import base64
import hashlib
import json
from pathlib import Path

import ots_anchor as ots
import signed_bundle_verifier as sbv
from merkle_demo import compact_target, median_time_past, verify_header_pow
from production_verifier import CHAIN_POW_LIMIT_BITS, parse_headers_file
from test_ots_anchor import ALICE, LIVE_ALICE_PROOF_B64, LIVE_TEST_DIGEST

HERE = Path(__file__).resolve().parent
VECTOR = json.loads(
    (HERE / "test-vectors" / "live-anchor-2026-12-17.json")
    .read_text(encoding="utf-8"))
HEIGHT = 980581
COMMITMENT = ("b67dad3ea69346f7790e477d990ed4d784260fe53d866f4"
              "244f8dfca0cc332a2")


def _upgraded_receipt():
    """The pending fixture plus the frozen continuation, no network."""
    raw = base64.b64decode(LIVE_ALICE_PROOF_B64)
    continuation = base64.b64decode(
        VECTOR["calendar_get"]["continuation_b64"])
    assert hashlib.sha256(continuation).hexdigest() == \
        VECTOR["calendar_get"]["continuation_sha256"]
    assert len(continuation) == VECTOR["calendar_get"]["content_length"]
    receipt = {
        "format": ots.RECEIPT_FORMAT,
        "digest_hex": LIVE_TEST_DIGEST.hex(),
        "submitted_at": "2026-12-17T17:17:11+00:00",
        "calendars": [{
            "calendar": ALICE, "operator_group": "opentimestamps.org",
            "http_status": 200, "proof_b64": LIVE_ALICE_PROOF_B64,
            "proof_sha256": hashlib.sha256(raw).hexdigest()}],
        "failures": []}
    calls = []

    def transport(method, url, body, timeout):
        calls.append((method, url, body))
        return 200, continuation

    upgraded = ots.upgrade(receipt, transport=transport)
    # Exactly the one read-only GET round 205 made live.
    assert calls == [("GET", VECTOR["calendar_get"]["url"], None)]
    assert upgraded["calendars"][0]["upgrade_errors"] == []
    return upgraded


def _headers(extra=()):
    return parse_headers_file(list(VECTOR["headers"]) + list(extra))


def _checkpoint():
    frozen = json.loads(
        (HERE / "test-vectors" / "real-headers-2026-12-10.json")
        .read_text(encoding="utf-8"))
    last = frozen["blocks"][-1]
    assert last["height"] == 979574
    # The header fetched in round 205 at that height is byte-identical
    # to the one frozen a week earlier, before the test digest existed.
    fetched = next(h for h in VECTOR["headers"]
                   if h["height"] == last["height"])
    assert fetched["header_hex"] == last["header_hex"]
    return last["height"], bytes.fromhex(last["hash"])


def _check(height=HEIGHT, commitment=COMMITMENT, headers=None):
    bits = CHAIN_POW_LIMIT_BITS["bitcoin"]
    return sbv._check_bitcoin_attestation(
        {"height": height, "commitment_hex": commitment,
         "calendar": ALICE},
        _headers() if headers is None else headers,
        _checkpoint(), bits, compact_target(bits))


def test_real_continuation_replays_to_one_bitcoin_attestation():
    receipt = _upgraded_receipt()
    verdict = ots.status(receipt, LIVE_TEST_DIGEST)
    # The client alone still claims no anchor: no header was checked.
    assert verdict["state"] == "bitcoin_attested_unverified"
    assert verdict["anchored"] is False
    (commitment,) = ots.bitcoin_commitments(receipt, LIVE_TEST_DIGEST)
    assert commitment["height"] == HEIGHT
    assert commitment["merkle_root_header_bytes_hex"] == COMMITMENT
    assert commitment["merkle_root_display_hex"] == \
        bytes.fromhex(COMMITMENT)[::-1].hex()
    proof = base64.b64decode(receipt["calendars"][0]["proof_b64"])
    assert len(proof) == 1116
    tree = ots._parse_tree(proof, LIVE_TEST_DIGEST)
    assert ots._serialize_node(tree) == proof  # real bytes round-trip


def test_strict_core_checks_the_real_block_against_the_old_checkpoint():
    record = _check()
    assert record["status"] == "checked"
    assert record["block_hash_hex"] == (
        "000000000000000000010009d219061ae6bbe62983da13101d90981c6843aff1")
    # Height hard, stamps slop: 2026-12-17T20:40:14Z block stamp,
    # median-time-past 19:46:49Z, delayed reading at +6 20:42:32Z.
    # The digest was submitted 17:17:11Z by the local clock's
    # unproven claim; the block proves no later than itself, and
    # nothing here turns that into when anything was made or sent.
    assert record["block_time_unix"] == 1797540014
    assert record["median_time_past_unix"] == 1797536809
    assert record["delayed_anchor_time_unix"] == 1797540152
    assert record["confirmations_in_own_headers"] == 6
    for flag in ("header_chain_checked", "header_pow_checked",
                 "difficulty_schedule_checked", "checkpoint_checked"):
        assert record[flag] is True, flag
    # The PoC's median is the mediantime the public API reported for
    # the same real blocks, as in the 2026-12-10 vectors.
    headers = _headers()
    for height, mediantime in \
            VECTOR["headers_fetch"]["api_mediantime_observed"].items():
        assert median_time_past(headers, int(height)) == mediantime
    # The difficulty period start is not linked into the span; the
    # least a reader is owed is that its own work is real.
    bits = CHAIN_POW_LIMIT_BITS["bitcoin"]
    ok, _ = verify_header_pow(headers, compact_target(bits),
                              from_height=977760, through_height=977760)
    assert ok


def test_the_same_commitment_one_block_earlier_is_false():
    # Inside coverage, a real commitment at the wrong height is
    # false evidence, not a near miss: the checked result above is
    # the bytes matching, not the fixture being believed.
    assert _check(height=HEIGHT - 1)["status"] == "false"
    flipped = bytes([bytes.fromhex(COMMITMENT)[0] ^ 1]) \
        + bytes.fromhex(COMMITMENT)[1:]
    assert _check(commitment=flipped.hex())["status"] == "false"


def test_shallow_or_boundary_blind_coverage_stays_unchecked():
    entries = VECTOR["headers"]
    # Five confirmations past the block is not the six the design
    # waits for, however real the block is.
    shallow = parse_headers_file(
        [h for h in entries if h["height"] <= HEIGHT + 5])
    assert _check(headers=shallow)["status"] == "present_unchecked"
    # Without the previous period's first block the 979776 retarget
    # inside the checkpoint span is uncheckable, so nothing is called
    # schedule-conforming on faith.
    blind = parse_headers_file(
        [h for h in entries if h["height"] != 977760])
    record = _check(headers=blind)
    assert record["status"] == "present_unchecked"
    assert "977760" in record["reason"]


def test_unchecked_headers_past_the_span_inflate_no_confirmations():
    # Round 205 defect, reproduced on these vectors before fixing:
    # twenty all-zero headers past the checked span turned six
    # checked confirmations into twenty-six, because presence was
    # counted where linkage, work and schedule had been scoped out.
    zeros = [{"height": h, "header_hex": "00" * 80}
             for h in range(HEIGHT + 7, HEIGHT + 27)]
    record = _check(headers=_headers(zeros))
    assert record["status"] == "checked"
    assert record["confirmations_in_own_headers"] == 6
