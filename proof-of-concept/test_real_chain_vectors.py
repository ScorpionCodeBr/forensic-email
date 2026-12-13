"""Tests for the CronoHash §8 math against REAL Bitcoin mainnet headers.

The vector file `test-vectors/real-headers-2026-12-10.json` holds 40
consecutive real headers (blocks 979535..979574, fetched 2026-12-10
from the public blockstream.info Esplora API — see
`fetch_real_headers.py`). Every block hash in it was verified against
its reconstructed 80-byte header at fetch time; these tests re-check
that offline, then run the PoC's §8 functions on the real chain.

Why this file exists: rounds 6-7 implemented §8 against a simulated
chain — regular 10-minute spacing, no miner behaviour. Real headers
are irregular: this window contains two blocks stamped *earlier* than
their predecessor (979559 by 71 s, 979567 by 316 s), and MTP lags the
raw block time by 1002-4369 s. The tests below check that the §8 math
holds on that real data — including the cross-check that caught the
round-8 off-by-one: the PoC's MTP must equal the `mediantime` Bitcoin
Core reports for the same block, and the real low-stamped anchor
979567 must still verify an honest claim that the raw-timestamp rule
refutes.

The vector file is frozen and dated: if it is regenerated for a
different window, the pinned heights in these tests must be updated
with it. No network is needed to run these tests.
"""

import hashlib
import json
import secrets
from pathlib import Path

from merkle_demo import (
    anchor_root,
    anchor_time,
    author_sign,
    bind_signature,
    freshness_record,
    median_time_past,
    merkle_proof,
    merkle_root,
    message_hash,
    verify_issued_message,
    verify_header_chain,
    verify_issuance_window,
    verify_time_claim,
)

VECTOR_FILE = Path(__file__).resolve().parent / "test-vectors" / "real-headers-2026-12-10.json"


def _load():
    data = json.loads(VECTOR_FILE.read_text())
    assert data["chain"] == "bitcoin"
    blocks = data["blocks"]
    chain = [
        {"height": b["height"], "hash": bytes.fromhex(b["hash"]),
         "time": b["time"], "prev_hash": bytes.fromhex(b["prev_hash"]),
         "merkle_root": bytes.fromhex(b["merkle_root"]),
         "header_bytes": bytes.fromhex(b["header_hex"])}
        for b in blocks
    ]
    return data, blocks, chain


def _decode_header(header_hex: str) -> dict:
    raw = bytes.fromhex(header_hex)
    assert len(raw) == 80
    return {
        "version": int.from_bytes(raw[0:4], "little"),
        "prev_hash": raw[4:36][::-1].hex(),
        "merkle_root": raw[36:68][::-1].hex(),
        "time": int.from_bytes(raw[68:72], "little"),
        "bits": int.from_bytes(raw[72:76], "little"),
        "nonce": int.from_bytes(raw[76:80], "little"),
        "hash": hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex(),
    }


def test_vector_headers_reproduce_their_block_hashes():
    # Every stored header, re-derived from its own bytes, must hash to
    # the block id — the vector file is self-authenticating and does
    # not need the API to be trusted.
    data, _, _ = _load()
    assert len(data["blocks"]) == 40
    for b in data["blocks"]:
        decoded = _decode_header(b["header_hex"])
        assert decoded["hash"] == b["hash"], b["height"]
        assert decoded["time"] == b["time"], b["height"]
        assert decoded["prev_hash"] == b["prev_hash"], b["height"]
        assert decoded["merkle_root"] == b["merkle_root"], b["height"]


def test_vector_chain_links():
    data, _, _ = _load()
    blocks = data["blocks"]
    assert [b["height"] for b in blocks] == list(range(979535, 979575))
    for prev, cur in zip(blocks, blocks[1:]):
        assert cur["prev_hash"] == prev["hash"], cur["height"]


def test_real_timestamps_are_irregular():
    # Real miner behaviour the simulation does not model: two blocks
    # in this window are stamped earlier than their predecessor.
    data, _, _ = _load()
    blocks = data["blocks"]
    non_mono = {b["height"]: b["time"] - p["time"]
                for p, b in zip(blocks, blocks[1:]) if b["time"] < p["time"]}
    assert non_mono == {979559: -71, 979567: -316}
    lags = [b["time"] - b["mediantime"] for b in blocks]
    assert min(lags) == 1002 and max(lags) == 4369  # MTP lags real time, varying


def test_poc_mtp_matches_core_mediantime_on_real_headers():
    # The round-8 off-by-one, caught by these vectors: the PoC's MTP
    # must equal the `mediantime` Bitcoin Core reports for the same
    # block — i.e. the median of the 11 blocks ENDING at the height,
    # inclusive. (Before the fix the PoC computed the median of the
    # 11 blocks BEFORE the height and disagreed with Core by one
    # block on every height in the window.)
    _, _, chain = _load()
    data, _, _ = _load()
    for b in data["blocks"][10:]:
        assert median_time_past(chain, b["height"]) == b["mediantime"], b["height"]


def test_poc_mtp_matches_independent_median_on_real_headers():
    # Same check, computed independently in the test from the raw
    # times rather than through the PoC function.
    _, blocks, chain = _load()
    times = [b["time"] for b in blocks]
    for i, b in enumerate(blocks):
        if i < 10:
            continue
        expected = sorted(times[i - 10:i + 1])[5]
        assert median_time_past(chain, b["height"]) == expected, b["height"]
        assert b["mediantime"] == expected, b["height"]


def _honest_real_issuance(h_f=979550, gap=6, claimed_offset=3600):
    """Build an honest §8 bundle on real headers; returns (leaf, proof, anchor, freshness, S, chain)."""
    _, blocks, chain = _load()
    by_h = {b["height"]: b for b in blocks}
    freshness = freshness_record(chain, h_f)
    b_f = bytes.fromhex(freshness["block_hash"])
    salt = secrets.token_bytes(32)
    headers = {"from": "a@example.com", "to": "b@example.com", "subject": "Test"}
    h = message_hash("Approved.", headers, [], salt, freshness_block_hash=b_f)
    key = secrets.token_bytes(32)
    sig = author_sign(key, h)
    leaf = bind_signature(h, sig)
    leaves = [leaf] + [secrets.token_bytes(32) for _ in range(7)]
    root = merkle_root(leaves)
    h_a = h_f + gap
    anchor = anchor_root(root, block_time=by_h[h_a]["time"], block_height=h_a)
    s = freshness["time"] + claimed_offset
    return leaf, merkle_proof(leaves, 0), anchor, freshness, s, chain


def test_issuance_verifies_on_real_headers():
    leaf, proof, anchor, freshness, s, chain = _honest_real_issuance()
    # Round 19: the anchor here is fictional by construction (real
    # timestamps, but no anchor tx was mined into these real blocks),
    # so the inclusion check is explicitly off for this measurement.
    # On a real bundle it is mandatory and on by default.
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain,
                                require_anchor_inclusion=False)
    assert res["ok"], res["reason"]
    assert res["gap_blocks"] == 6
    assert res["freshness_checked_against_chain"] is True
    assert res["anchor_time_delayed"] is True
    f, a = res["window"]
    # Real window: 6953 s (115 minutes) — inside the spec's ~1-2 h
    # reference window, computed from real timestamps rather than
    # regular ones. (Under the pre-round-8 MTP definition the same
    # window came out at 110 min; both endpoints moved by one block
    # when the definition was pinned to Core's `mediantime`.)
    assert a - f == 6953
    assert f <= s <= a


def test_2010_claim_fails_issuance_on_real_headers():
    leaf, proof, anchor, freshness, s, chain = _honest_real_issuance()
    old_claim = 1_276_000_000  # ~June 2010
    assert verify_time_claim(old_claim, anchor)  # basic form: consistent
    res = verify_issuance_window(old_claim, freshness, anchor, chain)
    assert not res["ok"]
    assert "precedes the freshness time" in res["reason"]


def test_late_anchor_fails_issuance_on_real_headers():
    _, blocks, chain = _load()
    by_h = {b["height"]: b for b in blocks}
    leaf, proof, anchor, freshness, s, chain = _honest_real_issuance()
    late = anchor_root(bytes.fromhex(anchor["root"]),
                       block_time=by_h[979557]["time"], block_height=979557)
    res = verify_issuance_window(s, freshness, late, chain)
    assert not res["ok"]
    assert "G_max" in res["reason"]


def test_real_low_stamped_anchor_verifies_honest_claim():
    # Block 979567 is stamped 316 s EARLIER than its predecessor
    # 979566 — a real low stamp from mainnet, not a simulation.
    # Take it as the anchor (freshness 6 blocks earlier, honest claim
    # 60 min after F): the raw-timestamp rule refutes the claim
    # (S exceeds the stamped anchor time by 615 s), while the
    # confirmation-delayed A verifies it — the delayed A sits 1064 s
    # above the raw anchor time, more than compensating the 316 s
    # deficit of the low stamp.
    _, blocks, chain = _load()
    by_h = {b["height"]: b for b in blocks}
    h_a, h_f = 979567, 979561
    assert by_h[h_a]["time"] - by_h[h_a - 1]["time"] == -316
    assert anchor_time(chain, h_a) - by_h[h_a]["time"] == 1064
    leaf, proof, anchor, freshness, s, chain = _honest_real_issuance(
        h_f=h_f, gap=6, claimed_offset=3600)
    assert s - by_h[h_a]["time"] == 615
    assert not verify_time_claim(s, anchor)  # raw rule: false rejection
    # Round 19: the anchor here is fictional by construction (real
    # timestamps, but no anchor tx was mined into these real blocks),
    # so the inclusion check is explicitly off for this measurement.
    # On a real bundle it is mandatory and on by default.
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain,
                                require_anchor_inclusion=False)
    assert res["ok"], res["reason"]
    assert res["anchor_time_delayed"] is True
    f, a = res["window"]
    assert a - f == 4049  # 67 minutes, inside the ~1-2 h reference window


def test_real_headers_form_one_valid_chain():
    # Round 20: the frozen real mainnet headers must pass the same
    # internal-consistency check the verifier now enforces
    # (consecutive heights, prev_hash linkage, BIP 113).
    _, _, chain = _load()
    ok, why = verify_header_chain(chain)
    assert ok, why


def test_real_headers_meet_proof_of_work_under_mainnet_ceiling():
    # Round 22: every frozen mainnet header's 80 bytes hash to its
    # block id, the stated fields match those bytes, and the hash
    # meets the nBits target under the mainnet pow-limit ceiling.
    # The same ceiling is what an easy-bits fabrication fails.
    from merkle_demo import (BITCOIN_POW_LIMIT_BITS, compact_target,
                             verify_header_pow)
    _, blocks, chain = _load()
    assert {b["bits"] for b in blocks} == {0x1701F0A3}
    ok, why = verify_header_pow(chain, compact_target(BITCOIN_POW_LIMIT_BITS))
    assert ok, why
    # A ceiling below the chain's actual target rejects: the ceiling
    # is the verifier's statement of which chain it means to check.
    ok, why = verify_header_pow(chain, compact_target(0x1701F0A3) - 1)
    assert not ok and "ceiling" in why
    # Wired into issuance verification on the real headers.
    leaf, proof, anchor, freshness, s, chain = _honest_real_issuance()
    res = verify_issued_message(
        leaf, proof, anchor, freshness, s, chain,
        require_anchor_inclusion=False,
        pow_max_target=compact_target(BITCOIN_POW_LIMIT_BITS))
    assert res["ok"] and res["header_pow_checked"] is True, res
