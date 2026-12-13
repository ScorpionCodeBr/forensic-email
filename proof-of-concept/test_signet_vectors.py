"""Tests for the CronoHash §8 math against REAL Bitcoin Signet headers.

The vector file `test-vectors/signet-headers-2026-12-11.json` holds 40
consecutive real Signet headers (blocks 334609..334648, fetched
2026-12-11 from the public blockstream.info Esplora API for Signet —
see `fetch_signet_headers.py`). Every block hash in it was verified
against its reconstructed 80-byte header at fetch time; these tests
re-check that offline, then run the PoC's §8 functions on the real
Signet chain.

Why Signet vectors, when mainnet vectors already exist (research
round 8)? Signet is the chain the live §8 issuance lab will actually
use — the local Signet node cannot sync in this sandbox (its P2P is
blocked at the egress proxy; see the research log) and the public
Esplora API is the working read path. More importantly, the §8
reference window ("about one to two hours") assumes mainnet's roughly
10-minute blocks. Signet's block production is burstier — blocks
signed by a signer can arrive seconds apart or after long gaps — so
the same G_max = 6 blocks spans a different wall-clock width, and MTP
lags real time by a different amount. These tests pin what Signet
actually does: gaps from 4 s to 1800 s (mean 640 s), MTP lag 867–5192 s
(mean 3125 s), and a gap-6 issuance window of 8145 s (136 min) —
wider than the mainnet reference, because Signet blocks are slower
on average in this window. The window is still a narrow, publicly
checkable interval; its wall-clock width is whatever the chain did,
and the verifier reports the measured [F, A], never an assumed width
(see HASH_TIME_BINDING.md §8.3).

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

VECTOR_FILE = Path(__file__).resolve().parent / "test-vectors" / "signet-headers-2026-12-11.json"


def _load():
    data = json.loads(VECTOR_FILE.read_text())
    assert data["chain"] == "signet"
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


def test_signet_vector_headers_reproduce_their_block_hashes():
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


def test_signet_vector_chain_links():
    data, _, _ = _load()
    blocks = data["blocks"]
    assert [b["height"] for b in blocks] == list(range(334609, 334649))
    for prev, cur in zip(blocks, blocks[1:]):
        assert cur["prev_hash"] == prev["hash"], cur["height"]


def test_signet_block_production_is_burstier_than_mainnet():
    # Signet blocks are signed, not mined on a schedule: in this
    # window gaps run from 4 s to 1800 s (mean 640 s over 39 gaps,
    # window span 24,985 s) — mainnet's window in round 8 had no gap
    # under a minute and none over ~20 minutes. Three gaps are
    # exactly 1800 s (30 minutes). No block in this window is stamped
    # earlier than its predecessor (unlike mainnet's two
    # non-monotonic stamps), so there is no natural low-stamp case
    # here; the low-stamp behaviour is covered on mainnet vectors.
    data, _, _ = _load()
    blocks = data["blocks"]
    gaps = [b["time"] - p["time"] for p, b in zip(blocks, blocks[1:])]
    assert min(gaps) == 4 and max(gaps) == 1800
    assert sum(gaps) // len(gaps) == 640
    assert blocks[-1]["time"] - blocks[0]["time"] == 24985
    assert sum(1 for g in gaps if g == 1800) == 3
    assert all(g >= 0 for g in gaps)
    lags = [b["time"] - b["mediantime"] for b in blocks]
    assert min(lags) == 867 and max(lags) == 5192  # MTP lags real time, varying
    assert sum(lags) // len(lags) == 3125  # larger than mainnet's 2277 s


def test_poc_mtp_matches_core_mediantime_on_signet_headers():
    # Same cross-check as on mainnet: the PoC's MTP must equal the
    # `mediantime` Bitcoin Core reports for the same block.
    _, _, chain = _load()
    data, _, _ = _load()
    for b in data["blocks"][10:]:
        assert median_time_past(chain, b["height"]) == b["mediantime"], b["height"]


def test_poc_mtp_matches_independent_median_on_signet_headers():
    _, blocks, chain = _load()
    times = [b["time"] for b in blocks]
    for i, b in enumerate(blocks):
        if i < 10:
            continue
        expected = sorted(times[i - 10:i + 1])[5]
        assert median_time_past(chain, b["height"]) == expected, b["height"]
        assert b["mediantime"] == expected, b["height"]


def _honest_signet_issuance(h_f=334624, gap=6, claimed_offset=3600):
    """Build an honest §8 bundle on real Signet headers; returns (leaf, proof, anchor, freshness, S, chain)."""
    _, blocks, chain = _load()
    by_h = {b["height"]: b for b in blocks}
    freshness = freshness_record(chain, h_f, chain_name="signet")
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
    anchor = anchor_root(root, block_time=by_h[h_a]["time"], block_height=h_a,
                         chain="signet")
    s = freshness["time"] + claimed_offset
    return leaf, merkle_proof(leaves, 0), anchor, freshness, s, chain


def test_issuance_verifies_on_signet_headers():
    leaf, proof, anchor, freshness, s, chain = _honest_signet_issuance()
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
    # Signet window: 8145 s (136 minutes) — wider than the mainnet
    # reference window of ~1-2 h, because Signet blocks average
    # ~640 s in this window and MTP lags ~3125 s. The spec's
    # "~1-2 h" is the mainnet reference; on Signet the same G_max = 6
    # gives ~2-2.7 h (see the window-range test below). The window is
    # still narrow and public — its width is whatever the chain did.
    assert a - f == 8145
    assert f <= s <= a


def test_signet_issuance_window_range_over_the_window():
    # Every gap-6 anchor in the file gives a window between 7063 s
    # (118 min) and 9660 s (161 min), mean 8215 s (137 min) — all
    # above the mainnet "~1-2 h" reference, none unbounded. A
    # The gap-0 arithmetic gives 2544-5283 s (42-88 min), but a
    # same-block anchor is not actually issuable (round 19: the
    # anchor tx in block h_F would change B_F itself), so those
    # widths are a lower bound on the geometry, not a configuration.
    _, _, chain = _load()
    widths = [anchor_time(chain, h + 6) - median_time_past(chain, h)
              for h in range(334619, 334637)]
    assert min(widths) == 7063 and max(widths) == 9660
    assert sum(widths) // len(widths) == 8215
    same_block = [anchor_time(chain, h) - median_time_past(chain, h)
                  for h in range(334619, 334637)]
    assert min(same_block) == 2544 and max(same_block) == 5283


def test_2010_claim_fails_issuance_on_signet_headers():
    leaf, proof, anchor, freshness, s, chain = _honest_signet_issuance()
    old_claim = 1_276_000_000  # ~June 2010
    assert verify_time_claim(old_claim, anchor)  # basic form: consistent
    res = verify_issuance_window(old_claim, freshness, anchor, chain)
    assert not res["ok"]
    assert "precedes the freshness time" in res["reason"]


def test_late_anchor_fails_issuance_on_signet_headers():
    _, blocks, chain = _load()
    by_h = {b["height"]: b for b in blocks}
    leaf, proof, anchor, freshness, s, chain = _honest_signet_issuance()
    late = anchor_root(bytes.fromhex(anchor["root"]),
                       block_time=by_h[334631]["time"], block_height=334631,
                       chain="signet")
    res = verify_issuance_window(s, freshness, late, chain)
    assert not res["ok"]
    assert "G_max" in res["reason"]


def test_freshness_record_names_the_signet_chain():
    # The bundle must name the chain it was read from: a Signet
    # freshness record paired with a mainnet anchor must be rejected
    # as a chain mismatch, not verified as an issuance.
    _, blocks, chain = _load()
    by_h = {b["height"]: b for b in blocks}
    freshness = freshness_record(chain, 334624, chain_name="signet")
    assert freshness["chain"] == "signet"
    anchor = anchor_root(bytes(32), block_time=by_h[334630]["time"],
                         block_height=334630, chain="bitcoin")
    res = verify_issuance_window(freshness["time"] + 3600, freshness, anchor, chain)
    assert not res["ok"]
    assert "different chains" in res["reason"]


def test_signet_headers_form_one_valid_chain():
    # Round 20: the frozen real Signet headers must pass the same
    # internal-consistency check the verifier now enforces
    # (consecutive heights, prev_hash linkage, BIP 113).
    _, _, chain = _load()
    ok, why = verify_header_chain(chain)
    assert ok, why


def test_signet_headers_meet_pow_only_under_a_signet_ceiling():
    # Round 22: Signet's bits (0x1d14828b) encode a target ABOVE the
    # mainnet pow limit, so the ceiling is per-chain verifier
    # configuration: a mainnet ceiling correctly rejects Signet
    # headers, a Signet ceiling accepts their real work.
    from merkle_demo import (BITCOIN_POW_LIMIT_BITS, compact_target,
                             verify_header_pow)
    _, blocks, chain = _load()
    assert {b["bits"] for b in blocks} == {0x1D14828B}
    ok, why = verify_header_pow(chain, compact_target(0x1D14828B))
    assert ok, why
    ok, why = verify_header_pow(chain, compact_target(BITCOIN_POW_LIMIT_BITS))
    assert not ok and "ceiling" in why
