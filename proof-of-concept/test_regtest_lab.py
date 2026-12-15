"""Tests for the local regtest lab (`regtest_lab.py`, round 131).

No network, no faucet, no external node: the lab mines its own
regtest-format chain, issues against its tip, anchors in the next
block, mines K_A confirmations and verifies in production mode.
These tests pin that end-to-end verdict and the tamper rejections
the milestone exists to prove.
"""

import copy

from merkle_demo import (
    compact_target,
    merkle_proof,
    parse_block_header,
    verify_issued_bundle,
    verify_header_pow,
)
from regtest_lab import LAB_HEADERS, REGTEST_BITS, RegtestChain, run_lab

_LAB = None


def _lab():
    global _LAB
    if _LAB is None:
        _LAB = run_lab(privkey=0xC0FFEE, author_seed=b"\x07" * 32)
    return _LAB


def _verify(out, **overrides):
    args = dict(
        body=out["body"], headers=LAB_HEADERS, attachments=[],
        salt=out["salt"], author_public_key=out["author_public_key"],
        author_signature=out["signature"],
        proof=merkle_proof([out["leaf"]], 0), anchor=out["anchor"],
        freshness=out["freshness"],
        claimed_send_time=out["claimed_send_time"],
        chain=out["chain"].headers(), require_real_anchor_tx=True,
        checkpoint=(out["tip"], out["chain"].headers()[-1]["hash"]),
        expected_chain="regtest",
        pow_max_target=compact_target(REGTEST_BITS),
        pow_limit_bits=REGTEST_BITS)
    args.update(overrides)
    return verify_issued_bundle(**args)


def test_regtest_lab_issues_anchors_and_verifies_in_production_mode():
    out = _lab()
    assert out["gap_blocks"] == 1
    assert out["result"]["ok"], out["result"]
    assert out["result"]["window"][0] <= out["claimed_send_time"] \
        <= out["result"]["window"][1]


def test_regtest_headers_are_real_mined_80_byte_headers():
    out = _lab()
    headers = out["chain"].headers()
    for header in headers:
        parsed = parse_block_header(header["header_bytes"])
        assert parsed["bits"] == REGTEST_BITS
        assert parsed["hash"] == header["hash"]
        assert parsed["merkle_root"] == header["merkle_root"]
    ok, _ = verify_header_pow(headers, compact_target(REGTEST_BITS))
    assert ok


def test_regtest_tampered_body_rejected():
    out = _lab()
    result = _verify(out, body=out["body"] + " (edited later)")
    assert not result["ok"]


def test_regtest_backdated_claim_rejected():
    out = _lab()
    result = _verify(out, claimed_send_time=out["claimed_send_time"]
                     - 365 * 24 * 3600)
    assert not result["ok"]


def test_regtest_wrong_checkpoint_rejected():
    out = _lab()
    result = _verify(out, checkpoint=(out["tip"], bytes(32)))
    assert not result["ok"]


def test_regtest_tampered_anchor_branch_rejected():
    out = _lab()
    anchor = copy.deepcopy(out["anchor"])
    sibling = bytearray.fromhex(anchor["inclusion"]["branch"][0]["sibling"])
    sibling[0] ^= 1
    anchor["inclusion"]["branch"][0]["sibling"] = bytes(sibling).hex()
    result = _verify(out, anchor=anchor)
    assert not result["ok"]


def test_regtest_coinbase_maturity_modelled():
    chain = RegtestChain(0xC0FFEE)
    for _ in range(50):
        chain.mine_block()
    assert chain.mature_coinbase_utxo() is None
    for _ in range(60):
        chain.mine_block()
    assert chain.mature_coinbase_utxo() is not None
