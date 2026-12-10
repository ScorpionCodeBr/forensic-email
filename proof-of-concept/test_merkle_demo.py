"""Tests for the forensic-email Merkle demo. Run: python3 -m pytest test_merkle_demo.py -q"""

import hashlib
import secrets

from merkle_demo import (
    author_sign,
    author_verify,
    bind_signature,
    delivery_receipt,
    merkle_proof,
    merkle_root,
    message_hash,
    verify_proof,
)


def _msg(body="Approved.", salt=None):
    salt = salt or secrets.token_bytes(32)
    headers = {"from": "a@example.com", "to": "b@example.com", "subject": "Test"}
    return message_hash(body, headers, [], salt), salt, headers


def test_same_message_same_salt_same_hash():
    salt = secrets.token_bytes(32)
    h1, _, _ = _msg(salt=salt)
    h2, _, _ = _msg(salt=salt)
    assert h1 == h2


def test_one_byte_change_changes_hash():
    salt = secrets.token_bytes(32)
    h1, _, _ = _msg("Approved.", salt=salt)
    h2, _, _ = _msg("Approved!", salt=salt)
    assert h1 != h2


def test_salt_prevents_dictionary_attack():
    # Same short message, different salts -> unrelated hashes.
    h1, _, _ = _msg("Yes.")
    h2, _, _ = _msg("Yes.")
    assert h1 != h2


def test_signature_verifies_and_tamper_fails():
    key = secrets.token_bytes(32)
    h, _, _ = _msg()
    sig = author_sign(key, h)
    assert author_verify(key, h, sig)
    assert not author_verify(key, h + b"x", sig)
    assert not author_verify(secrets.token_bytes(32), h, sig)


def test_merkle_proof_verifies_for_every_leaf():
    leaves = [secrets.token_bytes(32) for _ in range(100)]
    root = merkle_root(leaves)
    for i, leaf in enumerate(leaves):
        assert verify_proof(leaf, merkle_proof(leaves, i), root)


def test_merkle_proof_rejects_tampered_leaf():
    leaves = [secrets.token_bytes(32) for _ in range(10)]
    root = merkle_root(leaves)
    tampered = bytes([leaves[0][0] ^ 1]) + leaves[0][1:]
    assert not verify_proof(tampered, merkle_proof(leaves, 0), root)


def test_merkle_proof_size_is_logarithmic():
    leaves = [secrets.token_bytes(32) for _ in range(1024)]
    proof = merkle_proof(leaves, 0)
    assert len(proof) == 10  # log2(1024)


def test_single_leaf_root_is_leaf_hash():
    leaf = secrets.token_bytes(32)
    assert merkle_root([leaf]) == hashlib.sha256(b"\x00" + leaf).digest()


def test_receipt_binds_to_message_hash():
    key = secrets.token_bytes(32)
    h, _, _ = _msg()
    receipt = delivery_receipt(key, h, "b@example.com")
    assert receipt["message_hash"] == h.hex()
    assert receipt["recipient"] == "b@example.com"
    assert receipt["signature"]


def test_empty_batch_rejected():
    try:
        merkle_root([])
    except ValueError:
        return
    raise AssertionError("empty batch should raise ValueError")


def test_anchor_accepts_claim_not_later_than_anchor():
    from merkle_demo import anchor_root, verify_time_claim
    anchor = anchor_root(secrets.token_bytes(32), block_time=1_700_000_000)
    assert verify_time_claim(1_700_000_000, anchor)  # equal: consistent
    assert verify_time_claim(1_699_999_999, anchor)  # earlier: consistent


def test_anchor_rejects_claim_after_anchor():
    from merkle_demo import anchor_root, verify_time_claim
    anchor = anchor_root(secrets.token_bytes(32), block_time=1_700_000_000)
    assert not verify_time_claim(1_700_000_001, anchor)


def test_anchored_message_verifies_and_tampered_fails():
    from merkle_demo import anchor_root, verify_anchored_message
    leaves = [secrets.token_bytes(32) for _ in range(8)]
    root = merkle_root(leaves)
    anchor = anchor_root(root, block_time=1_700_000_000)
    assert verify_anchored_message(leaves[3], merkle_proof(leaves, 3), anchor)
    tampered = bytes([leaves[3][0] ^ 1]) + leaves[3][1:]
    assert not verify_anchored_message(tampered, merkle_proof(leaves, 3), anchor)


def test_earliest_anchor_gives_tightest_bound():
    from merkle_demo import anchor_root, verify_time_claim
    early = anchor_root(secrets.token_bytes(32), block_time=1_700_000_000)
    late = anchor_root(secrets.token_bytes(32), block_time=1_700_000_600)
    claim = 1_700_000_300
    assert not verify_time_claim(claim, early)  # refuted by the earliest anchor
    assert verify_time_claim(claim, late)


def test_anchor_on_provider_chain_is_rejected():
    from merkle_demo import anchor_root, verify_anchored_message
    leaves = [secrets.token_bytes(32) for _ in range(8)]
    root = merkle_root(leaves)
    internal = anchor_root(root, block_time=1_700_000_000, chain="provider-chain", external=False)
    assert not verify_anchored_message(leaves[3], merkle_proof(leaves, 3), internal)
    external = anchor_root(root, block_time=1_700_000_000, chain="bitcoin", external=True)
    assert verify_anchored_message(leaves[3], merkle_proof(leaves, 3), external)


# --- Research round 3: the signature-bound leaf (adversarial review C1) ---

def test_bound_leaf_changes_with_signature_not_with_hash_alone():
    # Same H, two different signatures -> two different bound leaves.
    # Same H + same signature -> the same bound leaf.
    key1 = secrets.token_bytes(32)
    key2 = secrets.token_bytes(32)
    h, _, _ = _msg()
    sig1 = author_sign(key1, h)
    sig2 = author_sign(key2, h)
    assert sig1 != sig2
    assert bind_signature(h, sig1) != bind_signature(h, sig2)
    assert bind_signature(h, sig1) == bind_signature(h, sig1)


def test_later_signing_attack_fails_against_anchored_batch():
    # Honest flow: sign first, anchor the signature-bound leaf.
    from merkle_demo import anchor_root, verify_anchored_message
    key = secrets.token_bytes(32)
    h, _, _ = _msg()
    sig = author_sign(key, h)
    honest_leaf = bind_signature(h, sig)
    leaves = [honest_leaf] + [secrets.token_bytes(32) for _ in range(7)]
    root = merkle_root(leaves)
    anchor = anchor_root(root, block_time=1_700_000_000)
    assert verify_anchored_message(honest_leaf, merkle_proof(leaves, 0), anchor)

    # Attack (C1): the adversary anchors a fabricated hash, obtains a
    # key later, and signs the same hash. The later signature binds to
    # a different leaf, which is not in the anchored tree.
    attacker_key = secrets.token_bytes(32)
    late_sig = author_sign(attacker_key, h)
    late_leaf = bind_signature(h, late_sig)
    assert late_leaf != honest_leaf
    assert not verify_anchored_message(late_leaf, merkle_proof(leaves, 0), anchor)

    # Same failure if the attacker anchors the raw hash instead of a
    # bound leaf: the raw hash is not the leaf the verifier checks.
    assert not verify_anchored_message(h, merkle_proof(leaves, 0), anchor)


def test_bound_leaf_tamper_fails():
    from merkle_demo import anchor_root, verify_anchored_message
    key = secrets.token_bytes(32)
    h, _, _ = _msg()
    sig = author_sign(key, h)
    leaf = bind_signature(h, sig)
    leaves = [leaf] + [secrets.token_bytes(32) for _ in range(7)]
    root = merkle_root(leaves)
    anchor = anchor_root(root, block_time=1_700_000_000)
    assert verify_anchored_message(leaf, merkle_proof(leaves, 0), anchor)
    # One flipped byte in the signature -> different leaf -> rejected.
    tampered_sig = bytes([sig[0] ^ 1]) + sig[1:]
    assert not verify_anchored_message(
        bind_signature(h, tampered_sig), merkle_proof(leaves, 0), anchor
    )


# ---------------------------------------------------------------------------
# Round 5 — anchor cost and send-time window (IMPLEMENTATION.md §4.1,
# ARCHITECTURE.md §5.7). Fees measured Dec 2026; spike rate from the
# 20 April 2024 Runes-launch peak (1,805 sat/vB median).
# ---------------------------------------------------------------------------

def test_anchor_cost_typical_fee_is_cents():
    from merkle_demo import anchor_cost_usd
    # ~2 sat/vB, 140 vB tx, BTC ≈ US$ 50,000 -> ~US$ 0.14 per anchor.
    cost = anchor_cost_usd(2)
    assert 0.10 < cost < 0.20
    # A day of 10-minute anchoring (144 anchors) stays under US$ 45.
    assert 144 * cost < 45


def test_anchor_cost_spike_fee_is_hundreds_of_dollars():
    from merkle_demo import anchor_cost_usd
    # 1,805 sat/vB median on 20 April 2024 -> ~US$ 126 per anchor.
    cost = anchor_cost_usd(1805)
    assert 100 < cost < 150
    # A day of anchoring at that rate is ~US$ 18,000: no fee policy
    # means either paying that or deferring (and widening the window).
    assert 144 * cost > 10_000


def test_send_time_window_is_hours_not_tens_of_minutes():
    from merkle_demo import send_time_window_seconds
    # T = 10 min + 6 confirmations (~1 h) + 2 h block-time slop.
    window = send_time_window_seconds()
    assert window == 600 + 3600 + 7200  # 11,400 s = 3 h 10 min
    assert window > 3 * 3600
    # Even with 1 confirmation the window exceeds one hour.
    assert send_time_window_seconds(confirmations=1) > 3600


def test_congestion_delay_widens_window_without_bound():
    from merkle_demo import send_time_window_seconds
    # A 12-day deferral (the August 2026 OpenTimestamps late-anchor
    # incident) makes the window ~12 days wide: the verifier must
    # report the widened window, not the reference one.
    window = send_time_window_seconds(congestion_delay_seconds=12 * 86400)
    assert window > 12 * 86400
    assert window // 86400 == 12
