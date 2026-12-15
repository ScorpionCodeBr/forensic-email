"""Tests for the forensic-email Merkle demo. Run: python3 run_tests.py
(pytest is not installed in this environment; see run_tests.py)."""

import hashlib
import secrets

# The curve generator's coordinates: a real point, for
# signature-check shapes that must stay undecidable
# (rounds 58-59 -- an x = 0 key names no point).
_GENERATOR_X = bytes.fromhex(
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
_GENERATOR_Y = bytes.fromhex(
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")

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


def test_fresh_salt_makes_identical_messages_unlinkable():
    # Same short message, different salts -> unrelated hashes.
    # (This is unlinkability, NOT dictionary resistance against a
    # salt-holder -- see the round-14 tests at the end of this file.)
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


# ---------------------------------------------------------------------------
# Round 6 — CronoHash issuance form (HASH_TIME_BINDING.md §8).
# Freshness commitment, MTP-based F, G_max gap check, [F, A] window.
# ---------------------------------------------------------------------------

def _chain(start_height=900_000, start_time=1_700_000_000, count=40):
    from merkle_demo import simulated_chain
    return simulated_chain(start_height, start_time, count)


def _honest_issuance(chain=None, h_f=900_020, gap=6, claimed=None):
    """Build an honest §8 bundle; returns (leaf, proof, anchor, freshness, S)."""
    from merkle_demo import (
        author_sign, bind_signature, embed_anchor, freshness_record,
        merkle_proof, merkle_root, message_hash,
    )
    chain = chain or _chain()
    freshness = freshness_record(chain, h_f)
    b_f = bytes.fromhex(freshness["block_hash"])
    salt = secrets.token_bytes(32)
    h, _, headers = _msg()
    h = message_hash("Approved.", headers, [], salt, freshness_block_hash=b_f)
    key = secrets.token_bytes(32)
    sig = author_sign(key, h)
    leaf = bind_signature(h, sig)
    leaves = [leaf] + [secrets.token_bytes(32) for _ in range(7)]
    root = merkle_root(leaves)
    # Round 19: the anchor transaction is mined into block h_f+gap;
    # the record carries its inclusion proof.
    anchor = embed_anchor(chain, h_f + gap, root)
    s = claimed if claimed is not None else freshness["block_time"]
    return leaf, merkle_proof(leaves, 0), anchor, freshness, s, chain


def test_freshness_changes_hash_and_reproduces():
    from merkle_demo import message_hash
    salt = secrets.token_bytes(32)
    headers = {"from": "a@example.com", "to": "b@example.com", "subject": "Test"}
    h_plain = message_hash("Approved.", headers, [], salt)
    b_f1 = secrets.token_bytes(32)
    b_f2 = secrets.token_bytes(32)
    h1 = message_hash("Approved.", headers, [], salt, freshness_block_hash=b_f1)
    h1_again = message_hash("Approved.", headers, [], salt, freshness_block_hash=b_f1)
    h2 = message_hash("Approved.", headers, [], salt, freshness_block_hash=b_f2)
    assert h1 == h1_again          # same freshness reproduces
    assert h1 != h2                # different freshness -> different hash
    assert h1 != h_plain           # freshness commits: hash differs from basic form
    # Without freshness the formula is exactly the original one.
    assert message_hash("Approved.", headers, [], salt, freshness_block_hash=None) == h_plain


def test_simulated_chain_hashes_are_chained_and_deterministic():
    from merkle_demo import simulated_chain
    import hashlib
    c1 = simulated_chain(900_000, 1_700_000_000, 20)
    c2 = simulated_chain(900_000, 1_700_000_000, 20)
    assert [h["hash"] for h in c1] == [h["hash"] for h in c2]
    c3 = simulated_chain(900_000, 1_700_000_000, 20, seed=b"other")
    assert c1[0]["hash"] != c3[0]["hash"]
    for i, header in enumerate(c1):
        prev = c1[i - 1]["hash"] if i else hashlib.sha256(b"genesis" + b"crono").digest()
        assert header["prev_hash"] == prev
        assert header["hash"] == hashlib.sha256(
            prev + header["height"].to_bytes(8, "big") + header["time"].to_bytes(8, "big")
            + header["merkle_root"]
        ).digest()


def test_median_time_past_is_median_of_11_blocks_ending_at_height():
    # Pinned by research round 8 (2026-12-10): MTP(h) is the median of
    # the timestamps of the 11 blocks ENDING at h (h itself and the 10
    # before it) — exactly Bitcoin Core's `mediantime` field for h.
    # It is NOT the median of the 11 blocks BEFORE h (that is the
    # BIP 113 validity bound, i.e. the mediantime of block h - 1);
    # the first real-chain vectors caught that off-by-one.
    from merkle_demo import median_time_past, simulated_chain
    chain = simulated_chain(900_000, 1_700_000_000, 40)
    # Regular 600 s spacing: MTP(h) is the timestamp 5 blocks back.
    assert median_time_past(chain, 900_020) == 1_700_000_000 + 15 * 600
    assert median_time_past(chain, 900_039) == 1_700_000_000 + 34 * 600
    assert median_time_past(chain, 900_010) == 1_700_000_000 + 5 * 600
    # Fewer than 10 prior blocks: no MTP can be computed.
    try:
        median_time_past(chain, 900_005)
    except ValueError:
        pass
    else:
        raise AssertionError("MTP with <10 prior blocks should raise ValueError")


def test_median_time_past_differs_from_previous_11_median():
    # Regression for the round-8 off-by-one: on an irregular chain the
    # inclusive median (this definition) and the previous-11 median
    # (the old, wrong one) must differ, so a test that only checks one
    # of them cannot silently pass with the other.
    from merkle_demo import median_time_past, restamp_block, simulated_chain
    chain = simulated_chain(900_000, 1_700_000_000, 40)
    restamp_block(chain, 900_015, 1_700_000_000 + 15 * 600 + 3600)
    inclusive = median_time_past(chain, 900_020)
    prev_11 = sorted(h["time"] for h in chain[9:20])[5]
    assert inclusive != prev_11
    assert inclusive == sorted(h["time"] for h in chain[10:21])[5]


def test_issuance_window_verifies_honest_bundle():
    from merkle_demo import verify_issued_message
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain)
    assert res["ok"], res["reason"]
    assert res["gap_blocks"] == 6
    assert res["freshness_checked_against_chain"] is True
    assert res["anchor_time_delayed"] is True
    f, a = res["window"]
    # F is MTP at h_F; A is MTP at h_A + 6, the timestamp of the block
    # one after the anchor with regular spacing. Reference window:
    # ~2 h, not minutes.
    assert a - f == 7200
    assert f <= s <= a


def test_issuance_window_rejects_gap_above_g_max():
    from merkle_demo import verify_issued_message, verify_time_claim
    leaf, proof, anchor, freshness, s, chain = _honest_issuance(gap=7)
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain)
    assert not res["ok"]
    assert "G_max" in res["reason"]
    # But the basic timestamp still holds: S <= A. The gap rule is
    # what §8 adds on top of the basic form.
    assert verify_time_claim(s, anchor)


def test_issuance_window_rejects_anchor_before_freshness():
    from merkle_demo import verify_issuance_window
    leaf, proof, anchor, freshness, s, chain = _honest_issuance(gap=6)
    early = dict(anchor)
    early["block_height"] = freshness["height"] - 1
    res = verify_issuance_window(s, freshness, early, chain)
    assert not res["ok"]
    assert "precedes" in res["reason"]


def test_issuance_window_rejects_claim_outside_window():
    from merkle_demo import verify_issuance_window, verify_issued_message
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    # The window is the delayed [F, A], not the raw anchor time: with
    # the pinned MTP definition A is one block past the anchor's own
    # time, so the raw anchor time is inside the window, not its edge.
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain)
    assert res["ok"]
    f, a = res["window"]
    assert not verify_issuance_window(f - 1, freshness, anchor, chain)["ok"]
    assert not verify_issuance_window(a + 1, freshness, anchor, chain)["ok"]
    assert verify_issuance_window(f, freshness, anchor, chain)["ok"]
    assert verify_issuance_window(a, freshness, anchor, chain)["ok"]


def test_issuance_window_rejects_forged_freshness():
    from merkle_demo import verify_issuance_window
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    # Invented block hash: not on the chain at h_F.
    forged = dict(freshness)
    forged["block_hash"] = secrets.token_bytes(32).hex()
    res = verify_issuance_window(s, forged, anchor, chain)
    assert not res["ok"]
    assert "not a real block hash" in res["reason"]
    # Right hash, wrong height: the hash of h_F claimed at h_F + 1.
    wrong_height = dict(freshness)
    wrong_height["height"] = freshness["height"] + 1
    res2 = verify_issuance_window(s, wrong_height, anchor, chain)
    assert not res2["ok"]
    # Without headers the issuance claim must not verify at all
    # (round 18): ok=True with a "not checked" flag still reads as
    # a pass downstream, and the forged record above is exactly
    # what would have passed.
    res3 = verify_issuance_window(s, forged, anchor, chain=None)
    assert not res3["ok"]
    assert "headers are required" in res3["reason"]
    assert res3["freshness_checked_against_chain"] is False


def test_2010_claim_fails_issuance_but_passes_basic_timestamp():
    # The core attack §8 exists to kill: a fabrication "from 2010",
    # hashed and anchored in 2026. The basic form calls it consistent
    # (S <= A); the issuance form rejects it (S precedes F by years).
    from merkle_demo import verify_issuance_window, verify_time_claim
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    old_claim = 1_276_000_000  # ~June 2010
    assert verify_time_claim(old_claim, anchor)  # basic form: consistent
    res = verify_issuance_window(old_claim, freshness, anchor, chain)
    assert not res["ok"]
    assert "precedes the freshness time" in res["reason"]


def test_signature_commits_to_freshness():
    # The signature is over H, and H commits to B_F. Change the
    # claimed freshness after signing and the recomputed hash — hence
    # the bound leaf — no longer matches the anchored batch.
    from merkle_demo import (
        author_sign, bind_signature, embed_anchor, freshness_record,
        merkle_proof, merkle_root, message_hash, verify_issued_message,
    )
    chain = _chain()
    freshness = freshness_record(chain, 900_020)
    b_f = bytes.fromhex(freshness["block_hash"])
    salt = secrets.token_bytes(32)
    headers = {"from": "a@example.com", "to": "b@example.com", "subject": "Test"}
    h = message_hash("Approved.", headers, [], salt, freshness_block_hash=b_f)
    key = secrets.token_bytes(32)
    sig = author_sign(key, h)
    leaf = bind_signature(h, sig)
    leaves = [leaf] + [secrets.token_bytes(32) for _ in range(7)]
    root = merkle_root(leaves)
    anchor = embed_anchor(chain, 900_026, root)
    s = freshness["block_time"]
    assert verify_issued_message(leaf, merkle_proof(leaves, 0), anchor,
                                 freshness, s, chain)["ok"]
    # Attacker replays the bundle claiming a different freshness block.
    other = freshness_record(chain, 900_021)
    b_other = bytes.fromhex(other["block_hash"])
    h_other = message_hash("Approved.", headers, [], salt, freshness_block_hash=b_other)
    leaf_other = bind_signature(h_other, sig)  # same signature, other hash
    assert leaf_other != leaf
    assert not verify_issued_message(leaf_other, merkle_proof(leaves, 0),
                                     anchor, other, s, chain)["ok"]


def test_full_issued_message_rejects_tampered_leaf():
    from merkle_demo import verify_issued_message
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    assert verify_issued_message(leaf, proof, anchor, freshness, s, chain)["ok"]
    tampered = bytes([leaf[0] ^ 1]) + leaf[1:]
    res = verify_issued_message(tampered, proof, anchor, freshness, s, chain)
    assert not res["ok"]
    assert "not in the anchored batch" in res["reason"]


def test_issuance_rejects_provider_chain_anchor():
    from merkle_demo import anchor_root, verify_issuance_window
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    # Same chain name, but provider-operated (external=False): the
    # server witnessing itself must fail even with a valid window.
    internal = anchor_root(bytes.fromhex(anchor["root"]),
                           block_time=anchor["block_time"],
                           block_height=anchor["block_height"],
                           chain="bitcoin", external=False)
    res = verify_issuance_window(s, freshness, internal, chain)
    assert not res["ok"]
    assert "external" in res["reason"]


# ---------------------------------------------------------------------------
# Round 7 — confirmation-delayed anchor time A (HASH_TIME_BINDING.md §8.3).
# A is MTP at h_A + K_A (reference K_A = 6), not the anchor block's raw
# timestamp: one miner stamping low must not false-reject an honest
# bundle. Tests cover the definition, the low-stamp case, the
# headers-past-anchor requirement, the no-chain fallback, and the
# honest residual (a sustained network-wide low skew still rejects).
# ---------------------------------------------------------------------------

def test_anchor_time_is_mtp_at_anchor_plus_confirmations():
    from merkle_demo import anchor_time, median_time_past, simulated_chain
    chain = simulated_chain(900_000, 1_700_000_000, 40)
    # Regular 600 s spacing: MTP(h_A + 6) is the timestamp of the
    # block one after the anchor (the inclusive median of the 11
    # blocks ending at h_A + 6).
    assert anchor_time(chain, 900_026) == 1_700_000_000 + 27 * 600
    assert anchor_time(chain, 900_026) == median_time_past(chain, 900_032)
    # No headers far enough past the anchor: no delayed A exists.
    try:
        anchor_time(chain, 900_039)
    except ValueError:
        pass
    else:
        raise AssertionError("anchor_time past the end of the chain should raise ValueError")


def test_delayed_anchor_time_resists_single_low_stamp():
    from merkle_demo import anchor_time, header_at, restamp_block, simulated_chain
    chain = simulated_chain(900_000, 1_700_000_000, 40)
    honest = anchor_time(chain, 900_026)
    # The miner of the anchor block stamps it a full hour behind real time.
    restamp_block(chain, 900_026, honest - 3600)
    delayed = anchor_time(chain, 900_026)
    # One low stamp moves the 11-block median by at most one interval.
    assert abs(delayed - honest) <= 600
    # The raw anchor time drops by the full hour.
    assert header_at(chain, 900_026)["time"] == honest - 3600


def test_restamp_keeps_header_chain_consistent():
    import hashlib
    from merkle_demo import header_at, restamp_block, simulated_chain
    chain = simulated_chain(900_000, 1_700_000_000, 40)
    restamp_block(chain, 900_026, 1_700_000_000 + 26 * 600 - 3600)
    for i, header in enumerate(chain):
        prev = chain[i - 1]["hash"] if i else hashlib.sha256(b"genesis" + b"crono").digest()
        assert header["prev_hash"] == prev
        assert header["hash"] == hashlib.sha256(
            prev + header["height"].to_bytes(8, "big") + header["time"].to_bytes(8, "big")
            + header["merkle_root"]
        ).digest()


def test_issuance_verifies_when_anchor_block_stamped_low():
    from merkle_demo import (anchor_root, header_at, restamp_block,
                             verify_issued_message, verify_time_claim)
    # Honest claim: issued 30 min after the freshness block, anchored
    # 60 min after it — but the anchor block is stamped ~60 min low,
    # at the lowest stamp BIP 113 accepts (previous-11 median + 1 s;
    # exactly 60 min low would equal that median and be invalid —
    # round 20's header-chain check caught that off-by-one here).
    t_f = 1_700_000_000 + 20 * 600
    leaf, proof, anchor, freshness, s, chain = _honest_issuance(claimed=t_f + 1800)
    h_a = anchor["block_height"]
    restamp_block(chain, h_a, t_f + 1)
    anchor = dict(anchor)
    anchor["block_time"] = header_at(chain, h_a)["time"]
    # The old raw-timestamp rule false-rejects this honest bundle.
    assert not verify_time_claim(s, anchor)
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain)
    assert res["ok"], res["reason"]
    assert res["anchor_time_delayed"] is True


def test_issuance_requires_headers_past_anchor():
    from merkle_demo import verify_issued_message
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    # Chain ends at h_A + 5: MTP at h_A + 6 cannot be computed.
    short = chain[:32]  # heights 900_000..900_031; h_A = 900_026
    res = verify_issued_message(leaf, proof, anchor, freshness, s, short)
    assert not res["ok"]
    assert ("confirmations" in res["reason"]
            or "through height" in res["reason"])
    assert res["anchor_time_delayed"] is False


def test_issuance_without_chain_never_verifies():
    # Round 18: without headers B_F, F and the delayed A are all
    # unchecked bundle assertions, so even an honest bundle does
    # not verify as an issuance — the claimed window is reported
    # for inspection (raw anchor time as its upper end), and only
    # the basic timestamp may hold.
    from merkle_demo import verify_issued_message
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    res = verify_issued_message(leaf, proof, anchor, freshness, s, None)
    assert not res["ok"]
    assert "headers are required" in res["reason"]
    assert res["anchor_time_delayed"] is False
    assert res["freshness_checked_against_chain"] is False
    assert res["window"][1] == anchor["block_time"]


def test_sustained_low_stamp_skew_still_rejects():
    # Honest residual: if the median of the 11 block times around the
    # anchor runs behind S, the delayed A falls below S and issuance
    # fails. That needs a network-wide skew sustained over 11 blocks,
    # not one miner's stamp — and the bundle still verifies as a basic
    # timestamp only if S <= A_raw.
    # NOTE (round 10): the flat -7200 s shift used here builds a chain
    # Bitcoin would reject — its first 6 restamped blocks violate BIP
    # 113 (see test_flat_minus_two_hour_skew_is_consensus_invalid).
    # The rejection behaviour is real; the honest, consensus-valid
    # version of the attack is the minimum-legal skew in
    # test_consensus_valid_sustained_skew_false_rejects_honest_bundle.
    from merkle_demo import (header_at, restamp_block,
                             verify_issued_message, verify_time_claim)
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    h_a = anchor["block_height"]
    for h in range(h_a - 5, h_a + 6):
        restamp_block(chain, h, header_at(chain, h)["time"] - 7200)
    anchor = dict(anchor)
    anchor["block_time"] = header_at(chain, h_a)["time"]
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain)
    assert not res["ok"]
    # Round 20: the verifier now rejects this consensus-invalid
    # header list outright, before the window arithmetic.
    assert "BIP 113" in res["reason"]
    assert not verify_time_claim(s, anchor)


# ---------------------------------------------------------------------------
# Round 10 — the sustained-skew residual, measured inside the consensus
# rules (HASH_TIME_BINDING.md §8.5). Round 7's
# test_sustained_low_stamp_skew_still_rejects showed an honest bundle
# false-rejected under a sustained low stamp — but its flat -7200 s shift
# builds a chain Bitcoin would reject. These tests check the BIP 113
# bound itself, rebuild the attack at the lowest stamp consensus
# accepts, and pin the exact threshold at which it false-rejects.
# ---------------------------------------------------------------------------

def _vector_chain(filename):
    import json
    from pathlib import Path
    data = json.loads((Path(__file__).resolve().parent / "test-vectors" / filename).read_text())
    return [
        {"height": b["height"], "hash": bytes.fromhex(b["hash"]),
         "time": b["time"], "prev_hash": bytes.fromhex(b["prev_hash"]),
         "merkle_root": bytes.fromhex(b["merkle_root"]),
         # Round 34: real headers carry their 80 bytes, so the
         # verifier can bind hash/time/merkle_root to them; a
         # header without them is read as the simulated form.
         "header_bytes": bytes.fromhex(b["header_hex"])}
        for b in data["blocks"]
    ]


def test_honest_simulated_chain_passes_bip113():
    from merkle_demo import chain_time_valid
    assert chain_time_valid(_chain())


def test_real_mainnet_and_signet_headers_pass_bip113():
    # Every block in both frozen real windows satisfies the consensus
    # rule its own timestamp must exceed the median of the previous
    # 11 — including the two mainnet blocks stamped earlier than
    # their predecessor (979559 by 71 s, 979567 by 316 s).
    from merkle_demo import chain_time_valid
    assert chain_time_valid(_vector_chain("real-headers-2026-12-10.json"))
    assert chain_time_valid(_vector_chain("signet-headers-2026-12-11.json"))


def test_flat_minus_two_hour_skew_is_consensus_invalid():
    # Round 7's sustained-skew test restamped 11 blocks by a flat
    # -7200 s. The first 6 of them violate BIP 113: each new stamp
    # must exceed the median of the previous 11, and a flat shift
    # drops the early blocks below the median the honest blocks
    # still set. Only once 6 blocks are shifted does the median
    # itself drop enough for the later shifts to become legal.
    from merkle_demo import (block_time_valid, chain_time_valid,
                             header_at, restamp_block)
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    h_a = anchor["block_height"]
    for h in range(h_a - 5, h_a + 6):
        restamp_block(chain, h, header_at(chain, h)["time"] - 7200)
    assert not chain_time_valid(chain)
    assert [h for h in range(h_a - 5, h_a + 6)
            if not block_time_valid(chain, h)] == list(range(h_a - 5, h_a + 1))


def test_minimum_legal_stamps_freeze_median_time_past():
    # Stamping every block at the previous median + 1 s — the lowest
    # stamp consensus accepts — freezes the median: over 12 skewed
    # blocks MTP advances 7 s while 7200 s of real time pass, and
    # MTP ends 7193 s behind the honest median at the same height.
    # The chain stays consensus-valid throughout.
    from merkle_demo import (chain_time_valid, median_time_past,
                             skew_chain_minimum_legal)
    chain = _chain()
    honest_mtp = median_time_past(chain, 900_032)
    mtp_before = median_time_past(chain, 900_020)
    skew_chain_minimum_legal(chain, 900_021, 900_032)
    assert chain_time_valid(chain)
    frozen = median_time_past(chain, 900_032)
    assert frozen - mtp_before <= 60
    assert honest_mtp - frozen >= 7000


def test_consensus_valid_sustained_skew_false_rejects_honest_bundle():
    # The honest version of the round-7 attack: every block from
    # h_A - 1 on is stamped at the legal minimum. The frozen median
    # ends below S, so the confirmation-delayed A falls below the
    # honest claim and the issuance is false-rejected — on a chain
    # every node would accept. The basic timestamp fails too, since
    # the anchor block itself is stamped low.
    from merkle_demo import (anchor_root, chain_time_valid, header_at,
                             skew_chain_minimum_legal, verify_issued_message,
                             verify_time_claim)
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    h_a = anchor["block_height"]
    skew_chain_minimum_legal(chain, h_a - 1, h_a + 6)
    assert chain_time_valid(chain)
    anchor = dict(anchor)
    anchor["block_time"] = header_at(chain, h_a)["time"]
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain)
    assert not res["ok"]
    assert "after the anchor time A" in res["reason"]
    assert not verify_time_claim(s, anchor)


def test_skew_threshold_starting_at_the_anchor_still_verifies():
    # The boundary is sharp and it is about the frozen *value*, not
    # just the count of skewed blocks. Skew starting at the anchor
    # block itself (7 of the 11 blocks in the A-window skewed) still
    # verifies — by 6 seconds: the frozen stamp is the median the
    # honest chain had just set, which sits just above S. Starting
    # one block earlier (h_A - 1) freezes the median below S and
    # false-rejects (previous test). A skew starting after the anchor
    # verifies with a wide margin.
    from merkle_demo import (anchor_root, header_at,
                             skew_chain_minimum_legal, verify_issued_message)
    for start in (900_026, 900_027, 900_028):
        leaf, proof, anchor, freshness, s, chain = _honest_issuance()
        h_a = anchor["block_height"]
        skew_chain_minimum_legal(chain, start, h_a + 6)
        anchor = dict(anchor)
        anchor["block_time"] = header_at(chain, h_a)["time"]
        res = verify_issued_message(leaf, proof, anchor, freshness, s, chain)
        assert res["ok"], (start, res["reason"])
    # Pin the near-miss: skew from the anchor block verifies by 6 s.
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    h_a = anchor["block_height"]
    skew_chain_minimum_legal(chain, h_a, h_a + 6)
    anchor = dict(anchor)
    anchor["block_time"] = header_at(chain, h_a)["time"]
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain)
    assert res["ok"]
    assert res["window"][1] - s == 6


# ---------------------------------------------------------------------------
# Round 11 — the minimum-legal freeze and its false-rejection threshold,
# measured on the frozen REAL header windows (mainnet + Signet), closing
# the open item round 10 left ("the same experiment has not been run
# against the frozen real header windows"). Headline: the round-10
# threshold is geometry, not invariant — where S sits relative to the
# freshness block's raw stamp decides how late a skew can start and
# still false-reject, including after the anchor block.
# ---------------------------------------------------------------------------

def _first_verifying_offset(outcomes):
    return next((o["offset_from_anchor"] for o in outcomes if o["ok"]), None)


def test_minimum_legal_freeze_on_real_header_windows():
    # 29 consecutive minimum-legal stamps on each real window: the
    # median advances 9 s on both chains while the honest median
    # advances 12,388 s (mainnet) / 20,931 s (Signet). The
    # counterfactual timestamp sequences stay BIP 113-valid. (This is
    # a timestamp counterfactual: restamping real headers would
    # change their hashes/PoW; only the time rule is being measured.)
    from merkle_demo import (chain_time_valid, header_at,
                             median_time_past, skew_chain_minimum_legal)
    cases = [
        ("real-headers-2026-12-10.json", 979546, 979574, 12388, 12379),
        ("signet-headers-2026-12-11.json", 334620, 334648, 20931, 20922),
    ]
    for filename, start, end, honest_advance, behind in cases:
        chain = _vector_chain(filename)
        mtp_before = median_time_past(chain, start - 1)
        honest_mtp_end = median_time_past(chain, end)
        skew_chain_minimum_legal(chain, start, end)
        assert chain_time_valid(chain), filename
        frozen = median_time_past(chain, end)
        assert frozen - mtp_before == 9, filename
        assert honest_mtp_end - mtp_before == honest_advance, filename
        assert honest_mtp_end - frozen == behind, filename
        assert header_at(chain, end)["time"] - mtp_before == 10, filename


def test_skew_threshold_on_pinned_real_geometries():
    # The pinned honest issuances of rounds 8/9 (gap 6, S = F + 3600):
    # mainnet reproduces the simulated threshold (start at h_A - 1
    # rejects by 197 s; at h_A verifies by 315 s), but Signet does
    # not — a skew starting at h_A, h_A + 1 or h_A + 2 still
    # false-rejects, and only h_A + 3 verifies. When the skew starts
    # after the anchor block the anchor stamp is honest, so the
    # basic timestamp survives while the issuance form rejects.
    from merkle_demo import (median_time_past,
                             minimum_legal_skew_outcomes)
    cases = [
        ("real-headers-2026-12-10.json", "bitcoin", 979550, 0, -197, 315),
        ("signet-headers-2026-12-11.json", "signet", 334624, 3, -1229, -759),
    ]
    for filename, chain_name, h_f, first_ok, margin_m1, margin_0 in cases:
        chain = _vector_chain(filename)
        s = median_time_past(chain, h_f) + 3600
        outcomes = minimum_legal_skew_outcomes(
            chain, h_f, h_f + 6, s, chain_name=chain_name)
        assert all(o["chain_valid"] for o in outcomes), filename
        assert _first_verifying_offset(outcomes) == first_ok, filename
        by_offset = {o["offset_from_anchor"]: o for o in outcomes}
        assert by_offset[-1]["a_minus_s"] == margin_m1, filename
        assert by_offset[0]["a_minus_s"] == margin_0, filename
    # Signet, skew starting two blocks AFTER the anchor: issuance
    # false-rejected (A - S = -148 s), basic timestamp intact.
    chain = _vector_chain("signet-headers-2026-12-11.json")
    s = median_time_past(chain, 334624) + 3600
    outcomes = minimum_legal_skew_outcomes(
        chain, 334624, 334630, s, chain_name="signet")
    by_offset = {o["offset_from_anchor"]: o for o in outcomes}
    assert not by_offset[2]["ok"] and by_offset[2]["a_minus_s"] == -148
    assert by_offset[2]["basic_ok"]
    assert by_offset[3]["ok"] and by_offset[3]["a_minus_s"] == 1651


def test_skew_threshold_sweep_depends_on_where_s_sits():
    # Every gap-6 issuance position in both real windows (18 each).
    # With S at the freshness block's raw stamp — the simulated
    # chain's convention — the first verifying skew start is the
    # anchor block itself in 33 of 36 positions (range h_A - 1 ..
    # h_A + 1): the round-10 threshold, approximately. With S ten
    # minutes after that stamp, the threshold moves later in every
    # position (range h_A + 1 .. h_A + 5): a skew that starts after
    # the anchor block can still false-reject, because the delayed
    # A reads stamps through h_A + K_A. The threshold is a property
    # of where S sits, not of the protocol alone.
    from collections import Counter

    from merkle_demo import header_at, minimum_legal_skew_outcomes
    windows = [
        ("real-headers-2026-12-10.json", "bitcoin", 979545),
        ("signet-headers-2026-12-11.json", "signet", 334619),
    ]
    for s_offset, expected in [
        (0, {"mainnet": Counter({0: 16, 1: 1, -1: 1}),
             "signet": Counter({0: 17, -1: 1})}),
        (600, {"mainnet": Counter({1: 5, 2: 5, 3: 6, 4: 1, 5: 1}),
               "signet": Counter({1: 6, 2: 7, 3: 4, 4: 1})}),
    ]:
        for (filename, chain_name, first_h_f), label in zip(
                windows, ("mainnet", "signet")):
            chain = _vector_chain(filename)
            firsts = Counter()
            for h_f in range(first_h_f, first_h_f + 18):
                s = header_at(chain, h_f)["time"] + s_offset
                outcomes = minimum_legal_skew_outcomes(
                    chain, h_f, h_f + 6, s, chain_name=chain_name)
                assert all(o["chain_valid"] for o in outcomes)
                firsts[_first_verifying_offset(outcomes)] += 1
            assert firsts == expected[label], (s_offset, label, firsts)


def test_skew_outcomes_helper_does_not_mutate_the_chain():
    # The counterfactual measurement must leave the frozen real
    # headers untouched — times and hashes alike.
    from merkle_demo import header_at, minimum_legal_skew_outcomes
    chain = _vector_chain("signet-headers-2026-12-11.json")
    before = [(h["height"], h["time"], h["hash"]) for h in chain]
    s = header_at(chain, 334624)["time"]
    outcomes = minimum_legal_skew_outcomes(
        chain, 334624, 334630, s, chain_name="signet")
    assert [(h["height"], h["time"], h["hash"]) for h in chain] == before
    assert [o["offset_from_anchor"] for o in outcomes] == list(range(-5, 7))


# ---------------------------------------------------------------------------
# Round 12 — does K_A trade against the sustained-skew residual? The
# open item round 11 left. Smaller K_A reads fewer post-anchor stamps
# into A but A itself sits earlier; larger K_A widens the window.
# Measured on both frozen real windows, 14 gap-6 positions each (the
# positions where every K_A in 0..10 is checkable), S ten minutes
# after the freshness block's raw stamp. Headline: K_A = 6 sits at
# the knee — below it honest issuances false-reject even with no
# attack and a single low anchor stamp still moves A; above it the
# skew threshold stops moving and only the window widens.
# ---------------------------------------------------------------------------

_K_A_SWEEP_CACHE = {}


def _k_a_sweep(filename, chain_name):
    """confirmation_delay_tradeoff rows grouped by k_a, cached."""
    if filename not in _K_A_SWEEP_CACHE:
        from merkle_demo import confirmation_delay_tradeoff, header_at
        chain = _vector_chain(filename)
        first, end = chain[0]["height"], chain[-1]["height"]
        by_k = {}
        for h_f in range(first + 10, end - 15):
            s = header_at(chain, h_f)["time"] + 600
            for row in confirmation_delay_tradeoff(
                    chain, h_f, h_f + 6, s, chain_name=chain_name):
                by_k.setdefault(row["k_a"], []).append(row)
        assert all(len(rows) == 14 for rows in by_k.values())
        _K_A_SWEEP_CACHE[filename] = by_k
    return _K_A_SWEEP_CACHE[filename]


def test_smaller_k_a_false_rejects_honest_issuances_without_any_attack():
    # A smaller K_A narrows the window, but A then sits so early
    # that an honest S (ten minutes after the freshness stamp)
    # falls after it: honest rejections with no skew at all, on
    # both chains, until K_A reaches 4 (mainnet) / 3 (Signet) in
    # this sample. The narrower window is bought with false
    # rejections of exactly the honest issuer §8 protects.
    cases = [
        ("real-headers-2026-12-10.json", "bitcoin",
         {0: 10, 1: 6, 2: 2, 3: 1, 4: 0, 6: 0, 10: 0}),
        ("signet-headers-2026-12-11.json", "signet",
         {0: 10, 1: 5, 2: 1, 3: 0, 6: 0, 10: 0}),
    ]
    for filename, chain_name, expected in cases:
        by_k = _k_a_sweep(filename, chain_name)
        for k_a, rejects in expected.items():
            got = sum(not r["honest_ok"] for r in by_k[k_a])
            assert got == rejects, (filename, k_a, got)


def test_single_low_anchor_stamp_only_neutralised_near_reference_k_a():
    # One minimum-legal stamp on the anchor block alone moves A by
    # up to ~1800 s while K_A <= 5, and still false-rejects at
    # K_A = 4 (mainnet) / 3 (Signet). At the reference K_A = 6 the
    # drop is at most 71 s (mainnet) / 0 s (Signet) in this sample,
    # and 0 s on both from K_A = 7 — the protection round 7
    # designed the delay for only fully arrives near K_A = 6.
    cases = [
        ("real-headers-2026-12-10.json", "bitcoin",
         {4: (1, 1148), 5: (0, 1148), 6: (0, 71), 7: (0, 0)}),
        ("signet-headers-2026-12-11.json", "signet",
         {3: (1, 1800), 5: (0, 1800), 6: (0, 0), 7: (0, 0)}),
    ]
    for filename, chain_name, expected in cases:
        by_k = _k_a_sweep(filename, chain_name)
        for k_a, (rejects, max_drop) in expected.items():
            rows = by_k[k_a]
            got_rejects = sum(
                r["single_low_anchor_a_minus_s"] < 0 for r in rows)
            got_drop = max(r["single_low_anchor_drop"] for r in rows)
            assert (got_rejects, got_drop) == (rejects, max_drop), (
                filename, k_a, got_rejects, got_drop)


def test_sustained_skew_threshold_saturates_above_k_a_5():
    # The round-11 residual does not keep worsening with K_A: the
    # first-verifying-offset distribution is identical from
    # K_A = 5 (mainnet) / 4 (Signet) through K_A = 10. Once the
    # skew covers the median, the frozen stamp value at its start
    # decides — reading more skewed stamps into a wider A-window
    # changes nothing. Larger K_A therefore buys no threshold
    # protection; it only widens the window (mean width grows
    # every step) and delays verification.
    from collections import Counter
    cases = [
        ("real-headers-2026-12-10.json", "bitcoin", 5,
         Counter({1: 4, 2: 4, 3: 4, 4: 1, 5: 1}), 5361, 5716, 6936),
        ("signet-headers-2026-12-11.json", "signet", 4,
         Counter({1: 4, 2: 5, 3: 4, 4: 1}), 6621, 8058, 10999),
    ]
    for filename, chain_name, saturates, dist, w_sat, w6, w10 in cases:
        by_k = _k_a_sweep(filename, chain_name)
        for k_a in range(saturates, 11):
            got = Counter(r["first_verifying_offset"]
                          for r in by_k[k_a])
            assert got == dist, (filename, k_a, got)
        mean_width = lambda k: round(
            sum(r["window_width"] for r in by_k[k]) / 14)
        assert mean_width(saturates) == w_sat, filename
        assert mean_width(6) == w6, filename
        assert mean_width(10) == w10, filename
        widths = [mean_width(k) for k in range(11)]
        assert widths == sorted(widths), (filename, widths)


def test_k_a_parameter_defaults_to_reference_and_rejects_negative():
    # Backward compatibility: omitting k_a is exactly the reference
    # K_A = 6 behaviour; an explicit k_a moves A; a negative delay
    # is an error, never a silently earlier A.
    from merkle_demo import (anchor_time, verify_issuance_window)
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    h_a = anchor["block_height"]
    default = verify_issuance_window(s, freshness, anchor, chain)
    explicit = verify_issuance_window(s, freshness, anchor, chain, k_a=6)
    assert default == explicit and default["ok"]
    smaller = verify_issuance_window(s, freshness, anchor, chain, k_a=0)
    assert smaller["window"][1] < default["window"][1]
    assert smaller["window"][1] == anchor_time(chain, h_a, 0)
    for bad in (lambda: anchor_time(chain, h_a, -1),
                lambda: verify_issuance_window(
                    s, freshness, anchor, chain, k_a=-1)):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("negative K_A must raise")


# ---------------------------------------------------------------------------
# Round 13 — the maximum-future (high-stamp) skew, mirror of rounds
# 10-12. A stamp may run at most 7200 s ahead of the receiving
# node's system clock (MAX_FUTURE_BLOCK_TIME); that bound is not
# checkable from headers alone, so the model adds the offset to
# each block's original stamp as a proxy for real time. Headline:
# thresholds are sharp at 6-of-11 — starting at/before h_F - 5
# translates [F, A] by 7200 s and false-rejects the honest claim;
# starting h_F - 4 .. h_A + 1 widens the window by 7200 s
# (future-dating); starting at h_A + 2 or later moves A by at most
# 71 s in the sample. No start lowers F or A: no backdating.
# ---------------------------------------------------------------------------

def test_maximum_future_skew_thresholds_in_simulated_geometry():
    from merkle_demo import header_at, maximum_future_skew_outcomes
    chain = _chain(count=40)
    h_f = 900_020
    s = header_at(chain, h_f)["time"] + 600
    outcomes = maximum_future_skew_outcomes(chain, h_f, h_f + 6, s)
    by_offset = {o["offset_from_freshness"]: o for o in outcomes}
    assert [o["offset_from_freshness"] for o in outcomes] == list(range(-5, 13))
    assert all(o["bip113_valid_through_window"] for o in outcomes)
    # Start h_F - 5: 6 high stamps in the freshness window, the
    # whole [F, A] translates by 7200 s, width unchanged, the
    # honest claim falls before F; the translated claim verifies.
    early = by_offset[-5]
    assert (early["f_shift"], early["a_shift"]) == (7200, 7200)
    assert early["window_width"] == 7200
    assert not early["ok"] and early["translated_claim_ok"]
    # Starts h_F - 4 .. h_A + 1 (offset 7): F untouched, A moves
    # the full offset, window doubles to 14400 s, a claim 10800 s
    # after the real issuance sits at A and verifies.
    for offset in range(-4, 8):
        o = by_offset[offset]
        assert (o["f_shift"], o["a_shift"]) == (0, 7200), offset
        assert o["window_width"] == 14400 and o["a_minus_s"] == 10800
        assert o["ok"] and o["translated_claim_ok"]
    # Start h_A + 2 (offset 8) or later: at most 5 high stamps in
    # the A-window, the median stays honest, nothing moves.
    for offset in range(8, 13):
        o = by_offset[offset]
        assert (o["f_shift"], o["a_shift"]) == (0, 0), offset
        assert o["ok"] and not o["translated_claim_ok"]


def test_maximum_future_skew_on_real_header_windows():
    # Same sweep on both frozen real windows, 14 gap-6 positions
    # each, S ten minutes after the freshness stamp (original
    # stamp as real-time proxy). Shifts are exactly the offset
    # wherever 6+ high stamps cover a median, with two irregular-
    # ordering exceptions pinned below.
    from merkle_demo import header_at, maximum_future_skew_outcomes
    cases = [
        ("real-headers-2026-12-10.json", "bitcoin", 7129, 71,
         (3106, 7348), (10306, 14548), (7928, 12307)),
        ("signet-headers-2026-12-11.json", "signet", 7200, 0,
         (7063, 9660), (14263, 16860), (9592, 11915)),
    ]
    for (filename, chain_name, min_a_at_7, max_a_at_8, honest_w,
            wide_w, a_minus_s) in cases:
        chain = _vector_chain(filename)
        first, end = chain[0]["height"], chain[-1]["height"]
        by_offset = {}
        for h_f in range(first + 10, end - 15):
            s = header_at(chain, h_f)["time"] + 600
            for o in maximum_future_skew_outcomes(
                    chain, h_f, h_f + 6, s, chain_name=chain_name):
                by_offset.setdefault(o["offset_from_freshness"],
                                     []).append(o)
        assert all(len(rows) == 14 for rows in by_offset.values())
        assert all(o["bip113_valid_through_window"]
                   for rows in by_offset.values() for o in rows)
        # No start ever lowers F or A: the high skew cannot backdate.
        assert all(o["f_shift"] >= 0 and o["a_shift"] >= 0
                   for rows in by_offset.values() for o in rows)
        early = by_offset[-5]
        assert all(o["f_shift"] == 7200 and o["a_shift"] == 7200
                   and not o["ok"] and o["translated_claim_ok"]
                   for o in early)
        assert (min(o["window_width"] for o in early),
                max(o["window_width"] for o in early)) == honest_w
        for offset in range(-4, 7):
            rows = by_offset[offset]
            # Round 13 measured the widened claim verifying; since
            # round 17 adopted W_max = 14400 s at gap 6, the widest
            # widened windows (14548 s mainnet, 16860 s Signet) are
            # rejected by the cap as well.
            assert all(o["f_shift"] == 0 and o["a_shift"] == 7200
                       and o["ok"] == (o["window_width"] <= 14400)
                       for o in rows), (filename, offset)
            assert (min(o["window_width"] for o in rows),
                    max(o["window_width"] for o in rows)) == wide_w
            assert (min(o["a_minus_s"] for o in rows),
                    max(o["a_minus_s"] for o in rows)) == a_minus_s
        # Start h_A + 1: still 6 high stamps in the A-window; on
        # mainnet irregular ordering makes one position's shift
        # 7129 s instead of the full offset.
        at_7 = by_offset[7]
        assert min(o["a_shift"] for o in at_7) == min_a_at_7
        assert max(o["a_shift"] for o in at_7) == 7200
        # Start h_A + 2: only 5 high stamps; A moves by at most
        # 71 s (mainnet) / 0 s (Signet), translated claim fails.
        at_8 = by_offset[8]
        assert max(o["a_shift"] for o in at_8) == max_a_at_8
        assert all(o["ok"] and not o["translated_claim_ok"]
                   for o in at_8)


def test_single_high_stamp_moves_median_by_at_most_one_interval():
    # Mirror of the single-low-stamp result: one maximum-future
    # stamp on the freshness block or on h_A + K_A moves neither
    # endpoint; on the anchor block it moves A by 34-843 s
    # (mainnet) / 4-1800 s (Signet) — one block interval, never
    # the 7200 s offset. F never moves.
    from merkle_demo import (anchor_time, header_at,
                             median_time_past, restamp_block)
    cases = [
        ("real-headers-2026-12-10.json", (34, 843)),
        ("signet-headers-2026-12-11.json", (4, 1800)),
    ]
    for filename, anchor_range in cases:
        chain = _vector_chain(filename)
        first, end = chain[0]["height"], chain[-1]["height"]
        for rel, expected in ((0, (0, 0)), (6, anchor_range),
                              (12, (0, 0))):
            f_shifts, a_shifts = [], []
            for h_f in range(first + 10, end - 15):
                h_a = h_f + 6
                counterfactual = [dict(h) for h in chain]
                restamp_block(counterfactual, h_f + rel,
                              header_at(chain, h_f + rel)["time"] + 7200)
                f_shifts.append(median_time_past(counterfactual, h_f)
                                - median_time_past(chain, h_f))
                a_shifts.append(anchor_time(counterfactual, h_a)
                                - anchor_time(chain, h_a))
            assert (min(f_shifts), max(f_shifts)) == (0, 0), filename
            assert (min(a_shifts), max(a_shifts)) == expected, (
                filename, rel)


def test_maximum_future_skew_tail_forces_stamps_until_real_time_catches_up():
    # The high skew cannot end abruptly: after a run through
    # h_A + K_A at +7200 s, an honest stamp (real time) would sit
    # at/below the previous median and BIP 113 would reject it.
    # Following miners must stamp just above the median; the
    # forced excess decays ~599 s per block and honest stamps
    # resume at the 8th block — bounded and self-correcting,
    # unlike the low freeze. Regular geometry, skew from h_F + 1.
    from merkle_demo import (block_time_valid, header_at,
                             previous_median_time_past, restamp_block,
                             simulated_chain, skew_chain_maximum_future)
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    h_f, h_a = 900_020, 900_026
    counterfactual = [dict(h) for h in chain]
    skew_chain_maximum_future(counterfactual, h_f + 1, h_a + 6)
    # The first honest stamp after the skew would be invalid.
    assert not block_time_valid(counterfactual, h_a + 7)
    excess = []
    for height in range(h_a + 7, h_a + 15):
        real = header_at(chain, height)["time"]
        stamp = max(real, previous_median_time_past(
            counterfactual, height) + 1)
        restamp_block(counterfactual, height, stamp)
        excess.append(stamp - real)
        assert block_time_valid(counterfactual, height)
    assert excess == [3601, 3002, 2403, 1804, 1205, 606, 7, 0]


def test_maximum_future_offset_is_bounded_and_input_not_mutated():
    from merkle_demo import (header_at, maximum_future_skew_outcomes,
                             skew_chain_maximum_future)
    chain = _vector_chain("signet-headers-2026-12-11.json")
    before = [(h["height"], h["time"], h["hash"]) for h in chain]
    h_f = chain[10]["height"]
    s = header_at(chain, h_f)["time"] + 600
    outcomes = maximum_future_skew_outcomes(
        chain, h_f, h_f + 6, s, chain_name="signet")
    assert [(h["height"], h["time"], h["hash"]) for h in chain] == before
    assert [o["offset_from_freshness"] for o in outcomes] == list(
        range(-5, 13))
    # An offset past the future bound, or negative, is an error —
    # the model must not silently assume stamps nodes would reject.
    for bad_offset in (-1, 7201):
        try:
            skew_chain_maximum_future(
                [dict(h) for h in chain], h_f, h_f + 6,
                offset=bad_offset)
        except ValueError:
            pass
        else:
            raise AssertionError("out-of-bound offset must raise")


# --- Round 14: C3 salt / privacy, measured ---

def _dictionary(size=2000):
    words = ["Yes.", "No.", "Approved.", "Proceed.", "Rejected.",
             "Confirmed.", "Agreed.", "Denied.", "OK.", "Done."]
    cands = [f"Candidate number {i}." for i in range(size)]
    for i, w in enumerate(words):
        cands[100 + i * 137] = w
    return cands


def test_salt_holder_recovers_short_body_by_dictionary():
    from merkle_demo import dictionary_recovery
    salt = secrets.token_bytes(32)
    headers = {"from": "a@example.com", "to": "b@example.com",
               "subject": "Approval", "date": "Sat, 12 Dec 2026 00:00:00 -0300",
               "message-id": "<r14@example.com>"}
    target = message_hash("Approved.", headers, [], salt)
    body, attempts = dictionary_recovery(target, _dictionary(), headers, salt)
    assert body == "Approved."
    assert attempts == 375  # 100 + 2*137 + 1: position in the dictionary


def test_without_the_salt_the_same_dictionary_recovers_nothing():
    from merkle_demo import dictionary_recovery
    salt = secrets.token_bytes(32)
    headers = {"from": "a@example.com", "to": "b@example.com",
               "subject": "Approval"}
    target = message_hash("Approved.", headers, [], salt)
    # Observer of the public anchor/log alone: no salt, or a guessed one.
    for wrong_salt in (b"", secrets.token_bytes(32)):
        body, attempts = dictionary_recovery(
            target, _dictionary(), headers, wrong_salt)
        assert body is None and attempts == 2000


def test_unknown_covered_headers_also_block_recovery():
    from merkle_demo import dictionary_recovery
    salt = secrets.token_bytes(32)
    headers = {"from": "a@example.com", "to": "b@example.com",
               "subject": "Approval", "date": "Sat, 12 Dec 2026 00:00:00 -0300",
               "message-id": "<r14@example.com>"}
    target = message_hash("Approved.", headers, [], salt)
    # Salt known, but date/message-id guessed wrong: no candidate matches.
    guessed = dict(headers, date="Sat, 12 Dec 2026 00:01:00 -0300")
    body, attempts = dictionary_recovery(target, _dictionary(), guessed, salt)
    assert body is None and attempts == 2000


def test_fresh_salt_hides_equality_reused_salt_leaks_it():
    headers = {"from": "a@example.com", "to": "b@example.com",
               "subject": "Approval"}
    salt = secrets.token_bytes(32)
    # Reused salt + same headers: identical bodies give identical H,
    # so equality (and one dictionary hit) transfers across messages.
    assert (message_hash("Yes.", headers, [], salt)
            == message_hash("Yes.", headers, [], salt))
    # Fresh salt per message: identical bodies are unlinkable by H.
    assert (message_hash("Yes.", headers, [], secrets.token_bytes(32))
            != message_hash("Yes.", headers, [], secrets.token_bytes(32)))


# --- Round 15: combined skew — low before issuance, high after ---
# Rounds 10-11 ran the low skew only after h_F (false rejection);
# round 13 ran the high skew (bounded widening upward). A low run
# ending at h_F depresses F itself: backdating room that grows
# with the run, unbounded by consensus. Combined with a high run
# after h_F, the window widens at both ends and the honest claim
# still verifies — silent except for the reported width.
# ---------------------------------------------------------------------------

def test_combined_skew_depresses_f_and_widens_both_ends():
    from merkle_demo import (combined_skew_outcomes, header_at,
                             simulated_chain)
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    h_f = 900_040
    s = header_at(chain, h_f)["time"] + 600
    rows = combined_skew_outcomes(chain, h_f, h_f + 6, s)
    assert [r["low_blocks"] for r in rows] == [0, 1, 6, 11, 20, 30]
    # Exact regular-geometry values: each low block freezes the
    # median ~599 s further behind; A is untouched by the low half
    # (its window is all post-h_F stamps) and moves the full 7200 s
    # under the high half. Width = 7200 + depression + 7200.
    expected = {0: (0, 7200, 14400), 1: (-599, 7799, 14999),
                6: (-3594, 10794, 17994), 11: (-6594, 13794, 20994),
                20: (-11992, 19192, 26392), 30: (-17990, 25190, 32390)}
    for r in rows:
        f_shift, width_low, width_combined = expected[r["low_blocks"]]
        assert r["f_shift"] == f_shift, r
        assert r["backdate_gain"] == -f_shift
        assert r["a_shift_low_only"] == 0
        assert r["a_shift_combined"] == 7200
        assert (r["width_low_only"], r["width_combined"]) == (
            width_low, width_combined)
        # Round 15 measured this as silent: the honest claim
        # verified at any width. Since round 17 adopted
        # W_max = 10800 + 600 * gap (14400 s at gap 6), the
        # widened window is rejected whenever it exceeds the cap:
        # the high-only case sits exactly at the cap and passes,
        # a 1-block low run already pushes past it. A claim one
        # second before the depressed F fails either way, and the
        # whole counterfactual respects BIP 113 through the
        # window (the low-to-high transition is consensus-valid).
        assert r["honest_ok_combined"] == (width_combined <= 14400), r
        assert r["earliest_claim_ok"] == (width_combined <= 14400), r
        assert not r["before_f_ok"]
        assert r["bip113_valid_through_window"]


def test_combined_skew_on_real_header_windows():
    # Same measurement on both frozen real windows, S ten minutes
    # after the freshness stamp. Positions are limited by the
    # 40-block windows: a low run of L blocks ending at h_F needs
    # L + 10 predecessors in-window, so L=11 has only 4 positions.
    from merkle_demo import combined_skew_outcomes, header_at
    cases = [
        ("real-headers-2026-12-10.json", "bitcoin",
         {1: (14, (-1646, -31), (10836, 14873)),
          6: (9, (-5290, -1913), (14932, 16043)),
          11: (4, (-7076, -6061), (17002, 17853))}),
        ("signet-headers-2026-12-11.json", "signet",
         {1: (14, (-1799, -26), (14846, 17336)),
          6: (9, (-5041, -2856), (17883, 20261)),
          11: (4, (-8059, -7485), (22773, 24096))}),
    ]
    for filename, chain_name, by_low in cases:
        chain = _vector_chain(filename)
        first, end = chain[0]["height"], chain[-1]["height"]
        for low, (n, f_range, width_range) in by_low.items():
            rows = []
            for h_f in range(first + 10 + low, end - 14):
                s = header_at(chain, h_f)["time"] + 600
                rows += combined_skew_outcomes(
                    chain, h_f, h_f + 6, s, low_lengths=(low,),
                    chain_name=chain_name)
            assert len(rows) == n, (filename, low)
            # F always depressed, A never moved by the low half and
            # always moved the full offset by the high half.
            assert (min(r["f_shift"] for r in rows),
                    max(r["f_shift"] for r in rows)) == f_range
            assert all(r["a_shift_low_only"] == 0
                       and r["a_shift_combined"] == 7200 for r in rows)
            assert (min(r["width_combined"] for r in rows),
                    max(r["width_combined"] for r in rows)) == width_range
            # Since round 17 the adopted W_max (14400 s at gap 6)
            # decides: combined windows at or under it verify,
            # wider ones are rejected as issuances.
            assert all(r["honest_ok_combined"]
                       == (r["width_combined"] <= 14400)
                       and r["earliest_claim_ok"]
                       == (r["width_combined"] <= 14400)
                       and not r["before_f_ok"]
                       and r["bip113_valid_through_window"]
                       for r in rows)


def test_combined_skew_input_not_mutated_and_bad_lengths_raise():
    from merkle_demo import combined_skew_outcomes, header_at
    chain = _vector_chain("signet-headers-2026-12-11.json")
    before = [(h["height"], h["time"], h["hash"]) for h in chain]
    h_f = chain[20]["height"]
    s = header_at(chain, h_f)["time"] + 600
    combined_skew_outcomes(chain, h_f, h_f + 6, s,
                           low_lengths=(0, 6), chain_name="signet")
    assert [(h["height"], h["time"], h["hash"]) for h in chain] == before
    for bad in (-1,):
        try:
            combined_skew_outcomes(chain, h_f, h_f + 6, s,
                                   low_lengths=(bad,),
                                   chain_name="signet")
        except ValueError:
            pass
        else:
            raise AssertionError("negative low run must raise")


# --- Round 16: maximum window width in seconds — priced, not adopted ---
# Round 15 prepared a decision: G_max caps blocks, not seconds, so a
# published W_max on A - F would bound the combined skew. This round
# prices it: honest false rejection vs attacked detection on both
# frozen windows, plus a Monte Carlo honest tail, because 18
# overlapping positions cannot carry a rate.
# ---------------------------------------------------------------------------

def test_width_cap_tradeoff_on_real_header_windows():
    from merkle_demo import window_width_cap_tradeoff
    cases = {
        # filename: (chain, {cap: (honest_rejected, {low: detected})})
        "real-headers-2026-12-10.json": ("bitcoin", {
            7200: (2, {0: 18, 1: 17, 6: 12, 11: 7}),
            9000: (0, {0: 18, 1: 17, 6: 12, 11: 7}),
            10800: (0, {0: 15, 1: 17, 6: 12, 11: 7}),
            14400: (0, {0: 2, 1: 3, 6: 9, 11: 7}),
            18000: (0, {0: 0, 1: 0, 6: 0, 11: 0}),
        }),
        "signet-headers-2026-12-11.json": ("signet", {
            7200: (16, {0: 18, 1: 17, 6: 12, 11: 7}),
            9000: (4, {0: 18, 1: 17, 6: 12, 11: 7}),
            10800: (0, {0: 18, 1: 17, 6: 12, 11: 7}),
            14400: (0, {0: 16, 1: 17, 6: 12, 11: 7}),
            18000: (0, {0: 0, 1: 0, 6: 11, 11: 7}),
        }),
    }
    for filename, (chain_name, expected) in cases.items():
        chain = _vector_chain(filename)
        rows = window_width_cap_tradeoff(
            chain, caps=tuple(expected), chain_name=chain_name)
        for row in rows:
            honest_rejected, detected = expected[row["cap"]]
            assert row["honest_n"] == 18
            assert row["honest_rejected"] == honest_rejected, row
            assert {low: a["detected"]
                    for low, a in row["attacked"].items()} == detected
            assert {low: a["n"] for low, a in row["attacked"].items()} == {
                0: 18, 1: 17, 6: 12, 11: 7}
    # The reference-width cap is not viable honestly: it rejects
    # most honest Signet windows. Twice the reference width rejects
    # no honest sample window and still catches every 11-block
    # combined skew, but most short skews pass under it on mainnet.


def test_honest_width_tail_simulation_prices_the_cap():
    from merkle_demo import honest_window_width_simulation
    sim = honest_window_width_simulation(gap=6)
    # Deterministic (fixed seed): mean at the 7200 s reference, wide
    # tail. A 9000 s cap rejects 0/18 frozen mainnet positions yet
    # ~18% of honest gap-6 issuances in this model — the frozen
    # window was a fast stretch, not a calibration sample.
    assert 7100 < sim["mean"] < 7250
    assert 6800 < sim["p50"] < 7100
    assert 9700 < sim["p90"] < 10200
    assert 12400 < sim["p99"] < 13400
    rates = sim["false_rejection_rate"]
    assert 0.43 < rates[7200] < 0.47
    assert 0.16 < rates[9000] < 0.20
    assert 0.04 < rates[10800] < 0.07
    assert 0.001 < rates[14400] < 0.004
    # Mean width grows with the gap (3600 + 600*gap in the model),
    # so a flat cap penalises slow anchoring twice; the candidate
    # gap-dependent shape 10800 + 600*gap keeps the modelled honest
    # false-rejection rate under ~0.25% at every gap 0..6.
    for gap in (0, 1, 3, 6):
        cap = 10800 + 600 * gap
        row = honest_window_width_simulation(gap=gap, caps=(cap,))
        assert abs(row["mean"] - (3600 + 600 * gap)) < 60
        assert row["false_rejection_rate"][cap] < 0.0025


def test_width_cap_helpers_validate_and_do_not_mutate():
    from merkle_demo import (honest_window_width_simulation,
                             window_width_cap_tradeoff)
    chain = _vector_chain("signet-headers-2026-12-11.json")
    before = [(h["height"], h["time"], h["hash"]) for h in chain]
    window_width_cap_tradeoff(chain, caps=(14400,), low_lengths=(6,),
                              chain_name="signet")
    assert [(h["height"], h["time"], h["hash"]) for h in chain] == before
    bad_calls = [
        lambda: window_width_cap_tradeoff(chain, caps=(0,)),
        lambda: window_width_cap_tradeoff(chain, gap=0),
        lambda: window_width_cap_tradeoff(chain, low_lengths=(-1,)),
        lambda: honest_window_width_simulation(trials=0),
        lambda: honest_window_width_simulation(caps=(-1,)),
        lambda: honest_window_width_simulation(mean_interval=0),
    ]
    for call in bad_calls:
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("invalid width-cap input must raise")


# --- Round 17: maximum window width adopted — W_max = 10800 + 600*gap --
# Round 16 priced three shapes (no cap, flat 14400 s, gap-dependent).
# Adopted 2026-12-12: the gap-dependent cap. At the reference gap 6
# it equals the flat 14400 s that measured best; unlike the flat cap
# it tracks the mean honest width (3600 + 600*gap), so slow
# anchoring is not penalised twice. Enforced only against the
# confirmation-delayed A (headers supplied).
# ---------------------------------------------------------------------------

def test_window_width_cap_formula():
    from merkle_demo import window_width_cap
    assert window_width_cap(0) == 10800
    assert window_width_cap(1) == 11400
    assert window_width_cap(6) == 14400  # the flat cap round 16 priced
    assert window_width_cap(12) == 18000
    try:
        window_width_cap(-1)
    except ValueError:
        pass
    else:
        raise AssertionError("negative gap must raise")


def test_adopted_cap_passes_honest_and_rejects_combined_skew():
    from merkle_demo import (anchor_root, freshness_record, header_at,
                             simulated_chain, skew_chain_maximum_future,
                             skew_chain_minimum_legal,
                             verify_issuance_window)
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    h_f, h_a = 900_040, 900_046
    s = header_at(chain, h_f)["time"] + 600
    anchor = anchor_root(bytes(32),
                         block_time=header_at(chain, h_a)["time"],
                         block_height=h_a)
    honest = verify_issuance_window(
        s, freshness_record(chain, h_f), anchor, chain)
    assert honest["ok"] and honest["window_width"] == 7200
    assert honest["window_width_cap"] == 14400
    assert honest["window_width_cap_checked"]
    # The round-15 combined skew (11 low blocks ending at h_F, then
    # maximum-future stamps): width 20994 s, now rejected as an
    # issuance instead of verifying silently.
    skewed = [dict(h) for h in chain]
    skew_chain_minimum_legal(skewed, h_f - 10, h_f)
    skew_chain_maximum_future(skewed, h_f + 1, h_a + 6)
    attacked = verify_issuance_window(
        s, freshness_record(skewed, h_f),
        anchor_root(bytes(32),
                    block_time=header_at(skewed, h_a)["time"],
                    block_height=h_a),
        skewed)
    assert not attacked["ok"]
    assert attacked["window_width"] == 20994
    assert "W_max" in attacked["reason"]


def test_cap_tracks_gap_and_needs_delayed_anchor_time():
    from merkle_demo import (anchor_root, freshness_record, header_at,
                             simulated_chain, verify_issuance_window)
    # A wider published gap gets a wider cap: gap 12 honest width
    # 10800 s passes under W_max = 18000 s — when the wider G_max
    # is the chain's published value known to the verifier
    # (published_g_max), not merely asserted in the bundle
    # (round 18; the bundle-only version is rejected in
    # test_bundle_cannot_widen_g_max).
    chain = simulated_chain(900_000, 1_700_000_000, 90)
    h_f = 900_040
    s = header_at(chain, h_f)["time"] + 600
    wide_gap = verify_issuance_window(
        s, freshness_record(chain, h_f, g_max=12),
        anchor_root(bytes(32),
                    block_time=header_at(chain, h_f + 12)["time"],
                    block_height=h_f + 12),
        chain, published_g_max=12)
    assert wide_gap["ok"] and wide_gap["window_width"] == 10800
    assert wide_gap["window_width_cap"] == 18000
    # The priced tail: an honest but slow chain (1300 s intervals)
    # produces a 15600 s window at gap 6 and is false-rejected —
    # the ~0.23% modelled cost round 16 measured, accepted.
    slow = simulated_chain(900_000, 1_700_000_000, 80,
                           block_interval=1300)
    s_slow = header_at(slow, h_f)["time"] + 600
    slow_res = verify_issuance_window(
        s_slow, freshness_record(slow, h_f),
        anchor_root(bytes(32),
                    block_time=header_at(slow, h_f + 6)["time"],
                    block_height=h_f + 6),
        slow)
    assert not slow_res["ok"] and slow_res["window_width"] == 15600
    # Without headers the issuance claim does not verify at all
    # (round 18), so the cap is reported unchecked alongside the
    # rejection, not enforced against the raw anchor stamp.
    no_headers = verify_issuance_window(
        s, freshness_record(chain, h_f),
        anchor_root(bytes(32),
                    block_time=header_at(chain, h_f + 6)["time"],
                    block_height=h_f + 6))
    assert not no_headers["ok"]
    assert "headers are required" in no_headers["reason"]
    assert not no_headers["window_width_cap_checked"]


# ---------------------------------------------------------------------------
# Round 18 (2026-12-12): bundle-trusted fields. The verifier checked
# B_F against the headers but trusted three other bundle assertions:
# freshness["time"] (F itself), freshness["g_max"], and — without
# headers — everything, returning ok=True with "not checked" flags.
# Each hole backdated a claim with no miner skew at all; the g_max
# hole was unbounded (commit today to an old block hash, inflate
# g_max to match, and W_max grows with the gap so the cap never
# binds). These tests pin the fixes.
# ---------------------------------------------------------------------------

def test_bundle_freshness_time_lie_rejected():
    from merkle_demo import (anchor_root, freshness_record, header_at,
                             simulated_chain, verify_issuance_window)
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    h_f, h_a = 900_040, 900_046
    s = header_at(chain, h_f)["time"] + 600
    anchor = anchor_root(bytes(32),
                         block_time=header_at(chain, h_a)["time"],
                         block_height=h_a)
    honest = freshness_record(chain, h_f)
    assert verify_issuance_window(s, honest, anchor, chain)["ok"]
    # Real hash, real height, F stated 7200 s early: before round 18
    # this verified with width exactly at the 14400 s cap — two
    # hours of backdating bought by editing one bundle field.
    lie = dict(honest)
    lie["time"] = honest["time"] - 7200
    res = verify_issuance_window(lie["time"], lie, anchor, chain)
    assert not res["ok"]
    assert "does not match the median-time-past" in res["reason"]
    # Even a 1-second lie is rejected, in either direction: F is
    # recomputed from headers, not negotiated with the bundle.
    for delta in (-1, 1):
        off = dict(honest)
        off["time"] = honest["time"] + delta
        assert not verify_issuance_window(s, off, anchor, chain)["ok"]
    # The display-only raw block time is checked the same way.
    lie2 = dict(honest)
    lie2["block_time"] = honest["block_time"] - 7200
    res2 = verify_issuance_window(s, lie2, anchor, chain)
    assert not res2["ok"]
    assert "block time" in res2["reason"]


def test_bundle_cannot_widen_g_max():
    from merkle_demo import (anchor_root, freshness_record, header_at,
                             simulated_chain, verify_issuance_window)
    chain = simulated_chain(900_000, 1_700_000_000, 200)
    h_a = 900_046
    anchor = anchor_root(bytes(32),
                         block_time=header_at(chain, h_a)["time"],
                         block_height=h_a)
    # Commit today to a block 26 back and inflate the bundle's
    # g_max to cover the gap: before round 18 this verified, and
    # the same trick with a years-old block hash backdated without
    # limit (W_max scales with the gap, so the cap never binds).
    old = freshness_record(chain, 900_020, g_max=10 ** 9)
    res = verify_issuance_window(old["time"] + 600, old, anchor, chain)
    assert not res["ok"]
    assert "G_max" in res["reason"]
    assert res["gap_blocks"] == 26
    # A bundle may publish a stricter G_max than the chain's: gap 6
    # against a bundle g_max of 3 is rejected.
    strict = freshness_record(chain, 900_040, g_max=3)
    s = header_at(chain, 900_040)["time"] + 600
    assert not verify_issuance_window(s, strict, anchor, chain)["ok"]
    # A wider gap verifies only when the wider G_max is the chain's
    # published value supplied to the verifier independently.
    wide = freshness_record(chain, 900_034, g_max=12)
    s_wide = header_at(chain, 900_034)["time"] + 600
    assert not verify_issuance_window(s_wide, wide, anchor, chain)["ok"]
    assert verify_issuance_window(
        s_wide, wide, anchor, chain, published_g_max=12)["ok"]


def test_forged_freshness_without_headers_never_verifies():
    from merkle_demo import (anchor_root, header_at, simulated_chain,
                             verify_issuance_window)
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    h_f, h_a = 900_040, 900_046
    s = header_at(chain, h_f)["time"] + 600
    anchor = anchor_root(bytes(32),
                         block_time=header_at(chain, h_a)["time"],
                         block_height=h_a)
    # Entirely invented freshness record, plausible window math:
    # before round 18 this returned ok=True (flags said unchecked,
    # but ok is what a binary downstream reads).
    forged = {"block_hash": "00" * 32, "height": h_f, "time": s - 3600,
              "block_time": s, "chain": "bitcoin", "g_max": 6}
    res = verify_issuance_window(s, forged, anchor, chain=None)
    assert not res["ok"]
    assert "headers are required" in res["reason"]
    assert res["window"] == (s - 3600, anchor["block_time"])
    assert res["freshness_checked_against_chain"] is False
    assert res["window_width_cap_checked"] is False


# ---------------------------------------------------------------------------
# Round 19 (2026-12-12): anchor inclusion. Round 18 left one trusted
# field: the anchor record itself. verify_issued_message checked
# leaf -> root against the bundle's stated root and read h_A from the
# bundle, with nothing showing the root sits in that block. Fabricate
# today committing to an old B_F, invent root + height h_F+6, and the
# bundle verified as issued in the old window — unbounded backdating
# with no miner cooperation. These tests pin the SPV-style fix: the
# anchor transaction must commit to the root and its Merkle branch
# must lead to the Merkle root committed in the header at h_A.
# ---------------------------------------------------------------------------

def test_invented_anchor_never_verifies_as_issuance():
    from merkle_demo import (anchor_root, author_sign, bind_signature,
                             freshness_record, header_at, merkle_proof,
                             merkle_root, message_hash, simulated_chain,
                             verify_issued_message)
    # "Today" is the tip (height 900_199); the fabrication commits to
    # B_F from height 900_040 and claims an anchor at 900_046 that was
    # never mined anywhere. Before round 19 this returned ok=True.
    chain = simulated_chain(900_000, 1_700_000_000, 200)
    h_f = 900_040
    freshness = freshness_record(chain, h_f)
    h = message_hash("Fabricated today, claimed old.",
                     {"from": "a@example.com", "to": "b@example.com",
                      "subject": "Test"}, [], secrets.token_bytes(32),
                     freshness_block_hash=bytes.fromhex(
                         freshness["block_hash"]))
    leaf = bind_signature(h, author_sign(secrets.token_bytes(32), h))
    leaves = [leaf] + [secrets.token_bytes(32) for _ in range(7)]
    invented = anchor_root(merkle_root(leaves),
                           block_time=header_at(chain, h_f + 6)["time"],
                           block_height=h_f + 6)
    res = verify_issued_message(leaf, merkle_proof(leaves, 0), invented,
                                freshness, freshness["time"] + 3600, chain)
    assert not res["ok"]
    assert "no transaction inclusion proof" in res["reason"]
    assert res["anchor_checked_against_chain"] is False


def test_embedded_anchor_verifies_and_tampering_rejects():
    from merkle_demo import (embed_anchor, header_at, simulated_chain,
                             tx_id, tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion, verify_tx_branch)
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    root = secrets.token_bytes(32)
    others = [secrets.token_bytes(32) for _ in range(5)]
    anchor = embed_anchor(chain, 900_046, root, other_txids=others,
                          index=3)
    ok, _ = verify_anchor_inclusion(anchor, chain)
    assert ok
    # Branch math is Bitcoin's: dSHA-256 pairs, odd node duplicated,
    # and every position in a 7-tx tree proves against the same root.
    txids = [secrets.token_bytes(32) for _ in range(7)]
    tree_root = tx_merkle_root(txids)
    for i, txid in enumerate(txids):
        assert verify_tx_branch(txid, tx_merkle_branch(txids, i), tree_root)
    assert tx_id(b"x") != tx_id(b"y")
    # Each tampering rejects: wrong block, wrong time, swapped root,
    # flipped branch sibling, malformed proof.
    wrong_block = dict(anchor, block_height=900_047,
                       block_time=header_at(chain, 900_047)["time"])
    assert not verify_anchor_inclusion(wrong_block, chain)[0]
    wrong_time = dict(anchor, block_time=anchor["block_time"] - 3600)
    ok, why = verify_anchor_inclusion(wrong_time, chain)
    assert not ok and "block time" in why
    swapped = dict(anchor, root=secrets.token_bytes(32).hex())
    ok, why = verify_anchor_inclusion(swapped, chain)
    assert not ok and "does not commit" in why
    import copy
    flipped = copy.deepcopy(anchor)
    sib = bytearray(bytes.fromhex(flipped["inclusion"]["branch"][0]["sibling"]))
    sib[0] ^= 1
    flipped["inclusion"]["branch"][0]["sibling"] = bytes(sib).hex()
    ok, why = verify_anchor_inclusion(flipped, chain)
    assert not ok and "not in the claimed block" in why
    malformed = copy.deepcopy(anchor)
    malformed["inclusion"]["branch"] = [{"sibling": "zz", "is_left": True}]
    assert not verify_anchor_inclusion(malformed, chain)[0]


def test_anchor_block_time_lie_rejected_in_window_check():
    from merkle_demo import (freshness_record, header_at, simulated_chain,
                             verify_issuance_window)
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    assert verify_issuance_window(s, freshness, anchor, chain)["ok"]
    lie = dict(anchor, block_time=anchor["block_time"] - 7200)
    res = verify_issuance_window(s, freshness, lie, chain)
    assert not res["ok"] and "anchor block time" in res["reason"]
    # An anchor height outside the supplied headers rejects too.
    chain2 = simulated_chain(900_000, 1_700_000_000, 80)
    fresh2 = freshness_record(chain2, 900_040, g_max=10 ** 9)
    outside = dict(anchor, block_height=900_500,
                   block_time=header_at(chain2, 900_046)["time"])
    res2 = verify_issuance_window(s, fresh2, outside, chain2,
                                  published_g_max=10 ** 9)
    assert not res2["ok"] and ("not in the supplied headers" in res2["reason"]
                           or "through height" in res2["reason"])


def test_same_block_anchor_is_not_issuable():
    from merkle_demo import (embed_anchor, freshness_record,
                             simulated_chain, verify_issuance_window)
    # Gap 0 was allowed by §8.3 as written (0 <= h_A - h_F). It cannot
    # happen honestly: the anchor tx in block h_F changes that block's
    # Merkle root, hence B_F — the very hash the content commits to.
    # Embedding there invalidates the freshness record, so the lower
    # bound is 1, not 0 (round 19).
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    h_f = 900_040
    freshness = freshness_record(chain, h_f)
    anchor = embed_anchor(chain, h_f, secrets.token_bytes(32))
    res = verify_issuance_window(freshness["time"] + 600, freshness,
                                 anchor, chain)
    assert not res["ok"]
    assert "not a real block hash" in res["reason"]


def test_honest_bundle_reports_anchor_checked():
    from merkle_demo import verify_issued_message
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain)
    assert res["ok"], res["reason"]
    assert res["anchor_checked_against_chain"] is True
    # The explicit opt-out (fictional-anchor measurements only) still
    # verifies the window but reports the anchor as unchecked.
    bare = {k: v for k, v in anchor.items() if k != "inclusion"}
    res2 = verify_issued_message(leaf, proof, bare, freshness, s, chain,
                                 require_anchor_inclusion=False)
    assert res2["ok"] and res2["anchor_checked_against_chain"] is False


# ---------------------------------------------------------------------------
# Round 20 (2026-12-13): the header list itself, and gap 0 enforced.
# Round 19 left the headers asserted; the verifier read times/hashes
# at face value, so a header list with a broken prev_hash link, a
# missing block, or a reordered height verified like an honest one.
# And §8.3's gap lower bound of 1 was spec-only: taking the freshness
# record after embedding the anchor in the same block verified ok.
# ---------------------------------------------------------------------------

def test_gap_zero_anchor_rejected_even_taken_after_embedding():
    from merkle_demo import (embed_anchor, freshness_record,
                             simulated_chain, verify_issuance_window)
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    anchor = embed_anchor(chain, 900_040, secrets.token_bytes(32))
    # Freshness read after the anchor is already in block h_F: the
    # post-hoc shape round 19's test did not cover. Before round 20
    # this returned ok=True with gap_blocks == 0.
    freshness = freshness_record(chain, 900_040)
    res = verify_issuance_window(freshness["time"] + 600, freshness,
                                 anchor, chain)
    assert not res["ok"] and res["gap_blocks"] == 0
    assert "gap 0" in res["reason"] and "not" in res["reason"]


def test_verify_header_chain_accepts_honest_and_rejects_tampering():
    import copy
    from merkle_demo import simulated_chain, verify_header_chain
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    ok, _ = verify_header_chain(chain)
    assert ok
    assert not verify_header_chain([])[0]
    broken = copy.deepcopy(chain)
    broken[50]["prev_hash"] = bytes(32)
    ok, why = verify_header_chain(broken)
    assert not ok and ("does not link" in why
                       or "uncommitted assertions" in why)
    missing = copy.deepcopy(chain)
    del missing[45]
    ok, why = verify_header_chain(missing)
    assert not ok and "not consecutive" in why
    reordered = copy.deepcopy(chain)
    reordered[40], reordered[41] = reordered[41], reordered[40]
    assert not verify_header_chain(reordered)[0]
    duplicated = copy.deepcopy(chain)
    duplicated[41] = copy.deepcopy(duplicated[40])
    assert not verify_header_chain(duplicated)[0]
    # BIP 113: stamp a block at/below the previous-11 median. Linkage
    # and heights stay intact, so only the time rule can catch it.
    invalid_time = copy.deepcopy(chain)
    median = sorted(h["time"] for h in invalid_time[29:40])[5]
    invalid_time[40]["time"] = median
    ok, why = verify_header_chain(invalid_time)
    assert not ok and ("BIP 113" in why
                       or "uncommitted assertions" in why)
    malformed = copy.deepcopy(chain)
    malformed[40]["merkle_root"] = b"short"
    assert not verify_header_chain(malformed)[0]


def test_issuance_window_rejects_tampered_header_list():
    import copy
    from merkle_demo import verify_issuance_window
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    honest = verify_issuance_window(s, freshness, anchor, chain)
    assert honest["ok"] and honest["header_chain_checked"] is True
    def _at(c, height):
        return next(h for h in c if h["height"] == height)
    for mutate in (
            lambda c: _at(c, freshness["height"] + 6).__setitem__(
                "prev_hash", bytes(32)),
            lambda c: c.__delitem__(
                next(i for i, h in enumerate(c)
                     if h["height"] == freshness["height"] + 3)),
            lambda c: _at(c, freshness["height"] + 2).__setitem__(
                "height", 999_999)):
        bad = copy.deepcopy(chain)
        mutate(bad)
        res = verify_issuance_window(s, freshness, anchor, bad)
        assert not res["ok"], res
        assert "not one valid chain" in res["reason"]
        assert res["header_chain_checked"] is False


# ---------------------------------------------------------------------------
# Round 21 (2026-12-13): junk headers in the list, and malformed bundles.
# Round 20 scoped the header-chain check to the relied-on range and
# silently filtered everything else out, while the median windows were
# read by list POSITION. Six junk headers (height 0, low times) inserted
# just before h_F therefore shifted the freshness median window and
# depressed F by 4200 s, verifying a backdated claim under the width
# cap. Separately, malformed bundle fields (g_max as a string, a
# missing height, ...) crashed the verifier with TypeError/KeyError
# instead of rejecting.
# ---------------------------------------------------------------------------

def test_junk_headers_inserted_in_list_do_not_move_f():
    import copy
    from merkle_demo import median_time_past, verify_issuance_window
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    honest_f = median_time_past(chain, freshness["height"])
    idx = next(i for i, h in enumerate(chain)
               if h["height"] == freshness["height"])
    junk = [{"height": 0, "hash": bytes([i + 1]) * 32,
             "prev_hash": bytes(32), "merkle_root": bytes(32),
             "time": s - 7200} for i in range(6)]
    bad = chain[:idx] + junk + chain[idx:]
    # The median itself is addressed by height now: junk entries,
    # wherever they sit, cannot move it (before round 21 this read
    # 4200 s low), and neither can list order.
    assert median_time_past(bad, freshness["height"]) == honest_f
    assert median_time_past(list(reversed(chain)),
                            freshness["height"]) == honest_f
    # And the issuance verifier rejects the doctored list outright:
    # no entry is silently filtered out of scope any more.
    forged = dict(freshness, time=honest_f - 4200)
    res = verify_issuance_window(honest_f - 4200, forged, anchor, bad)
    assert not res["ok"] and "not one valid chain" in res["reason"]
    # A single non-header entry anywhere in the list also rejects,
    # as does a list that starts after h_F - 10 (relied-on headers
    # missing) — cleanly, with a reason, not a crash.
    for doctored in (chain[:idx] + [{"height": "junk"}] + chain[idx:],
                     chain[idx - 5:]):
        res = verify_issuance_window(s, freshness, anchor,
                                     copy.deepcopy(doctored))
        assert not res["ok"], res


def test_malformed_bundle_fields_reject_instead_of_crashing():
    from merkle_demo import verify_issued_message, verify_issuance_window
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    cases = [
        (s, dict(freshness, g_max="999"), anchor),
        (s, dict(freshness, height="900020"), anchor),
        (s, dict(freshness, height=float(freshness["height"])), anchor),
        (s, dict(freshness, time=True), anchor),
        (s, {k: v for k, v in freshness.items() if k != "height"}, anchor),
        (s, {k: v for k, v in freshness.items() if k != "block_hash"},
         anchor),
        (s, freshness, dict(anchor, block_height="900026")),
        (s, freshness, dict(anchor, block_time=None)),
        ("soon", freshness, anchor),
        (s, None, anchor),
        (s, freshness, None),
    ]
    for claimed, fr, an in cases:
        res = verify_issuance_window(claimed, fr, an, chain)
        assert not res["ok"] and res["reason"], (claimed, fr, an, res)
    # Truthy is not True: external as a string must not pass.
    res = verify_issuance_window(s, freshness,
                                 dict(anchor, external="false"), chain)
    assert not res["ok"] and "external" in res["reason"]
    # The full bundle verifier likewise: short root, string is_left
    # (bool("false") is True — coercion must not decide a branch).
    import copy
    short_root = copy.deepcopy(anchor)
    short_root["root"] = "abcd"
    res = verify_issued_message(leaf, proof, short_root, freshness, s,
                                chain)
    assert not res["ok"]
    string_left = copy.deepcopy(anchor)
    for step in string_left["inclusion"]["branch"]:
        step["is_left"] = "false"
    res = verify_issued_message(leaf, proof, string_left, freshness, s,
                                chain)
    assert not res["ok"] and "malformed" in res["reason"]


# ---------------------------------------------------------------------------
# Round 22 — proof-of-work: internal consistency (round 20) let a
# fabricated header list pass, and "hash <= target from the header's own
# nBits" alone would too (easy bits mine themselves). The target must
# also sit under a ceiling the verifier configures for the chain.
# ---------------------------------------------------------------------------

def test_compact_target_decoding_and_invalid_encodings():
    from merkle_demo import BITCOIN_POW_LIMIT_BITS, compact_target
    # Mainnet pow limit: 0xffff * 2^208.
    assert compact_target(BITCOIN_POW_LIMIT_BITS) == 0xFFFF << 208
    assert compact_target(0x207FFFFF) == 0x7FFFFF << 232  # easiest
    assert compact_target(0x0300FFFF) == 0xFFFF
    # Negative, overflow, zero and malformed encodings are invalid.
    for bits in (0x1D80FFFF, 0x2300FFFF, 0x2200FFFF, 0x21010000,
                 0, 0x1D000000, -1, 0x1_0000_0000, "1d00ffff", True):
        assert compact_target(bits) is None, hex(bits) if isinstance(bits, int) else bits


def test_easy_bits_fabrication_meets_own_target_but_not_the_ceiling():
    import copy
    from merkle_demo import (BITCOIN_POW_LIMIT_BITS, compact_target,
                             parse_block_header, verify_header_pow,
                             verify_issuance_window)
    # Fabricate and mine an easy-bits header: a couple of hashes.
    easy_bits, nonce = 0x207FFFFF, 0
    while True:
        raw = ((1).to_bytes(4, "little") + bytes(32) + bytes(32)
               + (1_800_000_000).to_bytes(4, "little")
               + easy_bits.to_bytes(4, "little")
               + nonce.to_bytes(4, "little"))
        parsed = parse_block_header(raw)
        if int.from_bytes(parsed["hash"], "big") <= compact_target(easy_bits):
            break
        nonce += 1
    assert nonce < 1000  # trivial work — that is the point
    fake = [{"height": 1, "hash": parsed["hash"],
             "prev_hash": parsed["prev_hash"],
             "merkle_root": parsed["merkle_root"],
             "time": parsed["time"], "header_bytes": raw}]
    # Under its own target it "passes"; under the chain ceiling it
    # is rejected. The ceiling is verifier configuration.
    ok, _ = verify_header_pow(fake, compact_target(easy_bits))
    assert ok
    ok, why = verify_header_pow(fake, compact_target(BITCOIN_POW_LIMIT_BITS))
    assert not ok and "ceiling" in why
    # The dict may not state fields different from the worked bytes.
    lying = copy.deepcopy(fake)
    lying[0]["time"] += 3600
    ok, why = verify_header_pow(lying, compact_target(easy_bits))
    assert not ok and "does not match" in why
    # A header without its 80 bytes cannot be PoW-checked at all.
    bare = [{k: v for k, v in fake[0].items() if k != "header_bytes"}]
    ok, why = verify_header_pow(bare, compact_target(easy_bits))
    assert not ok and "80-byte" in why
    # Wired into issuance: the simulated chain has no work to check,
    # so demanding PoW rejects it; without a ceiling PoW is reported
    # unchecked, never silently assumed.
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    res = verify_issuance_window(
        s, freshness, anchor, chain,
        pow_max_target=compact_target(BITCOIN_POW_LIMIT_BITS))
    assert not res["ok"] and "proof-of-work" in res["reason"]
    assert res["header_pow_checked"] is False
    res = verify_issuance_window(s, freshness, anchor, chain)
    assert res["ok"] and res["header_pow_checked"] is False


# Round 23 (2026-12-13): real anchor transaction parsing. Round 19's
# anchor tx was a tagged stand-in; production receives a raw Bitcoin
# transaction. The root counts only in exactly one canonical
# OP_RETURN output — R elsewhere in the bytes is a decoy — the txid
# is over the stripped serialization for SegWit, malformed bytes
# reject instead of crashing, and require_real_anchor_tx (the
# production setting) rejects the stand-in.

def test_real_transaction_parser_against_genesis_coinbase():
    from merkle_demo import anchor_transaction_root, parse_bitcoin_transaction
    # The genesis coinbase, a fixed public vector: parser and txid
    # must reproduce it exactly (display txid is the byte-reversed
    # internal hash).
    raw = bytes.fromhex(
        "01000000" + "01" + "00" * 32
        + "ffffffff4d04ffff001d0104455468652054696d65732030332f4a"
        "616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f6620"
        "7365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2"
        "052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e039"
        "09a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba"
        "0b8d578a4c702b6bf11d5fac00000000")
    parsed = parse_bitcoin_transaction(raw)
    assert parsed is not None
    assert parsed["version"] == 1 and parsed["segwit"] is False
    assert parsed["is_coinbase"] is True
    assert parsed["outputs"][0]["value"] == 50 * 100_000_000
    assert parsed["txid"][::-1].hex() == (
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")
    assert parsed["wtxid"] == parsed["txid"]
    # A coinbase is never an anchor, whatever it carries.
    assert anchor_transaction_root(raw) is None


def test_real_op_return_anchor_verifies_and_standin_rejects():
    import copy
    from merkle_demo import (anchor_transaction_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, parse_bitcoin_transaction,
                             verify_anchor_inclusion, verify_issued_message)
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    root = bytes.fromhex(anchor["root"])
    # The production setting rejects the simulated stand-in.
    res = verify_issued_message(leaf, proof, anchor, freshness, s, chain,
                                require_real_anchor_tx=True)
    assert not res["ok"] and "stand-in" in res["reason"]
    assert res["anchor_real_tx_checked"] is False
    # A real legacy anchor tx (with change) verifies end to end.
    real_chain = _chain()
    fresh2 = dict(freshness)
    from merkle_demo import freshness_record
    fresh2 = freshness_record(real_chain, 900_020)
    # Same geometry as _honest_issuance, so S stays inside [F, A];
    # only the anchor transaction changes.
    tx = build_op_return_anchor_transaction(
        root, prev_txid=secrets.token_bytes(32), prev_vout=1,
        change_value=12345, change_script=b"\x00\x14" + bytes(20))
    assert anchor_transaction_root(tx) == root
    real_anchor = embed_anchor(real_chain, 900_026, root, tx_bytes=tx)
    res = verify_issued_message(leaf, proof, real_anchor, fresh2, s,
                                real_chain, require_real_anchor_tx=True)
    assert res["ok"], res["reason"]
    assert res["anchor_real_tx_checked"] is True
    # SegWit form of the same transaction: witness added, txid
    # unchanged (stripped serialization), wtxid different — and the
    # wtxid must not verify against the header's Merkle root.
    segwit_tx = (tx[:4] + b"\x00\x01" + tx[4:-4]
                 + b"\x01\x20" + secrets.token_bytes(32) + tx[-4:])
    parsed = parse_bitcoin_transaction(segwit_tx)
    assert parsed["segwit"] is True
    assert parsed["txid"] == parse_bitcoin_transaction(tx)["txid"]
    assert parsed["wtxid"] != parsed["txid"]
    assert anchor_transaction_root(segwit_tx) == root
    sw_chain = _chain()
    sw_anchor = embed_anchor(sw_chain, 900_026, root, tx_bytes=segwit_tx)
    ok, _ = verify_anchor_inclusion(sw_anchor, sw_chain,
                                    require_real_tx=True)
    assert ok
    wtxid_claim = copy.deepcopy(sw_anchor)
    wtxid_claim["inclusion"]["txid"] = parsed["wtxid"].hex()
    ok, why = verify_anchor_inclusion(wtxid_claim, sw_chain,
                                      require_real_tx=True)
    assert not ok and "txid" in why
    # The stated index must be the position the branch describes.
    index_lie = copy.deepcopy(sw_anchor)
    index_lie["inclusion"]["index"] = 0  # claims the coinbase slot
    ok, why = verify_anchor_inclusion(index_lie, sw_chain,
                                      require_real_tx=True)
    assert not ok and "index" in why


def test_op_return_decoys_and_ambiguity_reject():
    from merkle_demo import anchor_transaction_root
    root = secrets.token_bytes(32)
    other = secrets.token_bytes(32)

    def tx(outputs, script_sig=b"", coinbase=False):
        prev = bytes(32) if coinbase else secrets.token_bytes(32)
        vout = 0xFFFFFFFF if coinbase else 0
        raw = (2).to_bytes(4, "little") + b"\x01" + prev
        raw += vout.to_bytes(4, "little")
        raw += bytes([len(script_sig)]) + script_sig
        raw += (0xFFFFFFFD).to_bytes(4, "little")
        raw += bytes([len(outputs)])
        for value, script in outputs:
            raw += value.to_bytes(8, "little", signed=True)
            raw += bytes([len(script)]) + script
        return raw + (0).to_bytes(4, "little")

    canonical = b"\x6a\x20" + root
    assert anchor_transaction_root(tx([(0, canonical)])) == root
    # R in the scriptSig, OP_RETURN carrying something else: the
    # transaction commits to `other`, never to R — decoy rejected
    # by comparison, exactly as the verifier does it.
    assert anchor_transaction_root(
        tx([(0, b"\x6a\x20" + other)], script_sig=root)) == other
    # Two OP_RETURN outputs: ambiguous, even if one carries R.
    assert anchor_transaction_root(
        tx([(0, canonical), (0, b"\x6a\x20" + other)])) is None
    # Non-minimal push, split pushes, nonzero value, OP_RETURN not
    # the first opcode, coinbase: none is the canonical commitment.
    assert anchor_transaction_root(
        tx([(0, b"\x6a\x4c\x20" + root)])) is None
    assert anchor_transaction_root(
        tx([(0, b"\x6a\x10" + root[:16] + b"\x10" + root[16:])])) is None
    assert anchor_transaction_root(tx([(1, canonical)])) is None
    assert anchor_transaction_root(tx([(0, b"\x51" + canonical)])) is None
    assert anchor_transaction_root(
        tx([(0, canonical)], script_sig=b"\x04\x00\x00\x00\x00",
           coinbase=True)) is None


def test_malformed_anchor_transactions_reject_not_crash():
    import copy
    from merkle_demo import (build_op_return_anchor_transaction,
                             parse_bitcoin_transaction,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    good = build_op_return_anchor_transaction(
        root, prev_txid=secrets.token_bytes(32))
    assert parse_bitcoin_transaction(good) is not None
    malformed = [
        good + b"\x00",                       # trailing byte
        good[:-1],                            # truncated locktime
        good[:4] + b"\xfd\x01\x00" + good[5:],  # non-canonical varint
        good[:4] + b"\x00\x02" + good[4:],    # SegWit flag != 1
        good[:4] + b"\x00\x01" + good[4:-4] + b"\x00" + good[-4:],
        # ^ SegWit serialization with an empty witness
        (3).to_bytes(4, "little") + good[4:],  # version 3
        good[:41] + b"\xff" + good[42:],      # scriptSig length overrun
    ]
    # Zero outputs and out-of-range values, built by hand.
    base = good[:42]  # through the empty scriptSig length
    malformed.append(base + (0xFFFFFFFD).to_bytes(4, "little")
                     + b"\x00" + (0).to_bytes(4, "little"))
    for value in (-1, 21_000_000 * 100_000_000 + 1):
        malformed.append(
            base + (0xFFFFFFFD).to_bytes(4, "little") + b"\x01"
            + value.to_bytes(8, "little", signed=True)
            + b"\x22\x6a\x20" + root + (0).to_bytes(4, "little"))
    for raw in malformed:
        assert parse_bitcoin_transaction(raw) is None, raw.hex()
    # In a bundle, garbage anchor bytes reject with a reason.
    _, _, anchor, _, _, chain = _honest_issuance()
    garbage = copy.deepcopy(anchor)
    garbage["inclusion"]["tx"] = malformed[0].hex()
    ok, why = verify_anchor_inclusion(garbage, chain,
                                      require_real_tx=True)
    assert not ok and "well-formed" in why


# ---------------------------------------------------------------------------
# Round 24 (2026-12-13): chain identity pinned, not asserted.
# Rounds 20-23 made a supplied header list internally consistent,
# worked and anchored, but a wholly fabricated self-consistent
# chain set in 2010 still verified as issuance, and the bundle's
# chain name was only checked against itself, so both records could
# be relabelled together. The verifier can now pin identity:
# `checkpoint` (height, hash) from its own source, with continuity
# of the supplied list from checkpoint to relied-on headers, and
# `expected_chain`. Unpinned identity is reported unchecked.
# ---------------------------------------------------------------------------

def _fabricated_issuance():
    """A self-consistent invented chain + bundle, relabelled."""
    from merkle_demo import (embed_anchor, freshness_record,
                             simulated_chain)
    chain = simulated_chain(900_000, 1_700_000_000, 40, seed=b"attacker")
    freshness = freshness_record(chain, 900_020, chain_name="signet")
    anchor = embed_anchor(chain, 900_026, secrets.token_bytes(32))
    anchor["chain"] = "signet"
    return freshness, anchor, freshness["block_time"], chain


def test_fabricated_chain_verifies_unpinned_and_rejects_pinned():
    from merkle_demo import header_at, verify_issuance_window
    _, _, anchor, freshness, s, chain = _honest_issuance()
    checkpoint = (900_000, header_at(chain, 900_000)["hash"])
    # Honest bundle passes pinned, flags report the checks ran.
    res = verify_issuance_window(s, freshness, anchor, chain,
                                 checkpoint=checkpoint,
                                 expected_chain="bitcoin")
    assert res["ok"], res["reason"]
    assert res["checkpoint_checked"] is True
    assert res["chain_name_checked"] is True
    # The fabricated 2010-style chain: unpinned it verifies (that is
    # the hole), with identity honestly reported unchecked...
    f_fresh, f_anchor, f_s, f_chain = _fabricated_issuance()
    res = verify_issuance_window(f_s, f_fresh, f_anchor, f_chain)
    assert res["ok"], res["reason"]
    assert res["checkpoint_checked"] is False
    assert res["chain_name_checked"] is False
    # ...the verifier's checkpoint rejects it (different hash at
    # the checkpoint height)...
    res = verify_issuance_window(f_s, f_fresh, f_anchor, f_chain,
                                 checkpoint=checkpoint)
    assert not res["ok"] and "checkpoint" in res["reason"]
    assert res["checkpoint_checked"] is False
    # ...and so does the expected chain name alone (relabelled).
    res = verify_issuance_window(f_s, f_fresh, f_anchor, f_chain,
                                 expected_chain="bitcoin")
    assert not res["ok"] and "expected" in res["reason"]


def test_checkpoint_positions_coverage_and_continuity():
    from merkle_demo import header_at, simulated_chain, \
        verify_issuance_window
    # Longer honest chain so a checkpoint after the relied-on range
    # (a known tip) is coverable: relied-on is 900_010..900_032.
    chain = simulated_chain(900_000, 1_700_000_000, 80)
    _, _, anchor, freshness, s, chain = _honest_issuance(chain=chain)
    for height in (900_000, 900_020, 900_032, 900_060):
        cp = (height, header_at(chain, height)["hash"])
        res = verify_issuance_window(s, freshness, anchor, chain,
                                     checkpoint=cp)
        assert res["ok"] and res["checkpoint_checked"], (height,
                                                          res["reason"])
    # Hex form of the hash is accepted.
    cp = (900_000, header_at(chain, 900_000)["hash"].hex())
    assert verify_issuance_window(s, freshness, anchor, chain,
                                  checkpoint=cp)["ok"]
    # Checkpoint the supplied list does not reach: before its start
    # or after its end, continuity is unproven and rejects.
    trimmed = [h for h in chain if h["height"] >= 900_010]
    cp = (900_000, header_at(chain, 900_000)["hash"])
    res = verify_issuance_window(s, freshness, anchor, trimmed,
                                 checkpoint=cp)
    assert not res["ok"] and "do not cover" in res["reason"]
    cp = (900_500, secrets.token_bytes(32))
    res = verify_issuance_window(s, freshness, anchor, chain,
                                 checkpoint=cp)
    assert not res["ok"] and "do not cover" in res["reason"]
    # A gap between checkpoint and relied-on headers breaks
    # continuity even though both ends are present.
    gapped = [h for h in chain if h["height"] != 900_005]
    cp = (900_000, header_at(chain, 900_000)["hash"])
    res = verify_issuance_window(s, freshness, anchor, gapped,
                                 checkpoint=cp)
    assert not res["ok"] and "checkpoint" in res["reason"]
    # Wrong hash at a covered height rejects.
    cp = (900_020, secrets.token_bytes(32))
    res = verify_issuance_window(s, freshness, anchor, chain,
                                 checkpoint=cp)
    assert not res["ok"] and "does not hash" in res["reason"]


def test_expected_chain_and_checkpoint_config_discipline():
    from merkle_demo import header_at, verify_issuance_window
    _, _, anchor, freshness, s, chain = _honest_issuance()
    # Relabelling only one record already failed; relabelling both
    # now fails against the verifier's expected name.
    both = (dict(freshness, chain="signet"), dict(anchor, chain="signet"))
    res = verify_issuance_window(s, both[0], both[1], chain,
                                 expected_chain="bitcoin")
    assert not res["ok"] and res["chain_name_checked"] is False
    # Checkpoint configured but no headers supplied: demanded
    # identity, unproven, rejects (window still reported).
    cp = (900_000, header_at(chain, 900_000)["hash"])
    res = verify_issuance_window(s, freshness, anchor, None,
                                 checkpoint=cp)
    assert not res["ok"] and "checkpoint" in res["reason"]
    # Nonsense verifier configuration raises, never silently skips.
    for bad in [("900000", bytes(32)), (900_000, b"short"),
                (900_000, "zz" * 32), (900_000,), (-1, bytes(32)),
                "900000"]:
        try:
            verify_issuance_window(s, freshness, anchor, chain,
                                   checkpoint=bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"checkpoint {bad!r} did not raise")
    for bad in ["", 7, b"bitcoin"]:
        try:
            verify_issuance_window(s, freshness, anchor, chain,
                                   expected_chain=bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected_chain {bad!r} did not raise")


def test_issued_message_pins_identity_and_config_contradiction():
    from merkle_demo import header_at, verify_issued_message
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    cp = (900_000, header_at(chain, 900_000)["hash"])
    res = verify_issued_message(leaf, proof, anchor, freshness, s,
                                chain, checkpoint=cp,
                                expected_chain="bitcoin")
    assert res["ok"] and res["checkpoint_checked"]
    assert res["chain_name_checked"]
    # A checkpoint from another chain rejects end to end.
    res = verify_issued_message(leaf, proof, anchor, freshness, s,
                                chain,
                                checkpoint=(900_000,
                                            secrets.token_bytes(32)))
    assert not res["ok"] and "checkpoint" in res["reason"]
    # Production setting silently ignored before round 24:
    # require_real_anchor_tx with the inclusion opt-out now raises.
    try:
        verify_issued_message(leaf, proof, anchor, freshness, s,
                              chain, require_anchor_inclusion=False,
                              require_real_anchor_tx=True)
    except ValueError:
        pass
    else:
        raise AssertionError("contradictory config did not raise")


# --- Round 25: real Ed25519 author signature -------------------------------

def test_ed25519_rfc8032_vectors():
    from merkle_demo import (ed25519_public_key, ed25519_sign,
                             ed25519_verify)
    vectors = [
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
         b"",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
         bytes([0x72]),
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
         "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ]
    for seed, pub, msg, sig in vectors:
        seed, pub, sig = bytes.fromhex(seed), bytes.fromhex(pub), \
            bytes.fromhex(sig)
        assert ed25519_public_key(seed) == pub
        assert ed25519_sign(seed, msg) == sig  # deterministic, RFC 8032
        assert ed25519_verify(pub, msg, sig)
        assert not ed25519_verify(pub, msg + b"x", sig)


def test_ed25519_verifier_cannot_forge_unlike_hmac():
    # The round-25 point: with the HMAC stand-in, whoever can verify
    # holds the signing key and can forge a "verified" signature on
    # a message the author never saw. With Ed25519 the verifier
    # holds only the public key; using it as a seed signs under a
    # different key and does not verify as the author.
    from merkle_demo import (author_keypair, author_sign_ed25519,
                             author_verify_ed25519)
    h, _, _ = _msg()
    forged_h = message_hash("Never approved.",
                            {"from": "a@example.com"}, [],
                            secrets.token_bytes(32))
    device_key = secrets.token_bytes(32)
    assert author_verify(device_key, forged_h,
                         author_sign(device_key, forged_h))
    seed, pub = author_keypair()
    sig = author_sign_ed25519(seed, h)
    assert author_verify_ed25519(pub, h, sig)
    assert not author_verify_ed25519(
        pub, forged_h, author_sign_ed25519(pub, forged_h))
    _other_seed, other_pub = author_keypair()
    assert not author_verify_ed25519(other_pub, h, sig)


def test_ed25519_strict_verification_rejects_malleable_and_small_order():
    from merkle_demo import (author_keypair, author_sign_ed25519,
                             author_verify_ed25519, ed25519_sign,
                             ed25519_verify)
    seed, pub = author_keypair(bytes(range(32)))
    h, _, _ = _msg()
    # Strictness is a property of the raw verifier, so sign raw
    # here; the author signature itself is domain-separated since
    # round 28 and deliberately does NOT verify over the bare h.
    sig = ed25519_sign(seed, h)
    assert ed25519_verify(pub, h, sig)
    assert author_verify_ed25519(pub, h, author_sign_ed25519(seed, h))
    assert not ed25519_verify(pub, h, author_sign_ed25519(seed, h))
    # Malleable twin: S + L satisfies the lax equation, not ours.
    order_l = 2 ** 252 + 27742317777372353535851937790883648493
    s = int.from_bytes(sig[32:], "little")
    twin = sig[:32] + (s + order_l).to_bytes(32, "little")
    assert not ed25519_verify(pub, h, twin)
    # Identity and other small-order public keys never verify, and
    # neither does a signature whose R is the identity.
    identity = b"\x01" + b"\x00" * 31
    assert not ed25519_verify(identity, h, sig)
    assert not ed25519_verify(pub, h, identity + sig[32:])
    # Non-canonical y (>= q) and x=0-with-sign-bit encodings reject.
    q = 2 ** 255 - 19
    assert not ed25519_verify(q.to_bytes(32, "little"), h, sig)
    assert not ed25519_verify(b"\x01" + b"\x00" * 30 + b"\x80", h, sig)
    # Malformed shapes reject, never raise (round-21 discipline).
    for bad_pub, bad_sig in [(b"", sig), (pub, b""), (pub, sig[:63]),
                             (None, sig), (pub, None), ("x" * 32, sig)]:
        assert not ed25519_verify(bad_pub, h, bad_sig)


def test_ed25519_signature_bound_leaf_end_to_end():
    from merkle_demo import (author_keypair, author_sign_ed25519,
                             author_verify_ed25519)
    seed, pub = author_keypair()
    leaves, bundles = [], []
    for body in ["Approve the budget.", "Yes.", "Proceed."]:
        h, _, _ = _msg(body)
        sig = author_sign_ed25519(seed, h)
        leaves.append(bind_signature(h, sig))
        bundles.append((h, sig))
    root = merkle_root(leaves)
    h, sig = bundles[1]
    assert author_verify_ed25519(pub, h, sig)
    assert verify_proof(bind_signature(h, sig), merkle_proof(leaves, 1),
                        root)
    # A signature made later, even by the real author over the same
    # hash of a different message, binds to no anchored leaf.
    late_h, _, _ = _msg("Backdated approval.")
    late_leaf = bind_signature(h, author_sign_ed25519(seed, late_h))
    assert not verify_proof(late_leaf, merkle_proof(leaves, 1), root)


def _receipt_setup(status="delivered", claimed=1765281600,
                   signer_role="server"):
    from merkle_demo import (author_keypair, author_sign_ed25519,
                             delivery_receipt_ed25519, recipient_keypair)
    author_seed, _author_pub = author_keypair()
    recipient_seed, recipient_pub = recipient_keypair()
    h, _, _ = _msg()
    leaf = bind_signature(h, author_sign_ed25519(author_seed, h))
    receipt = delivery_receipt_ed25519(recipient_seed, h, "b@example.com",
                                       leaf, signer_role=signer_role,
                                       status=status,
                                       claimed_received_at=claimed)
    return h, leaf, recipient_seed, recipient_pub, receipt


def test_delivery_receipt_ed25519_verifies_and_binds():
    from merkle_demo import verify_delivery_receipt
    h, leaf, _seed, pub, receipt = _receipt_setup()
    assert verify_delivery_receipt(receipt, pub, expected_digest=h,
                                   expected_author_leaf=leaf,
                                   expected_recipient="b@example.com",
                                   expected_status="delivered")
    # Non-delivery is its own signed statement, not an absent receipt.
    h2, leaf2, _s2, pub2, bounce = _receipt_setup(status="non-delivered")
    assert verify_delivery_receipt(bounce, pub2, expected_digest=h2,
                                   expected_author_leaf=leaf2,
                                   expected_status="non-delivered")
    # Flipping the status or the claimed time breaks the signature:
    # a bounce cannot be edited into a delivery.
    for field, value in [("status", "delivered"),
                         ("claimed_received_at", 1765281600 - 86400),
                         ("recipient", "c@example.com")]:
        tampered = dict(bounce, **{field: value})
        assert not verify_delivery_receipt(tampered, pub2)


def test_delivery_receipt_verifier_cannot_forge_unlike_hmac():
    # The round-26 point: under the HMAC stand-in, whoever held the
    # key to verify a receipt could mint one for a message that
    # never arrived — the exact fabrication Pillar C exists to
    # prevent. With Ed25519 the sender/verifier holds only the
    # recipient's public key, and the legacy version-1 form is a
    # downgrade the verifier rejects outright.
    import hmac as hmac_mod
    import json
    from merkle_demo import (delivery_receipt_ed25519,
                             verify_delivery_receipt)
    h, leaf, _seed, pub, receipt = _receipt_setup()
    shared = secrets.token_bytes(32)
    legacy = delivery_receipt(shared, h, "b@example.com")
    payload = json.dumps({k: v for k, v in legacy.items()
                          if k != "signature"}, sort_keys=True).encode()
    assert hmac_mod.compare_digest(
        legacy["signature"],
        hmac_mod.new(shared, payload, hashlib.sha256).hexdigest())
    assert not verify_delivery_receipt(legacy, pub, expected_digest=h)
    forged = delivery_receipt_ed25519(pub, h, "b@example.com", leaf,
                                      signer_role="server")
    assert not verify_delivery_receipt(forged, pub, expected_digest=h,
                                       expected_author_leaf=leaf)
    assert verify_delivery_receipt(receipt, pub, expected_digest=h)


def test_delivery_receipt_transplant_and_self_signed_key_reject():
    from merkle_demo import (author_keypair, author_sign_ed25519,
                             delivery_receipt_ed25519, recipient_keypair,
                             verify_delivery_receipt)
    h, leaf, _seed, pub, receipt = _receipt_setup()
    # Same H, different author signature: the receipt attests the
    # authored form it names, not any form of the same content.
    other_seed, _other_pub = author_keypair()
    other_leaf = bind_signature(h, author_sign_ed25519(other_seed, h))
    assert not verify_delivery_receipt(receipt, pub, expected_digest=h,
                                       expected_author_leaf=other_leaf)
    other_h, _, _ = _msg("A different message.")
    assert not verify_delivery_receipt(receipt, pub,
                                       expected_digest=other_h)
    assert not verify_delivery_receipt(
        receipt, pub, expected_recipient="c@example.com")
    assert not verify_delivery_receipt(receipt, pub,
                                       expected_status="non-delivered")
    # Self-signed key: an attacker mints a keypair and signs a
    # receipt naming the real recipient. The key inside the receipt
    # is never trusted — only the verifier's pinned key counts.
    attacker_seed, _attacker_pub = recipient_keypair()
    fake = delivery_receipt_ed25519(attacker_seed, h, "b@example.com",
                                    leaf, signer_role="client")
    assert not verify_delivery_receipt(fake, pub, expected_digest=h,
                                       expected_author_leaf=leaf,
                                       expected_recipient="b@example.com")


def test_delivery_receipt_malformed_rejects_and_leaf_binds_signature():
    from merkle_demo import receipt_hash, verify_delivery_receipt
    h, leaf, _seed, pub, receipt = _receipt_setup()
    assert verify_delivery_receipt(receipt, pub)
    bad = [None, "receipt", {}, dict(receipt, version=1),
           dict(receipt, version=2), dict(receipt, signer_role="read"),
           {k: v for k, v in receipt.items() if k != "signer_role"},
           dict(receipt, version=True), dict(receipt, extra="field"),
           {k: v for k, v in receipt.items() if k != "signature"},
           dict(receipt, status="read"),
           dict(receipt, message_hash=receipt["message_hash"].upper()),
           dict(receipt, signature=receipt["signature"][:-2]),
           dict(receipt, claimed_received_at="2026-12-09"),
           dict(receipt, claimed_received_at=True),
           dict(receipt, recipient="")]
    for candidate in bad:
        assert not verify_delivery_receipt(candidate, pub)
    assert not verify_delivery_receipt(receipt, None)
    # The anchoring leaf binds payload + signature (round-3 logic):
    # a later-minted receipt over the same fields is a different
    # leaf and binds to no earlier anchor.
    leaves = [receipt_hash(receipt)] + [secrets.token_bytes(32)
                                        for _ in range(7)]
    root = merkle_root(leaves)
    assert verify_proof(receipt_hash(receipt), merkle_proof(leaves, 0), root)
    _h, _l, _s, _p, other = _receipt_setup(claimed=1765281601)
    assert receipt_hash(other) != receipt_hash(receipt)
    assert not verify_proof(receipt_hash(other), merkle_proof(leaves, 0),
                            root)


def test_delivery_receipt_signer_role_cannot_be_inflated():
    # Round 27: a server receipt proves the recipient's server
    # accepted the message; a client receipt proves it reached the
    # recipient's device — the whitepaper's strongest mode. The
    # version-2 receipt did not say which key holder had signed, so
    # the weaker artifact could be presented as the stronger one
    # with no forgery at all. The role is now signed (version 3)
    # and the verifier pins the (key, role) pair.
    from merkle_demo import verify_delivery_receipt
    h, leaf, _seed, pub, server_receipt = _receipt_setup()
    assert verify_delivery_receipt(server_receipt, pub,
                                   expected_signer_role="server")
    # Relabelling the genuine server receipt as a client receipt
    # breaks the signature...
    relabelled = dict(server_receipt, signer_role="client")
    assert not verify_delivery_receipt(relabelled, pub)
    assert not verify_delivery_receipt(relabelled, pub,
                                       expected_signer_role="client")
    # ...and even untouched, it does not satisfy a verifier that
    # requires the strongest (client) mode.
    assert not verify_delivery_receipt(server_receipt, pub,
                                       expected_signer_role="client")
    # A genuine client receipt verifies as client, and only as
    # client. Distinct keys per role are a deployment requirement:
    # the signed role alone cannot stop a server key holder
    # asserting "client", which is why the verifier pins the pair
    # from its own source rather than trusting the field.
    _h, _l, _s, client_pub, client_receipt = _receipt_setup(
        signer_role="client")
    assert verify_delivery_receipt(client_receipt, client_pub,
                                   expected_signer_role="client")
    assert not verify_delivery_receipt(client_receipt, client_pub,
                                       expected_signer_role="server")
    # No silent default: omitting the role is a construction error,
    # and an unknown role never constructs or verifies.
    from merkle_demo import delivery_receipt_ed25519
    for kwargs in [{}, {"signer_role": "read"}]:
        try:
            delivery_receipt_ed25519(_seed, h, "b@example.com", leaf,
                                     **kwargs)
        except (TypeError, ValueError):
            pass
        else:
            raise AssertionError(f"receipt built with {kwargs}")
    assert not verify_delivery_receipt(server_receipt, pub,
                                       expected_signer_role="read")


def test_author_signature_is_domain_separated():
    # Round 28: the author signature used to sign the bare digest
    # H, so a genuine signature produced in any other context over
    # the same 32 bytes (a document-hash signing, a hash challenge,
    # another protocol reusing the key) verified as a forensic
    # author signature -- authorship attested by an act that never
    # meant authorship, with no forgery. The signed payload now
    # names the protocol, role, version and intended public key.
    from merkle_demo import (author_keypair, author_sign_ed25519,
                             author_verify_ed25519, ed25519_sign)
    h, _, _ = _msg()
    seed, pub = author_keypair()
    sig = author_sign_ed25519(seed, h)
    assert author_verify_ed25519(pub, h, sig)
    # The transplant: raw-digest signature under the real key.
    assert not author_verify_ed25519(pub, h, ed25519_sign(seed, h))
    # A signature over a neighbouring domain does not cross over.
    assert not author_verify_ed25519(
        pub, h, ed25519_sign(seed, b"FE-RECEIPT-3\x00" + pub + h))
    # Wrong key / wrong digest still reject, and malformed shapes
    # reject with False, never raise; a non-32-byte digest never
    # constructs (the payload layout is fixed-width by design).
    _other_seed, other_pub = author_keypair()
    assert not author_verify_ed25519(other_pub, h, sig)
    for bad in [(pub, b"short", sig), (pub, h, b"short"),
                (b"short", h, sig), (None, h, sig), (pub, None, sig),
                (pub, h, None), (pub, h.hex(), sig)]:
        assert not author_verify_ed25519(*bad)
    for bad_digest in [b"short", h + b"x", h.hex(), None]:
        try:
            author_sign_ed25519(seed, bad_digest)
        except ValueError:
            pass
        else:
            raise AssertionError(f"signed {bad_digest!r}")


def _bundle_setup():
    from merkle_demo import (author_keypair, author_sign_ed25519,
                             delivery_receipt_ed25519, embed_anchor,
                             freshness_record, recipient_keypair,
                             simulated_chain)
    chain = simulated_chain(900_000, 1_700_000_000, 40)
    h_f = 900_020
    freshness = freshness_record(chain, h_f)
    body = "Approve the budget."
    headers = {"from": "a@example.com", "to": "b@example.com",
               "subject": "Budget"}
    salt = secrets.token_bytes(32)
    author_seed, author_pub = author_keypair()
    recipient_seed, recipient_pub = recipient_keypair()
    digest = message_hash(body, headers, [], salt,
                          bytes.fromhex(freshness["block_hash"]))
    sig = author_sign_ed25519(author_seed, digest)
    leaf = bind_signature(digest, sig)
    leaves = [leaf] + [secrets.token_bytes(32) for _ in range(7)]
    anchor = embed_anchor(chain, h_f + 6, merkle_root(leaves))
    receipt = delivery_receipt_ed25519(
        recipient_seed, digest, "b@example.com", leaf,
        signer_role="server")
    return {
        "chain": chain, "freshness": freshness, "body": body,
        "headers": headers, "salt": salt, "author_seed": author_seed,
        "author_pub": author_pub, "recipient_seed": recipient_seed,
        "recipient_pub": recipient_pub, "h_f": h_f,
        "digest": digest, "sig": sig, "leaf": leaf,
        "proof": merkle_proof(leaves, 0), "anchor": anchor,
        "receipt": receipt, "claimed": freshness["time"] + 3600,
    }


def _verify_bundle(setup, **overrides):
    from merkle_demo import verify_issued_bundle
    args = dict(body=setup["body"], headers=setup["headers"],
                attachments=[], salt=setup["salt"],
                author_public_key=setup["author_pub"],
                author_signature=setup["sig"], proof=setup["proof"],
                anchor=setup["anchor"], freshness=setup["freshness"],
                claimed_send_time=setup["claimed"],
                chain=setup["chain"])
    args.update(overrides)
    return verify_issued_bundle(**args)


def test_issued_bundle_binds_content_and_author():
    # Round 29: verify_issued_message takes the leaf as given, so
    # any anchored leaf -- reproduced: a batch of purely random
    # leaves, and a leaf signed by an attacker's key -- verified
    # as issuance, because nothing recomputed H from the claimed
    # content or checked the author signature. The bundle
    # verifier composes those checks fail-closed.
    from merkle_demo import (author_keypair, author_sign_ed25519,
                             verify_issued_message)
    setup = _bundle_setup()
    honest = _verify_bundle(setup)
    assert honest["ok"] and honest["author_signature_checked"]
    assert honest["message_hash"] == setup["digest"].hex()
    assert honest["author_leaf"] == setup["leaf"].hex()
    assert not honest["receipt_checked"]  # delivery not claimed
    # The leaf layer alone still accepts the honest leaf...
    assert verify_issued_message(
        setup["leaf"], setup["proof"], setup["anchor"],
        setup["freshness"], setup["claimed"], setup["chain"])["ok"]
    # ...but the bundle verdict binds the claim: fabricated
    # content, altered headers, a different salt, an attacker's
    # signature over the fabricated content, and the honest
    # signature checked under the wrong pinned author key all
    # reject with the same honest proof and anchor.
    attacker_seed, _attacker_pub = author_keypair()
    forged_digest = message_hash(
        "Approve the budget and resign.", setup["headers"], [],
        setup["salt"],
        bytes.fromhex(setup["freshness"]["block_hash"]))
    for overrides in [
            {"body": "Approve the budget and resign."},
            {"headers": dict(setup["headers"],
                             **{"from": "c@example.com"})},
            {"salt": secrets.token_bytes(32)},
            {"body": "Approve the budget and resign.",
             "author_signature": author_sign_ed25519(
                 attacker_seed, forged_digest)},
            {"author_public_key": _attacker_pub}]:
        res = _verify_bundle(setup, **overrides)
        assert not res["ok"], overrides
    # Malformed bundle fields reject with a reason, never raise;
    # a malformed pinned key is verifier configuration and raises.
    for overrides in [{"salt": b"short"}, {"body": None},
                      {"headers": {"from": 1}},
                      {"attachments": [b"ok", "no"]},
                      {"author_signature": b"short"},
                      {"freshness": dict(
                          setup["freshness"],
                          block_hash=setup["freshness"]["block_hash"]
                          .upper())}]:
        res = _verify_bundle(setup, **overrides)
        assert not res["ok"] and "malformed bundle" in res["reason"]
    try:
        _verify_bundle(setup, author_public_key=b"short")
    except ValueError:
        pass
    else:
        raise AssertionError("malformed pinned author key accepted")


def test_issued_bundle_receipt_must_be_pinned_whole():
    # Round 29, Pillar C side: a receipt presented with the bundle
    # is checked against this message and author leaf, and only
    # under a pinned recipient key, recipient and signer role --
    # an unpinned receipt would prove delivery to whoever it
    # names, signed by whichever key it carries.
    setup = _bundle_setup()
    pinned = dict(receipt=setup["receipt"],
                  recipient_public_key=setup["recipient_pub"],
                  expected_recipient="b@example.com",
                  expected_signer_role="server")
    res = _verify_bundle(setup, **pinned)
    assert res["ok"] and res["receipt_checked"]
    # Round 30: this receipt claims no receipt time and is
    # unanchored, so it verifies as a signed statement only --
    # the verdict must not read as delivery inside [F, A].
    assert not res["receipt_anchor_checked"]
    assert not res["receipt_claimed_time_checked"]
    assert "signed statement" in res["reason"]
    # Dropping any pin fails closed, even though issuance alone
    # verified and the receipt itself is genuine.
    for dropped in ("recipient_public_key", "expected_recipient",
                    "expected_signer_role"):
        partial = {k: v for k, v in pinned.items() if k != dropped}
        res = _verify_bundle(setup, **partial)
        assert not res["ok"] and not res["receipt_checked"]
    # The genuine server receipt does not satisfy a client-mode
    # verifier, a different recipient, or a non-delivered claim.
    for overrides in [{"expected_signer_role": "client"},
                      {"expected_recipient": "c@example.com"},
                      {"expected_receipt_status": "non-delivered"}]:
        res = _verify_bundle(setup, **dict(pinned, **overrides))
        assert not res["ok"] and not res["receipt_checked"]


def test_issued_bundle_receipt_time_must_be_anchored():
    # Round 30: claimed_received_at is the signer's clock
    # assertion. Reproduced before the fix: a receipt signed at
    # any later date claiming receipt inside [F, A] -- or in
    # 2010, or a decade in the future -- verified as "issuance
    # and delivery verified inside [F, A]" with no anchor at all.
    from merkle_demo import (delivery_receipt_ed25519, embed_anchor,
                             merkle_proof, merkle_root, receipt_hash)
    setup = _bundle_setup()
    chain, h_f = setup["chain"], setup["h_f"]
    pinned = dict(recipient_public_key=setup["recipient_pub"],
                  expected_recipient="b@example.com",
                  expected_signer_role="server")

    def receipt_at(claimed_at):
        return delivery_receipt_ed25519(
            setup["recipient_seed"], setup["digest"], "b@example.com",
            setup["leaf"], signer_role="server",
            claimed_received_at=claimed_at)

    def anchored(receipt, height):
        leaves = [receipt_hash(receipt)] + [secrets.token_bytes(32)
                                            for _ in range(3)]
        anchor = embed_anchor(chain, height, merkle_root(leaves))
        return merkle_proof(leaves, 0), anchor

    # A claimed receipt time with no anchor rejects, however
    # plausible (inside the window) or absurd (2010, future) it is.
    for claimed_at in (setup["claimed"] + 600, 1262304000,
                       setup["claimed"] + 10 * 365 * 86400):
        res = _verify_bundle(setup, receipt=receipt_at(claimed_at),
                             **pinned)
        assert not res["ok"] and not res["receipt_checked"]
        assert "no anchor" in res["reason"]
    # Anchoring does not launder an impossible claimed time:
    # before the claimed send, or after the signed receipt
    # already existed by its confirmation-delayed anchor bound.
    for i, claimed_at in enumerate(
            (1262304000, setup["claimed"] + 10 * 365 * 86400)):
        receipt = receipt_at(claimed_at)
        proof, anchor = anchored(receipt, h_f + 9 + i)
        res = _verify_bundle(setup, receipt=receipt,
                             receipt_proof=proof,
                             receipt_anchor=anchor, **pinned)
        assert not res["ok"] and not res["receipt_checked"], res
    # The honest form: claimed after send, anchored after h_F,
    # headers through h_R + K_A -- verifies, and says what was
    # checked instead of claiming delivery inside [F, A].
    receipt = receipt_at(setup["claimed"] + 600)
    proof, anchor = anchored(receipt, h_f + 11)
    res = _verify_bundle(setup, receipt=receipt, receipt_proof=proof,
                         receipt_anchor=anchor, **pinned)
    assert res["ok"] and res["receipt_checked"], res
    assert res["receipt_anchor_checked"]
    assert res["receipt_claimed_time_checked"]
    assert res["receipt_anchor_height"] == h_f + 11
    # Half an anchor, the message's own proof, and a relabelled
    # receipt-anchor chain all reject.
    for overrides in ({"receipt_proof": proof},
                      {"receipt_anchor": anchor},
                      {"receipt_proof": setup["proof"],
                       "receipt_anchor": anchor},
                      {"receipt_proof": proof,
                       "receipt_anchor": dict(anchor,
                                              chain="other-chain")}):
        res = _verify_bundle(setup, receipt=receipt,
                             **dict(pinned, **overrides))
        assert not res["ok"] and not res["receipt_checked"], overrides
    # Headers past the issuance range are evidence once a receipt
    # anchor reads them: a broken link in that tail rejects,
    # where before round 30 nothing read it at all.
    tail = next(h for h in chain if h["height"] == h_f + 13)
    tail["prev_hash"] = bytes(32)
    res = _verify_bundle(setup, receipt=receipt, receipt_proof=proof,
                         receipt_anchor=anchor, **pinned)
    assert not res["ok"] and "receipt anchor" in res["reason"]


def test_receipt_anchor_delay_cap():
    # Round 31: round 30 required a claimed receipt time to be
    # anchored but capped no delay. Reproduced before the fix: a
    # receipt signed and anchored about a year after sending,
    # claiming receipt ten minutes after the claimed send,
    # verified as "claimed receipt time bounded by its anchor".
    from merkle_demo import (RECEIPT_ANCHOR_DELAY_MAX_REFERENCE,
                             anchor_time, author_keypair,
                             author_sign_ed25519,
                             delivery_receipt_ed25519, embed_anchor,
                             freshness_record, receipt_hash,
                             recipient_keypair, simulated_chain,
                             verify_issued_bundle)
    assert RECEIPT_ANCHOR_DELAY_MAX_REFERENCE == 7 * 86400
    setup = _bundle_setup()
    chain, h_f = setup["chain"], setup["h_f"]
    pinned = dict(recipient_public_key=setup["recipient_pub"],
                  expected_recipient="b@example.com",
                  expected_signer_role="server")

    def receipt_at(claimed_at):
        return delivery_receipt_ed25519(
            setup["recipient_seed"], setup["digest"], "b@example.com",
            setup["leaf"], signer_role="server",
            claimed_received_at=claimed_at)

    def anchored(receipt, height):
        leaves = [receipt_hash(receipt)] + [secrets.token_bytes(32)
                                            for _ in range(3)]
        anchor = embed_anchor(chain, height, merkle_root(leaves))
        return merkle_proof(leaves, 0), anchor

    # Boundary: delay exactly at the published cap verifies, one
    # second past it rejects, and the measured delay is reported.
    receipt = receipt_at(setup["claimed"] + 600)
    proof, anchor = anchored(receipt, h_f + 11)
    delay = anchor_time(chain, h_f + 11, 6) - (setup["claimed"] + 600)
    assert delay > 0
    res = _verify_bundle(
        setup, receipt=receipt, receipt_proof=proof,
        receipt_anchor=anchor,
        max_receipt_anchor_delay_seconds=delay, **pinned)
    assert res["ok"] and res["receipt_claimed_time_checked"], res
    assert res["receipt_anchor_delay_seconds"] == delay
    assert res["receipt_anchor_delay_cap_checked"]
    res = _verify_bundle(
        setup, receipt=receipt, receipt_proof=proof,
        receipt_anchor=anchor,
        max_receipt_anchor_delay_seconds=delay - 1, **pinned)
    assert not res["ok"] and not res["receipt_checked"]
    assert "anchored too late" in res["reason"]
    assert res["receipt_anchor_delay_seconds"] == delay
    # A genuinely late delivery anchored promptly after its
    # claimed receipt still verifies under the reference cap:
    # the cap is on anchor delay, not delivery delay.
    late = receipt_at(anchor_time(chain, h_f + 11, 6) - 600)
    proof, anchor = anchored(late, h_f + 11)
    res = _verify_bundle(setup, receipt=late, receipt_proof=proof,
                         receipt_anchor=anchor, **pinned)
    assert res["ok"] and res["receipt_anchor_delay_seconds"] == 600
    # A malformed published cap is verifier configuration: raise.
    for bad_cap in (-1, "604800", 604800.0, True, None):
        try:
            _verify_bundle(setup, receipt=receipt,
                           max_receipt_anchor_delay_seconds=bad_cap,
                           **pinned)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted cap {bad_cap!r}")
    # The reference cap itself, on a chain long enough to exceed
    # it: anchored ~7.6 days after the claimed receipt rejects
    # by default; a verifier publishing a wider cap accepts, and
    # the delay it credited is reported either way.
    long_chain = simulated_chain(900_000, 1_700_000_000, 1300)
    freshness = freshness_record(long_chain, h_f)
    salt = secrets.token_bytes(32)
    author_seed, author_pub = author_keypair()
    recipient_seed, recipient_pub = recipient_keypair()
    digest = message_hash(setup["body"], setup["headers"], [], salt,
                          bytes.fromhex(freshness["block_hash"]))
    sig = author_sign_ed25519(author_seed, digest)
    leaf = bind_signature(digest, sig)
    leaves = [leaf] + [secrets.token_bytes(32) for _ in range(7)]
    msg_anchor = embed_anchor(long_chain, h_f + 6, merkle_root(leaves))
    claimed = freshness["time"] + 3600
    receipt = delivery_receipt_ed25519(
        recipient_seed, digest, "b@example.com", leaf,
        signer_role="server", claimed_received_at=claimed + 600)
    r_leaves = [receipt_hash(receipt)] + [secrets.token_bytes(32)
                                          for _ in range(3)]
    r_anchor = embed_anchor(long_chain, h_f + 1100,
                            merkle_root(r_leaves))
    args = dict(receipt=receipt,
                recipient_public_key=recipient_pub,
                expected_recipient="b@example.com",
                expected_signer_role="server",
                receipt_proof=merkle_proof(r_leaves, 0),
                receipt_anchor=r_anchor)
    res = verify_issued_bundle(
        setup["body"], setup["headers"], [], salt, author_pub, sig,
        merkle_proof(leaves, 0), msg_anchor, freshness, claimed,
        long_chain, **args)
    assert not res["ok"] and "anchored too late" in res["reason"], res
    assert res["receipt_anchor_delay_seconds"] > \
        RECEIPT_ANCHOR_DELAY_MAX_REFERENCE
    # Round 32: crediting a server delay past the generic
    # ceiling takes publishing both caps wider; the generic cap
    # alone no longer widens a server receipt.
    res = verify_issued_bundle(
        setup["body"], setup["headers"], [], salt, author_pub, sig,
        merkle_proof(leaves, 0), msg_anchor, freshness, claimed,
        long_chain, max_receipt_anchor_delay_seconds=30 * 86400,
        max_server_receipt_anchor_delay_seconds=30 * 86400,
        **args)
    assert res["ok"] and res["receipt_claimed_time_checked"], res


def test_server_receipt_anchor_delay_cap_is_tighter():
    # Round 32: the round-31 D_max reference (7 days) is sized
    # for a client receipt waiting for a device, but it applied
    # to server receipts too. Reproduced before the fix: a
    # server receipt anchored about 3 days after its claimed
    # receipt verified by default -- always-on infrastructure
    # kept a week of backdating room it never needs, since a
    # server receipt enters the next batch and anchors in hours.
    from merkle_demo import (RECEIPT_ANCHOR_DELAY_MAX_REFERENCE,
                             SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE,
                             anchor_time, author_keypair,
                             author_sign_ed25519,
                             delivery_receipt_ed25519, embed_anchor,
                             freshness_record, receipt_hash,
                             recipient_keypair, simulated_chain,
                             verify_issued_bundle)
    assert SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE == 86400
    assert SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE < \
        RECEIPT_ANCHOR_DELAY_MAX_REFERENCE
    setup = _bundle_setup()
    h_f = setup["h_f"]
    chain = simulated_chain(900_000, 1_700_000_000, 700)
    freshness = freshness_record(chain, h_f)
    salt = secrets.token_bytes(32)
    author_seed, author_pub = author_keypair()
    recipient_seed, recipient_pub = recipient_keypair()
    digest = message_hash(setup["body"], setup["headers"], [], salt,
                          bytes.fromhex(freshness["block_hash"]))
    sig = author_sign_ed25519(author_seed, digest)
    leaf = bind_signature(digest, sig)
    leaves = [leaf] + [secrets.token_bytes(32) for _ in range(7)]
    msg_anchor = embed_anchor(chain, h_f + 6, merkle_root(leaves))
    claimed = freshness["time"] + 3600
    # Receipt anchored ~3 days after the claimed receipt: past
    # the server reference, inside the client reference.
    r_height = h_f + 432
    delay = anchor_time(chain, r_height, 6) - (claimed + 600)
    assert SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE < delay < \
        RECEIPT_ANCHOR_DELAY_MAX_REFERENCE

    def verify(role, **caps):
        receipt = delivery_receipt_ed25519(
            recipient_seed, digest, "b@example.com", leaf,
            signer_role=role, claimed_received_at=claimed + 600)
        r_leaves = [receipt_hash(receipt)] + [
            secrets.token_bytes(32) for _ in range(3)]
        r_anchor = embed_anchor(chain, r_height,
                                merkle_root(r_leaves))
        return verify_issued_bundle(
            setup["body"], setup["headers"], [], salt, author_pub,
            sig, merkle_proof(leaves, 0), msg_anchor, freshness,
            claimed, chain, receipt=receipt,
            recipient_public_key=recipient_pub,
            expected_recipient="b@example.com",
            expected_signer_role=role,
            receipt_proof=merkle_proof(r_leaves, 0),
            receipt_anchor=r_anchor, **caps)

    # Default: the server receipt rejects, effective cap stated;
    # the same delay as a client receipt verifies (a device may
    # legitimately wait), cap stated as the 7-day reference.
    res = verify("server")
    assert not res["ok"] and "anchored too late" in res["reason"]
    assert "server receipt" in res["reason"]
    assert res["receipt_anchor_delay_seconds"] == delay
    assert res["receipt_anchor_delay_cap_seconds"] == \
        SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE
    res = verify("client")
    assert res["ok"] and res["receipt_claimed_time_checked"], res
    assert res["receipt_anchor_delay_cap_seconds"] == \
        RECEIPT_ANCHOR_DELAY_MAX_REFERENCE
    # The generic cap is the overall ceiling, the server cap a
    # tighter sub-cap: widening only the generic cap still
    # rejects (the server sub-cap binds), widening only the
    # server cap accepts up to the generic ceiling (effective
    # cap reported as the generic value), and publishing both
    # wider accepts past it, delay reported either way.
    assert not verify("server",
                      max_receipt_anchor_delay_seconds=30 * 86400)["ok"]
    res = verify("server",
                 max_server_receipt_anchor_delay_seconds=30 * 86400)
    assert res["ok"]
    assert res["receipt_anchor_delay_cap_seconds"] == \
        RECEIPT_ANCHOR_DELAY_MAX_REFERENCE
    res = verify("server",
                 max_receipt_anchor_delay_seconds=30 * 86400,
                 max_server_receipt_anchor_delay_seconds=30 * 86400)
    assert res["ok"] and res["receipt_anchor_delay_seconds"] == delay
    # Boundary on the server cap itself, and a generic cap
    # tighter than the server cap still binds a server receipt.
    assert verify("server",
                  max_receipt_anchor_delay_seconds=delay,
                  max_server_receipt_anchor_delay_seconds=delay)["ok"]
    assert not verify(
        "server", max_receipt_anchor_delay_seconds=delay,
        max_server_receipt_anchor_delay_seconds=delay - 1)["ok"]
    res = verify("server", max_receipt_anchor_delay_seconds=3600)
    assert not res["ok"]
    assert res["receipt_anchor_delay_cap_seconds"] == 3600
    # A malformed published server cap is configuration: raise.
    for bad_cap in (-1, "86400", 86400.0, True, None):
        try:
            verify("server",
                   max_server_receipt_anchor_delay_seconds=bad_cap)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted server cap {bad_cap!r}")


def test_covered_headers_encoding_is_injective():
    # Round 33: the FE1 canonicalization joined lowercased names
    # with ":" / "\n" unvalidated, so one forged field whose name
    # embeds whole lines hashed identically to the real fields --
    # reproduced: the two header sets below produced the same H,
    # so an author signature over the first verified as covering
    # From/Subject/To the author never covered as such. Sorting
    # was case-sensitive and case-variant duplicates emitted two
    # lines for one field. FE2 length-prefixes every field and
    # covered_headers validates names, rejects duplicates and
    # sorts case-insensitively.
    from merkle_demo import covered_headers
    salt = b"\x01" * 32
    b_f = b"\x02" * 32
    real = {"From": "a@example.org", "To": "b@example.org",
            "Subject": "approved"}
    forged = {"From:a@example.org\nsubject:approved\nto":
              "b@example.org"}
    for bad in (forged, {"From": "x", "from": "y"},
                {"From x": "y"}, {"From:x": "y"}, {"": "y"},
                {"From": "x\x00y"}, {"From": 3}):
        try:
            covered_headers(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted covered headers {bad!r}")
    # The bundle verifier rejects the forged set as malformed
    # instead of crashing or hashing it into the real fields.
    setup = _bundle_setup()
    res = _verify_bundle(setup, headers=forged)
    assert not res["ok"] and "malformed bundle" in res["reason"]
    # Same set, different name casing / insertion order: one hash.
    assert covered_headers({"B": "1", "a": "2"}) == \
        covered_headers({"b": "1", "A": "2"})
    assert message_hash("Yes.", real, [], salt, b_f) == message_hash(
        "Yes.", {"subject": "approved", "TO": "b@example.org",
                 "from": "a@example.org"}, [], salt, b_f)
    # Field boundaries are lengths, not separator bytes content
    # may contain: shifting bytes between body and headers, or
    # adding an attachment whose hash extends the run, changes H;
    # freshness presence is explicit, not a length coincidence.
    base = message_hash("Yes.", real, [], salt, b_f)
    assert base != message_hash("Yes.", real, [b""], salt, b_f)
    assert base != message_hash("Yes.", real, [], salt, None)
    assert message_hash("a\rb", real, [], salt, b_f) == \
        message_hash("a\r\nb", real, [], salt, b_f)
    try:
        message_hash("Yes.", real, [], salt, b"short")
    except ValueError:
        pass
    else:
        raise AssertionError("accepted a short freshness hash")


def test_header_hash_must_commit_to_header_fields():
    # Round 34: rounds 20-33 checked linkage between stated
    # hashes but never recomputed a header's hash from its
    # fields (unless a PoW ceiling was configured). Reproduced:
    # editing only the anchor header's merkle_root field -- hash
    # fields untouched, verifier checkpoint still matching --
    # let content fabricated today anchor into an old window and
    # verify as issuance. Now a header with header_bytes must
    # match those bytes, and a simulated header's hash must be
    # the hash of its prev_hash/height/time/merkle_root.
    import copy

    import merkle_demo as demo
    from merkle_demo import (anchor_root, anchor_transaction,
                             author_keypair, author_sign_ed25519,
                             freshness_record, header_at,
                             simulated_chain, tx_id, tx_merkle_branch,
                             tx_merkle_root, verify_header_chain)
    setup = _bundle_setup()
    assert _verify_bundle(setup)["ok"]  # honest bundle still passes
    # Forged content anchored by editing one field of one header.
    chain = simulated_chain(900_000, 1_700_000_000, 40)
    h_f = 900_020
    freshness = freshness_record(chain, h_f)
    seed, pub = author_keypair()
    salt = secrets.token_bytes(32)
    headers = {"from": "a@example.com", "to": "b@example.com",
               "subject": "Forged"}
    digest = message_hash("Forged today.", headers, [], salt,
                          bytes.fromhex(freshness["block_hash"]))
    sig = author_sign_ed25519(seed, digest)
    leaf = bind_signature(digest, sig)
    leaves = [leaf] + [secrets.token_bytes(32) for _ in range(7)]
    root = merkle_root(leaves)
    tx = anchor_transaction(root)
    txid = tx_id(tx)
    coinbase = demo._dsha256(
        b"sim-coinbase" + (h_f + 6).to_bytes(8, "big"))
    txids = [coinbase, txid]
    tampered = copy.deepcopy(chain)
    header_at(tampered, h_f + 6)["merkle_root"] = tx_merkle_root(txids)
    anchor = anchor_root(root, block_time=header_at(tampered, h_f + 6)["time"],
                         block_height=h_f + 6)
    anchor["inclusion"] = {
        "tx": tx.hex(), "txid": txid.hex(), "index": 1,
        "branch": [{"sibling": step["sibling"].hex(),
                    "is_left": step["is_left"]}
                   for step in tx_merkle_branch(txids, 1)]}
    checkpoint = (tampered[-1]["height"], tampered[-1]["hash"])
    from merkle_demo import verify_issued_bundle
    res = verify_issued_bundle(
        "Forged today.", headers, [], salt, pub, sig,
        merkle_proof(leaves, 0), anchor, freshness,
        freshness["time"] + 3600, tampered, checkpoint=checkpoint,
        expected_chain="bitcoin")
    assert not res["ok"] and "uncommitted assertions" in res["reason"]
    # Editing only a time field, or only a hash field, likewise.
    for field, value in (("time", 1_700_000_000), ("hash", bytes(32))):
        edited = copy.deepcopy(setup["chain"])
        header_at(edited, setup["h_f"] + 6)[field] = value
        ok, why = verify_header_chain(
            edited, from_height=setup["h_f"] - 10,
            through_height=setup["h_f"] + 12)
        assert not ok, (field, why)
    # Real-form headers: fields must match the 80 bytes even with
    # no PoW ceiling configured; a restamped counterfactual drops
    # header_bytes instead of claiming bytes it no longer matches.
    real = copy.deepcopy(setup["chain"])
    raw = bytearray(80)
    header_at(real, setup["h_f"])["header_bytes"] = bytes(raw)
    ok, why = verify_header_chain(
        real, from_height=setup["h_f"] - 10,
        through_height=setup["h_f"] + 12)
    assert not ok and "80-byte" in why
    # The relied-on range must be covered through its end.
    ok, why = verify_header_chain(
        setup["chain"], from_height=setup["h_f"] - 10,
        through_height=setup["h_f"] + 100)
    assert not ok and "through height" in why


# ---------------------------------------------------------------------------
# Round 35 — difficulty schedule: the PoW ceiling (round 22) bounds how
# easy a fabricated header may be, but nothing checked that nBits
# follows the schedule -- headers changing difficulty at every block
# mid-period met proof-of-work under the ceiling (reproduced). nBits
# is constant within a period and changes at a boundary only to the
# exact retarget value; both are checkable from the headers alone.
# ---------------------------------------------------------------------------

def _raw_header(height, bits, time, prev_hash=bytes(32)):
    from merkle_demo import parse_block_header
    raw = ((1).to_bytes(4, "little") + prev_hash[::-1] + bytes(32)
           + time.to_bytes(4, "little") + bits.to_bytes(4, "little")
           + (0).to_bytes(4, "little"))
    parsed = parse_block_header(raw)
    return {"height": height, "hash": parsed["hash"],
            "prev_hash": parsed["prev_hash"],
            "merkle_root": parsed["merkle_root"], "time": time,
            "header_bytes": raw}


def test_retarget_bits_clamp_cap_and_canonical_encoding():
    from merkle_demo import (compact_encode, compact_target,
                             retarget_bits)
    # Exact timespan: difficulty unchanged, including at the pow
    # limit (the overflow-avoidance shift must not drift the result)
    # and at a modern mainnet bits value from the frozen vectors.
    assert retarget_bits(0x1D00FFFF, 1000, 1000 + 1209600) == 0x1D00FFFF
    assert retarget_bits(0x1701F0A3, 1000, 1000 + 1209600) == 0x1701F0A3
    # Half timespan: target halved. Four-times-or-more: capped at
    # the pow limit. Near-zero / negative: clamped to a quarter.
    assert retarget_bits(0x1D00FFFF, 1000, 1000 + 604800) == 0x1C7FFF80
    assert retarget_bits(0x1D00FFFF, 1000, 1000 + 99999999) == 0x1D00FFFF
    assert retarget_bits(0x1D00FFFF, 1000, 999) == 0x1C3FFFC0
    # Canonical encoding round-trips real bits; a non-canonical
    # encoding of a target is not what a retarget produces.
    for bits in (0x1D00FFFF, 0x1701F0A3, 0x1D14828B):
        assert compact_encode(compact_target(bits)) == bits
    assert compact_encode(compact_target(0x1E0000FF)) == 0x1D00FF00
    assert retarget_bits(0, 0, 1) is None
    assert compact_encode(0) is None and compact_encode("x") is None


def test_difficulty_schedule_mid_period_boundary_and_real_vectors():
    from merkle_demo import (compact_target, verify_difficulty_schedule,
                             verify_header_pow, verify_issuance_window)
    t0 = 1_700_000_000
    # Mid-period bits change: meets PoW under the easiest ceiling,
    # rejected by the schedule. Constant bits pass.
    spliced = [_raw_header(100, 0x207FFFFF, t0),
               _raw_header(101, 0x20700000, t0 + 600),
               _raw_header(102, 0x20600000, t0 + 1200)]
    ok, _ = verify_header_pow(spliced, compact_target(0x207FFFFF))
    assert ok
    ok, why = verify_difficulty_schedule(spliced, pow_limit_bits=0x207FFFFF)
    assert not ok and "mid-period" in why
    constant = [_raw_header(100 + i, 0x1D00FFFF, t0 + i * 600)
                for i in range(3)]
    ok, _ = verify_difficulty_schedule(constant)
    assert ok
    # Non-canonical encoding and above-pow-limit target reject.
    ok, why = verify_difficulty_schedule(
        [_raw_header(100, 0x1E0000FF, t0)])
    assert not ok and "non-canonical" in why
    ok, why = verify_difficulty_schedule(
        [_raw_header(100, 0x207FFFFF, t0)])
    assert not ok and "pow limit" in why
    # Boundary at 2016: previous period first block (height 0,
    # supplied out of scope) and last (2015) span half the target
    # timespan, so the exact retarget is 0x1c7fff80 (test above).
    boundary = [_raw_header(0, 0x1D00FFFF, t0),
                _raw_header(2015, 0x1D00FFFF, t0 + 604800),
                _raw_header(2016, 0x1C7FFF80, t0 + 605400),
                _raw_header(2017, 0x1C7FFF80, t0 + 606000)]
    ok, why = verify_difficulty_schedule(
        boundary, from_height=2015, through_height=2017)
    assert ok, why
    wrong = [dict(h) for h in boundary]
    wrong[2] = _raw_header(2016, 0x1D00FFFF, t0 + 605400)
    wrong[3] = _raw_header(2017, 0x1D00FFFF, t0 + 606000)
    ok, why = verify_difficulty_schedule(
        wrong, from_height=2015, through_height=2017)
    assert not ok and "retarget value" in why
    # A boundary whose period start was not supplied is uncheckable
    # and rejects, never reports checked.
    ok, why = verify_difficulty_schedule(
        boundary[1:], from_height=2015, through_height=2017)
    assert not ok and "cannot be checked" in why
    # Frozen real windows: constant bits, no boundary -- mainnet
    # passes under its pow limit; Signet passes only under its own
    # (its target sits above the mainnet limit, round 22).
    mainnet = _vector_chain("real-headers-2026-12-10.json")
    ok, why = verify_difficulty_schedule(mainnet)
    assert ok, why
    signet = _vector_chain("signet-headers-2026-12-11.json")
    ok, why = verify_difficulty_schedule(signet)
    assert not ok and "pow limit" in why
    ok, why = verify_difficulty_schedule(signet, pow_limit_bits=0x1D14828B)
    assert ok, why
    # PoW coverage through the relied-on end (round-34 rule here).
    ok, why = verify_header_pow(constant, compact_target(0x1D00FFFF),
                                from_height=100, through_height=200)
    assert not ok and "through height" in why
    # Wired into issuance: simulated headers carry no nBits, so
    # demanding the schedule rejects; without it, unchecked is
    # reported, never assumed.
    leaf, proof, anchor, freshness, s, chain = _honest_issuance()
    res = verify_issuance_window(s, freshness, anchor, chain,
                                 require_difficulty_schedule=True)
    assert not res["ok"] and "difficulty schedule" in res["reason"]
    assert res["difficulty_schedule_checked"] is False
    res = verify_issuance_window(s, freshness, anchor, chain)
    assert res["ok"] and res["difficulty_schedule_checked"] is False


# ---------------------------------------------------------------------------
# Round 36 — checkpoint span work: PoW and the difficulty schedule
# stopped at h_F - 10 even when a checkpoint was configured, so a
# simulated (unworked) bridge from the checkpoint to the relied-on
# range verified with checkpoint, PoW and schedule all reported
# checked (reproduced). Continuity is evidence only if every header
# carrying it is worked.
# ---------------------------------------------------------------------------

def test_checkpoint_span_must_be_worked_not_just_the_relied_tail():
    from merkle_demo import (anchor_root, anchor_transaction,
                             compact_target, freshness_record, header_at,
                             parse_block_header, simulated_chain, tx_id,
                             tx_merkle_branch, tx_merkle_root,
                             verify_issuance_window)
    bits = 0x207FFFFF
    root = bytes(range(32))
    anchor_tx = anchor_transaction(root)
    txids = [bytes(32), tx_id(anchor_tx)]

    def build(simulated_prefix):
        # Headers 900000..900032; the first `simulated_prefix` are
        # simulated-form (no 80 bytes, no work), the rest mined at
        # easy bits. Anchor root sits in block 900026 either way.
        chain = simulated_chain(900_000, 1_700_000_000,
                                simulated_prefix)
        prev = chain[-1]["hash"] if chain else bytes(32)
        for height in range(900_000 + simulated_prefix, 900_033):
            time = 1_700_000_000 + (height - 900_000) * 600
            merkle = (tx_merkle_root(txids) if height == 900_026
                      else bytes(32))
            nonce = 0
            while True:
                raw = ((1).to_bytes(4, "little") + prev[::-1]
                       + merkle[::-1] + time.to_bytes(4, "little")
                       + bits.to_bytes(4, "little")
                       + nonce.to_bytes(4, "little"))
                parsed = parse_block_header(raw)
                if (int.from_bytes(parsed["hash"], "big")
                        <= compact_target(bits)):
                    break
                nonce += 1
            chain.append({"height": height, "hash": parsed["hash"],
                          "prev_hash": prev, "merkle_root": merkle,
                          "time": time, "header_bytes": raw})
            prev = parsed["hash"]
        freshness = freshness_record(chain, 900_020)
        anchor = anchor_root(
            root, block_time=header_at(chain, 900_026)["time"],
            block_height=900_026)
        anchor["inclusion"] = {
            "tx": anchor_tx.hex(), "txid": txids[1].hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(txids, 1)]}
        return chain, freshness, anchor

    settings = dict(pow_max_target=compact_target(bits),
                    require_difficulty_schedule=True,
                    pow_limit_bits=bits)
    # Simulated bridge 900000..900008, mined relied-on tail: without
    # a checkpoint the tail alone is the evidence and verifies...
    chain, freshness, anchor = build(simulated_prefix=9)
    s = freshness["block_time"]
    res = verify_issuance_window(s, freshness, anchor, chain,
                                 **settings)
    assert res["ok"] and res["header_pow_checked"], res["reason"]
    assert res["difficulty_schedule_checked"]
    # ...but pinning identity to the bridge's first header makes
    # the bridge evidence too, and it carries no work: reject, with
    # no checked flag claimed for the span that failed.
    checkpoint = (900_000, chain[0]["hash"])
    res = verify_issuance_window(s, freshness, anchor, chain,
                                 checkpoint=checkpoint, **settings)
    assert not res["ok"] and "proof-of-work" in res["reason"]
    assert res["header_pow_checked"] is False
    assert res["checkpoint_checked"] is False
    # Schedule alone (no PoW ceiling) covers the span the same way.
    res = verify_issuance_window(
        s, freshness, anchor, chain, checkpoint=checkpoint,
        require_difficulty_schedule=True, pow_limit_bits=bits)
    assert not res["ok"] and "difficulty schedule" in res["reason"]
    assert res["difficulty_schedule_checked"] is False
    # A fully mined span from the checkpoint verifies with every
    # flag checked -- the honest production shape.
    chain, freshness, anchor = build(simulated_prefix=0)
    res = verify_issuance_window(
        freshness["block_time"], freshness, anchor, chain,
        checkpoint=(900_000, chain[0]["hash"]), **settings)
    assert res["ok"], res["reason"]
    assert res["checkpoint_checked"] and res["header_pow_checked"]
    assert res["difficulty_schedule_checked"]


def test_anchor_cannot_occupy_coinbase_slot():
    # Round 37: the inclusion index was checked against the branch
    # (a lie about position rejects), but a truthful claim to an
    # impossible position passed -- reproduced before the fix, an
    # anchor embedded at index 0 with an honest branch verified as
    # included. Index 0 is the coinbase slot in every block and an
    # anchor is never a coinbase (round 23), so that is a block no
    # consensus node accepts, however consistent the branch is.
    from merkle_demo import (anchor_root, anchor_transaction,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_id, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)

    def block_with(txids, index, tx, txid):
        chain = simulated_chain(900_000, 1_700_000_000, 40)
        header = header_at(chain, 900_026)
        header["merkle_root"] = tx_merkle_root(txids)
        restamp_block(chain, 900_026, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=900_026)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": index,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(txids, index)]}
        return chain, anchor

    # Stand-in anchor first in the block, branch honestly at 0.
    tx = anchor_transaction(root)
    chain, anchor = block_with([tx_id(tx), coinbase], 0, tx, tx_id(tx))
    ok, why = verify_anchor_inclusion(anchor, chain)
    assert not ok and "coinbase slot" in why
    # Real anchor transaction as the block's only transaction:
    # empty branch, header root is the anchor txid itself -- a
    # block with no coinbase at all.
    real_tx = build_op_return_anchor_transaction(
        root, prev_txid=secrets.token_bytes(32))
    real_txid = parse_bitcoin_transaction(real_tx)["txid"]
    chain, anchor = block_with([real_txid], 0, real_tx, real_txid)
    ok, why = verify_anchor_inclusion(anchor, chain,
                                      require_real_tx=True)
    assert not ok and "coinbase slot" in why
    # The honest shape still verifies: coinbase first, anchor at 1.
    chain, anchor = block_with([coinbase, real_txid], 1, real_tx,
                               real_txid)
    ok, _ = verify_anchor_inclusion(anchor, chain,
                                    require_real_tx=True)
    assert ok
    # And the constructor refuses to model the impossible block.
    try:
        embed_anchor(simulated_chain(900_000, 1_700_000_000, 40),
                     900_026, root, index=0)
    except ValueError:
        pass
    else:
        raise AssertionError("embed_anchor built a coinbase-slot anchor")


def test_anchor_transaction_must_be_final_in_claimed_block():
    # Round 38: a real anchor transaction with a future locktime
    # and a non-final sequence is not final in the claimed block --
    # no node accepts it there -- but reproduced before the fix, it
    # verified as included with an honest branch (height locktime,
    # time locktime, and locktime exactly h_A alike). Time
    # locktimes compare against the median-time-past of the
    # previous block (BIP 113), so a locktime after that median but
    # before the block's raw stamp is still not final.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at, median_time_past,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    h_a = 900_026

    def block_with(tx):
        chain = simulated_chain(900_000, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, h_a)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, h_a, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=h_a)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return chain, anchor

    def anchor_tx(locktime, sequence=0xFFFFFFFD):
        return build_op_return_anchor_transaction(
            root, prev_txid=secrets.token_bytes(32),
            locktime=locktime, sequence=sequence)

    probe = simulated_chain(900_000, 1_700_000_000, 40)
    mtp_prev = median_time_past(probe, h_a - 1)
    block_time = header_at(probe, h_a)["time"]
    assert mtp_prev < block_time
    for locktime in (h_a, h_a + 10_000, mtp_prev, mtp_prev + 1,
                     block_time, 2_000_000_000):
        chain, anchor = block_with(anchor_tx(locktime))
        ok, why = verify_anchor_inclusion(anchor, chain,
                                          require_real_tx=True)
        assert not ok and "not final" in why, (locktime, why)
    # Honest final forms still verify: no locktime, passed height
    # and time locktimes, and a future locktime with every input
    # sequence final (the locktime is then ignored by consensus).
    for tx in (anchor_tx(0), anchor_tx(h_a - 1),
               anchor_tx(mtp_prev - 1),
               anchor_tx(h_a + 10_000, sequence=0xFFFFFFFF)):
        chain, anchor = block_with(tx)
        ok, why = verify_anchor_inclusion(anchor, chain,
                                          require_real_tx=True)
        assert ok, why
    # A time locktime without the median window supplied is
    # uncheckable, never silently final.
    chain, anchor = block_with(anchor_tx(mtp_prev - 1))
    short = [h for h in chain if h["height"] >= h_a - 5]
    ok, why = verify_anchor_inclusion(anchor, short,
                                      require_real_tx=True)
    assert not ok and "uncheckable" in why
    # The constructor refuses to model the impossible block, and
    # the builder refuses out-of-range locktime/sequence values.
    try:
        embed_anchor(simulated_chain(900_000, 1_700_000_000, 40),
                     h_a, root, tx_bytes=anchor_tx(h_a + 10_000))
    except ValueError:
        pass
    else:
        raise AssertionError("embed_anchor built a non-final anchor")
    for kwargs in ({"locktime": -1}, {"locktime": 2 ** 32},
                   {"sequence": -1}, {"sequence": True}):
        try:
            build_op_return_anchor_transaction(
                root, prev_txid=secrets.token_bytes(32), **kwargs)
        except ValueError:
            pass
        else:
            raise AssertionError(f"builder accepted {kwargs}")


def test_anchor_transaction_must_be_intrinsically_valid():
    # Round 39: intrinsic (context-free) validity was unchecked --
    # reproduced before the fix, a real anchor spending the same
    # outpoint twice, one whose outputs sum past the money cap
    # (each output individually in range), and ones carrying a
    # null outpoint (zero prev txid, or vout 0xFFFFFFFF) all
    # verified as included with honest branches, in blocks no
    # consensus node accepts them in. All are decidable from the
    # transaction bytes alone; no UTXO set is needed.
    from merkle_demo import (anchor_root, embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    other = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    h_a = 900_026
    max_money = 21_000_000 * 100_000_000
    op_return = (0, b"\x6a\x20" + root)

    def raw_tx(inputs, outputs):
        raw = (2).to_bytes(4, "little") + bytes([len(inputs)])
        for prev_txid, vout in inputs:
            raw += prev_txid + vout.to_bytes(4, "little")
            raw += b"\x00" + (0xFFFFFFFD).to_bytes(4, "little")
        raw += bytes([len(outputs)])
        for value, script in outputs:
            raw += value.to_bytes(8, "little", signed=True)
            raw += bytes([len(script)]) + script
        return raw + (0).to_bytes(4, "little")

    def block_with(tx):
        chain = simulated_chain(900_000, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, h_a)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, h_a, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=h_a)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return chain, anchor

    invalid = [
        (raw_tx([(prev, 0), (prev, 0)], [op_return]),
         "duplicate input"),
        (raw_tx([(prev, 0)], [op_return, (max_money, b"\x51"),
                              (1, b"\x51")]),
         "money cap"),
        (raw_tx([(bytes(32), 0)], [op_return]), "null outpoint"),
        (raw_tx([(prev, 0xFFFFFFFF)], [op_return]), "null outpoint"),
        # A null outpoint hidden among honest inputs still rejects.
        (raw_tx([(prev, 0), (bytes(32), 0xFFFFFFFF)], [op_return]),
         "null outpoint"),
    ]
    for tx, fragment in invalid:
        chain, anchor = block_with(tx)
        ok, why = verify_anchor_inclusion(anchor, chain,
                                          require_real_tx=True)
        assert not ok and fragment in why, why
        try:
            embed_anchor(simulated_chain(900_000, 1_700_000_000, 40),
                         h_a, root, tx_bytes=tx)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "embed_anchor built an intrinsically invalid anchor")
    # Honest forms still verify: distinct inputs (same prev txid,
    # different vout included), outputs summing to exactly the cap.
    for tx in (raw_tx([(prev, 0), (prev, 1), (other, 0)],
                      [op_return, (1000, b"\x51")]),
               raw_tx([(prev, 0)], [op_return,
                                     (max_money, b"\x51")])):
        chain, anchor = block_with(tx)
        ok, why = verify_anchor_inclusion(anchor, chain,
                                          require_real_tx=True)
        assert ok, why


def test_anchor_transaction_must_fit_block_weight_cap():
    # Round 40: the parser bounded byte length at 4,000,000, but
    # byte length is not weight (BIP 141: legacy bytes weigh 4x,
    # witness bytes 1x) and a whole block weighs at most
    # 4,000,000 weight units while also containing a coinbase.
    # Reproduced before the fix: a 1,000,108-byte legacy anchor
    # (weight 4,000,432) verified as included with an honest
    # branch, in a block that cannot exist.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    h_a = 900_026
    cap = 4_000_000

    def block_with(tx):
        chain = simulated_chain(900_000, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, h_a)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, h_a, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=h_a)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return chain, anchor

    def legacy_padded(target_len):
        pad = target_len
        for _ in range(3):  # script-length varint width settles
            tx = build_op_return_anchor_transaction(
                root, prev, change_value=1000,
                change_script=b"\x51" * pad)
            if len(tx) == target_len:
                return tx
            pad += target_len - len(tx)
        raise AssertionError("could not pad to target length")

    def segwit_padded(witness_len):
        base = build_op_return_anchor_transaction(root, prev)
        item = b"\x51" * witness_len
        varint = (bytes([witness_len]) if witness_len < 0xFD
                  else b"\xfe" + witness_len.to_bytes(4, "little"))
        return (base[:4] + b"\x00\x01" + base[4:-4]
                + b"\x01" + varint + item + base[-4:])

    # Weight is computed, not byte length: legacy weighs 4x its
    # bytes; a SegWit form weighs 3x stripped + total.
    small = build_op_return_anchor_transaction(root, prev)
    assert parse_bitcoin_transaction(small)["weight"] == 4 * len(small)
    sw_small = segwit_padded(32)
    parsed = parse_bitcoin_transaction(sw_small)
    assert parsed["weight"] == 3 * len(small) + len(sw_small)

    # At the cap and past it (legacy and witness-padded SegWit)
    # reject on the inclusion path, and the constructor refuses.
    at_cap = legacy_padded(cap // 4)
    assert parse_bitcoin_transaction(at_cap)["weight"] == cap
    past_cap = legacy_padded(cap // 4 + 108)
    assert parse_bitcoin_transaction(past_cap)["weight"] == cap + 432
    sw_past = segwit_padded(3_999_800)
    assert parse_bitcoin_transaction(sw_past)["weight"] >= cap
    for tx in (at_cap, past_cap, sw_past):
        chain, anchor = block_with(tx)
        ok, why = verify_anchor_inclusion(anchor, chain,
                                          require_real_tx=True)
        assert not ok and "weight" in why, why
        try:
            embed_anchor(simulated_chain(900_000, 1_700_000_000, 40),
                         h_a, root, tx_bytes=tx)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "embed_anchor built an anchor past the block cap")
    # At cap-minus-overhead still verifies -- including a SegWit
    # anchor of nearly 4 MB whose witness bytes weigh 1x. (Round
    # 41 tightened round 40's bound from the cap itself to
    # cap-minus-overhead and round 42 made the overhead height-
    # aware: at h_a = 900,026 the BIP 34 coinbase floor makes it
    # 580 legacy / 768 SegWit, not 572/760; see the next tests.)
    under = legacy_padded((cap - 580) // 4)
    assert parse_bitcoin_transaction(under)["weight"] == cap - 580
    sw_witness = cap - 768 - (4 * len(small) + 8)
    sw_under = segwit_padded(sw_witness)
    assert len(sw_under) > 3_998_000
    assert parse_bitcoin_transaction(sw_under)["weight"] == cap - 768
    for tx in (under, sw_under):
        chain, anchor = block_with(tx)
        ok, why = verify_anchor_inclusion(anchor, chain,
                                          require_real_tx=True)
        assert ok, why


def test_anchor_weight_leaves_room_for_block_overhead():
    # Round 41: round 40 bounded the anchor at the whole-block
    # cap itself, but the block also carries its 80-byte header
    # (320 WU), the transaction count (4 WU) and a coinbase
    # (248 WU at absolute minimum; 436 WU with the BIP 141 witness
    # commitment a SegWit anchor forces). Reproduced before the
    # fix: a legacy anchor weighing 3,999,996 and a SegWit anchor
    # weighing 3,999,984 verified as included with honest
    # branches, although the smallest block containing either
    # weighs past 4,000,000 WU.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    h_a = 900_026
    cap = 4_000_000

    def block_with(tx):
        chain = simulated_chain(900_000, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, h_a)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, h_a, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=h_a)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return chain, anchor

    def legacy_padded(target_len):
        pad = target_len
        for _ in range(3):  # script-length varint width settles
            tx = build_op_return_anchor_transaction(
                root, prev, change_value=1000,
                change_script=b"\x51" * pad)
            if len(tx) == target_len:
                return tx
            pad += target_len - len(tx)
        raise AssertionError("could not pad to target length")

    small = build_op_return_anchor_transaction(root, prev)

    def segwit_weighted(target_weight):
        # weight = 3 * stripped + total; stripped is the legacy
        # form, total adds marker/flag, stack count, the 5-byte
        # witness-length varint and the witness item itself.
        witness_len = target_weight - (4 * len(small) + 8)
        item = b"\x51" * witness_len
        tx = (small[:4] + b"\x00\x01" + small[4:-4] + b"\x01"
              + b"\xfe" + witness_len.to_bytes(4, "little") + item
              + small[-4:])
        assert parse_bitcoin_transaction(tx)["weight"] == target_weight
        return tx

    # One legacy byte past cap-minus-overhead, the reproduced
    # cap-4 legacy anchor, a SegWit anchor one unit past its
    # (larger) overhead bound, and a SegWit anchor at the legacy
    # bound -- which fits only if the witness commitment is
    # forgotten -- all reject, and the constructor refuses each.
    # (Overhead at h_a = 900,026 is 580/768 since round 42 priced
    # the BIP 34 coinbase height push; round 41's era floors were
    # 572/760.)
    over = [legacy_padded((cap - 580) // 4 + 1),
            legacy_padded(cap // 4 - 1),
            segwit_weighted(cap - 767),
            segwit_weighted(cap - 580)]
    assert parse_bitcoin_transaction(over[0])["weight"] == cap - 576
    assert parse_bitcoin_transaction(over[1])["weight"] == cap - 4
    for tx in over:
        chain, anchor = block_with(tx)
        ok, why = verify_anchor_inclusion(anchor, chain,
                                          require_real_tx=True)
        assert not ok and "weight" in why, why
        try:
            embed_anchor(simulated_chain(900_000, 1_700_000_000, 40),
                         h_a, root, tx_bytes=tx)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "embed_anchor built an anchor leaving no room "
                "for the block overhead")


def test_anchor_overhead_is_height_and_index_aware():
    # Round 42: round 41's overhead floors were era-independent
    # minima (2-byte coinbase scriptSig, 1-byte transaction
    # count, no other transactions), so the bound was sound but
    # not tight where the anchor actually sits. Reproduced before
    # the fix: a legacy anchor weighing 3,999,428 -- exactly round
    # 41's cap-minus-572 -- at height 900,026 verified as included
    # although BIP 34 forces a 4-byte height push into the
    # coinbase scriptSig there (overhead 580, smallest containing
    # block 8 WU past the cap), and a legacy anchor weighing
    # 3,999,420 at index 252 verified although the 251
    # transactions before it weigh at least 240 WU each and the
    # transaction count needs a 3-byte CompactSize. Now the
    # overhead is priced from the claimed height and index on
    # both anchor paths, and the constructor refuses each.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    cap = 4_000_000
    h_a = 900_026

    def legacy_padded(target_len):
        pad = target_len
        for _ in range(3):
            tx = build_op_return_anchor_transaction(
                root, prev, change_value=1000,
                change_script=b"\x51" * pad)
            if len(tx) == target_len:
                return tx
            pad += target_len - len(tx)
        raise AssertionError("could not pad to target length")

    def legacy_weighted(target_weight):
        tx = legacy_padded(target_weight // 4)
        assert parse_bitcoin_transaction(tx)["weight"] == target_weight
        return tx

    def block_with(tx, height=h_a, index=1):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        txids = ([coinbase]
                 + [secrets.token_bytes(32) for _ in range(index - 1)]
                 + [txid])
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root(txids)
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": index,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(txids, index)]}
        return chain, anchor

    def rejects(tx, height=h_a, index=1):
        chain, anchor = block_with(tx, height=height, index=index)
        ok, why = verify_anchor_inclusion(anchor, chain,
                                          require_real_tx=True)
        assert not ok and "weight" in why, why
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root,
                other_txids=[secrets.token_bytes(32)
                             for _ in range(index - 1)],
                index=index, tx_bytes=tx)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "embed_anchor built an anchor leaving no room "
                "for the height/index-aware overhead")

    def verifies(tx, height=h_a, index=1):
        chain, anchor = block_with(tx, height=height, index=index)
        ok, why = verify_anchor_inclusion(anchor, chain,
                                          require_real_tx=True)
        assert ok, why

    # Height: round 41's bound (cap - 572) rejects at a modern
    # height, exactly cap - 580 verifies there, and the same
    # cap - 572 anchor still verifies below the BIP 34
    # enforcement height, where the 2-byte scriptSig floor is
    # the real one.
    rejects(legacy_weighted(cap - 572))
    verifies(legacy_weighted(cap - 580))
    verifies(legacy_weighted(cap - 572), height=200_026)
    rejects(legacy_weighted(cap - 568), height=200_026)
    # Index: one transaction between coinbase and anchor costs at
    # least 240 WU of overhead -- cap - 816 verifies at index 1
    # and rejects at index 2, where exactly cap - 820 verifies.
    verifies(legacy_weighted(cap - 816), index=1)
    rejects(legacy_weighted(cap - 816), index=2)
    verifies(legacy_weighted(cap - 820), index=2)
    # Deep index: at index 252 the reproduced cap - 580 anchor
    # rejects -- 251 preceding transactions and the widened
    # transaction count leave it no room.
    rejects(legacy_weighted(cap - 580), index=252)


def test_anchor_era_rules_follow_the_pinned_chain():
    # Round 43: era rules are chain rules, and rounds 41-42
    # priced only mainnet-era floors. Reproduced before the fix:
    # a SegWit anchor at mainnet height 481,823 -- one block
    # before SegWit activation (481,824, BIPs 141/143/144) --
    # verified as included, and a legacy anchor weighing
    # cap - 572 at Signet height 100,026 verified although
    # Signet enforces BIP 34 from genesis and BIP 325 requires
    # a BIP 141 witness commitment in every block, so the
    # overhead there is 768 WU and the smallest containing
    # block weighs 196 WU past the cap. Era rules are read from
    # the verifier-pinned chain (expected_chain, round 24),
    # never from the bundle's own chain name: relabelling must
    # neither relax mainnet's activation nor borrow Signet's
    # floors. Unpinned, only era-independent rules apply.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    cap = 4_000_000

    def legacy_padded(target_len):
        pad = target_len
        for _ in range(3):
            tx = build_op_return_anchor_transaction(
                root, prev, change_value=1000,
                change_script=b"\x51" * pad)
            if len(tx) == target_len:
                return tx
            pad += target_len - len(tx)
        raise AssertionError("could not pad to target length")

    def legacy_weighted(target_weight):
        tx = legacy_padded(target_weight // 4)
        assert parse_bitcoin_transaction(tx)["weight"] == target_weight
        return tx

    small = build_op_return_anchor_transaction(root, prev)
    segwit = (small[:4] + b"\x00\x01" + small[4:-4]
              + b"\x01\x20" + b"\x51" * 32 + small[-4:])
    assert parse_bitcoin_transaction(segwit)["segwit"]

    def block_with(tx, height, label="bitcoin"):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain=label)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return chain, anchor

    def verdict(tx, height, expected, label="bitcoin"):
        chain, anchor = block_with(tx, height, label=label)
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def embed_refuses(tx, height, chain_name):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, chain_name=chain_name, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an era-invalid anchor")

    # Mainnet activation: one block early rejects pinned to
    # mainnet -- even relabelled "signet" -- and the constructor
    # refuses it; at the activation height it verifies. The
    # same bytes pinned to Signet (SegWit from genesis) verify
    # even labelled "bitcoin", and unpinned they verify too:
    # identity unchecked means era unchecked, never assumed.
    ok, why = verdict(segwit, 481_823, "bitcoin")
    assert not ok and "SegWit activation" in why, why
    ok, why = verdict(segwit, 481_823, "bitcoin", label="signet")
    assert not ok and "SegWit activation" in why, why
    embed_refuses(segwit, 481_823, "bitcoin")
    ok, why = verdict(segwit, 481_824, "bitcoin")
    assert ok, why
    ok, why = verdict(segwit, 481_823, "signet")
    assert ok, why
    ok, why = verdict(segwit, 481_823, None)
    assert ok, why

    # Signet floors: at height 100,026 the reproduced cap - 572
    # legacy anchor rejects pinned to Signet (overhead 768:
    # BIP 34 push from genesis plus the always-required witness
    # commitment), exactly cap - 768 verifies, and the
    # constructor refuses the excess. The same cap - 572 anchor
    # pinned to mainnet at that height still verifies -- there
    # the pre-BIP-34 2-byte floor is the real one.
    ok, why = verdict(legacy_weighted(cap - 572), 100_026, "signet",
                      label="signet")
    assert not ok and "weight" in why and "768" in why, why
    embed_refuses(legacy_weighted(cap - 572), 100_026, "signet")
    ok, why = verdict(legacy_weighted(cap - 768), 100_026, "signet",
                      label="signet")
    assert ok, why
    ok, why = verdict(legacy_weighted(cap - 572), 100_026, "bitcoin")
    assert ok, why
    # The witness commitment is charged at low Signet heights
    # too, legacy anchor or not: at height 100 the overhead is
    # 760 (2-byte height push, commitment coinbase), so
    # cap - 756 rejects and exactly cap - 760 verifies.
    ok, why = verdict(legacy_weighted(cap - 756), 100, "signet",
                      label="signet")
    assert not ok and "weight" in why and "760" in why, why
    ok, why = verdict(legacy_weighted(cap - 760), 100, "signet",
                      label="signet")
    assert ok, why


def test_anchor_legacy_sigop_cost_must_fit_block_budget():
    # Round 44: weight was capped (rounds 40-43) but the block
    # sigop budget was never read. A block's signature-operation
    # cost is at most 80,000 weighted units; the legacy term --
    # OP_CHECKSIG/VERIFY at 1 and OP_CHECKMULTISIG/VERIFY at a
    # flat 20 in the anchor's own scriptSigs/scriptPubKeys,
    # costed x4 -- is a floor on that cost (P2SH/witness terms,
    # coinbase and other transactions only add). Reproduced
    # before the fix: an anchor whose change script carries
    # 20,001 OP_CHECKSIG bytes (legacy cost 80,004) and one
    # carrying 1,001 OP_CHECKMULTISIG bytes (cost 80,080) each
    # verified as included with an honest branch, although
    # either alone busts the whole block's budget.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_change(script):
        return build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=script)

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built a sigop-busting anchor")

    # One sigop past the budget rejects, exactly at it verifies
    # (20,000 legacy sigops x4 = 80,000, the whole cap), and
    # the constructor refuses the excess.
    ok, why = verdict(with_change(b"\xac" * 20_001))
    assert not ok and "sigop" in why and "80004" in why, why
    embed_refuses(with_change(b"\xac" * 20_001))
    ok, why = verdict(with_change(b"\xac" * 20_000))
    assert ok, why
    # CHECKMULTISIG counts a flat 20 in the legacy term, even
    # after OP_1 (the accurate per-key count is for P2SH redeem
    # and witness scripts): 1,001 of them bust the budget,
    # 1,000 exactly fill it.
    ok, why = verdict(with_change(b"\x51\xae" * 1_001))
    assert not ok and "sigop" in why, why
    ok, why = verdict(with_change(b"\xae" * 1_000))
    assert ok, why
    # ScriptSig sigops count too: an anchor spending with a
    # scriptSig of 20,001 OP_CHECKSIGVERIFY busts the budget
    # even with a clean change script.
    tx = bytearray(with_change(b"\x51"))
    # Splice the scriptSig: version(4) + input count(1) +
    # outpoint(36), then script length varint (0 here).
    script_sig = b"\xad" * 20_001
    spliced = (bytes(tx[:41]) + b"\xfd"
               + len(script_sig).to_bytes(2, "little")
               + script_sig + bytes(tx[42:]))
    assert parse_bitcoin_transaction(spliced) is not None
    ok, why = verdict(spliced)
    assert not ok and "sigop" in why, why
    # Bytes inside a data push are not opcodes: 20,001
    # OP_CHECKSIG bytes carried as push payload count zero,
    # and a truncated push ends the count where a script
    # parser stops reading opcodes.
    pushed = b"\x4d" + (20_001).to_bytes(2, "little") \
        + b"\xac" * 20_001
    ok, why = verdict(with_change(pushed))
    assert ok, why
    truncated = b"\x4d\xff\xff" + b"\xac" * 20_001
    ok, why = verdict(with_change(truncated))
    assert ok, why


def test_anchor_scriptsig_must_fit_execution_limits():
    # Round 45: the anchor's input scriptSigs are executed at
    # block validation, so the script execution limits bind
    # them whatever output they spend -- 10,000 bytes, 201
    # non-push operations, 520 bytes per pushed element, no
    # truncated push. Reproduced before the fix: scriptSigs
    # of 202 OP_NOP, a 521-byte push, 10,027 bytes of pushes
    # and a truncated push each verified as included with an
    # honest branch. Output scripts are not executed at
    # creation, so the same shapes in the change script still
    # verify (merely unspendable later).
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        if len(script_sig) < 253:
            varint = bytes([len(script_sig)])
        else:
            varint = b"\xfd" + len(script_sig).to_bytes(2, "little")
        # Splice the scriptSig: version(4) + input count(1) +
        # outpoint(36), then the script length varint (0 here).
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an unexecutable anchor")

    # Op count: 202 non-push operations reject, exactly 201
    # verify, and operations in an unexecuted branch still
    # count (OP_0 OP_IF <200 OP_NOP> OP_ENDIF is 202).
    ok, why = verdict(with_scriptsig(b"\x61" * 202))
    assert not ok and "scriptSig" in why and "201" in why, why
    embed_refuses(with_scriptsig(b"\x61" * 202))
    ok, why = verdict(with_scriptsig(b"\x61" * 201))
    assert ok, why
    ok, why = verdict(with_scriptsig(
        b"\x00\x63" + b"\x61" * 200 + b"\x68"))
    assert not ok and "scriptSig" in why, why
    # Element size: a 521-byte push rejects (in an unexecuted
    # branch too), exactly 520 verifies, and push payload
    # bytes are not operations.
    push = lambda n, fill=b"\x00": (  # noqa: E731
        b"\x4d" + n.to_bytes(2, "little") + fill * n)
    ok, why = verdict(with_scriptsig(push(521)))
    assert not ok and "scriptSig" in why and "521" in why, why
    ok, why = verdict(with_scriptsig(
        b"\x00\x63" + push(521) + b"\x68"))
    assert not ok and "scriptSig" in why, why
    ok, why = verdict(with_scriptsig(push(520, b"\x61")))
    assert ok, why
    # Script size: exactly 10,000 bytes of pushes verifies,
    # one byte more rejects.
    sized = push(520) * 19 + b"\x3c" + b"\x00" * 60
    assert len(sized) == 9_998
    ok, why = verdict(with_scriptsig(sized + b"\x61" * 2))
    assert ok, why
    ok, why = verdict(with_scriptsig(sized + b"\x61" * 3))
    assert not ok and "scriptSig" in why and "10001" in why, why
    # A truncated push cannot be read by the interpreter.
    ok, why = verdict(with_scriptsig(b"\x4b" + b"\x00" * 10))
    assert not ok and "truncated" in why, why
    # The change output's scriptPubKey is not executed at
    # creation: the same shapes there still verify.
    for change in (b"\x61" * 202, push(521), sized + b"\x61" * 3):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_disabled_opcodes_fail_by_presence():
    # Round 46: some opcodes fail a scriptSig by their mere
    # presence. The fifteen disabled forms are refused before
    # the interpreter asks whether the branch executes, and
    # OP_VERIF / OP_VERNOTIF sit in the always-evaluated
    # OP_IF..OP_ENDIF range, so no branch hides any of them.
    # Reproduced before the fix: scriptSigs carrying OP_CAT,
    # OP_CAT inside an unexecuted branch, OP_VERIF,
    # OP_VERNOTIF inside an unexecuted branch, and OP_LSHIFT
    # each verified as included with an honest branch. The
    # merely reserved forms and OP_RETURN fail only when
    # executed, disabled bytes inside a push payload are data,
    # and an output script is not executed at creation -- none
    # of those is rejected on presence.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        # Splice the scriptSig: version(4) + input count(1) +
        # outpoint(36), then the script length varint (0 here).
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an unexecutable anchor")

    # Every disabled opcode rejects, named, in the open and
    # inside an unexecuted branch alike.
    disabled = {
        0x7E: "OP_CAT", 0x7F: "OP_SUBSTR", 0x80: "OP_LEFT",
        0x81: "OP_RIGHT", 0x83: "OP_INVERT", 0x84: "OP_AND",
        0x85: "OP_OR", 0x86: "OP_XOR", 0x8D: "OP_2MUL",
        0x8E: "OP_2DIV", 0x95: "OP_MUL", 0x96: "OP_DIV",
        0x97: "OP_MOD", 0x98: "OP_LSHIFT", 0x99: "OP_RSHIFT",
    }
    for opcode, name in disabled.items():
        for script_sig in (bytes([opcode]),
                           b"\x00\x63" + bytes([opcode]) + b"\x68"):
            ok, why = verdict(with_scriptsig(script_sig))
            assert not ok and "scriptSig" in why \
                and name in why and "disabled" in why, why
    embed_refuses(with_scriptsig(b"\x7e"))
    embed_refuses(with_scriptsig(b"\x00\x63\x7e\x68"))
    # OP_VERIF / OP_VERNOTIF fail wherever they appear too.
    for opcode, name in ((0x65, "OP_VERIF"),
                         (0x66, "OP_VERNOTIF")):
        for script_sig in (bytes([opcode]),
                           b"\x00\x63" + bytes([opcode]) + b"\x68"):
            ok, why = verdict(with_scriptsig(script_sig))
            assert not ok and "scriptSig" in why \
                and name in why, why
    embed_refuses(with_scriptsig(b"\x65"))
    # The neighbours that only fail when executed are not
    # refused on presence: reserved forms and OP_RETURN in an
    # unexecuted branch, and OP_SIZE / OP_EQUAL beside the
    # disabled ranges, still verify.
    for script_sig in (b"\x00\x63\x50\x68",   # OP_RESERVED
                       b"\x00\x63\x62\x68",   # OP_VER
                       b"\x00\x63\x89\x68",   # OP_RESERVED1
                       b"\x00\x63\x8a\x68",   # OP_RESERVED2
                       b"\x00\x63\x6a\x68",   # OP_RETURN
                       b"\x51\x82",           # OP_SIZE
                       b"\x51\x51\x87"):      # OP_EQUAL
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # Disabled bytes inside a push payload are data, not
    # opcodes, and the same opcodes in the change output's
    # scriptPubKey -- not executed at creation -- still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x7e\x65\x98"))
    assert ok, why
    for change in (b"\x7e", b"\x65", b"\x00\x63\x98\x68"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_conditionals_must_balance():
    # Round 47: conditional structure is decidable from the
    # scriptSig bytes alone. The interpreter tracks OP_IF /
    # OP_NOTIF on its conditional stack even inside an
    # unexecuted branch, so a lone OP_ELSE or OP_ENDIF, an
    # unclosed OP_IF / OP_NOTIF, a nested conditional closed
    # once, or an extra OP_ENDIF fails as an unbalanced
    # conditional whatever output is spent. Reproduced before
    # the fix: each of those verified as included with an
    # honest branch. Repeated OP_ELSE at one level merely
    # toggles it and is not unbalanced; conditional bytes
    # inside a push payload are data; and an output script is
    # not executed at creation -- none of those is rejected.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        # Splice the scriptSig: version(4) + input count(1) +
        # outpoint(36), then the script length varint (0 here).
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an unbalanced anchor")

    # Every unbalanced shape rejects, named as such: lone
    # OP_ENDIF / OP_ELSE, unclosed OP_IF / OP_NOTIF (the
    # OP_NOTIF and the nested OP_IF sit in branches that
    # never execute -- the conditional stack tracks them
    # anyway), a nested pair closed once, and an extra
    # OP_ENDIF after a balanced pair.
    for script_sig in (b"\x68",                    # lone ENDIF
                       b"\x67",                    # lone ELSE
                       b"\x51\x63",                # unclosed IF
                       b"\x00\x64",                # unclosed NOTIF
                       b"\x00\x63\x63\x68",        # nested, 1 close
                       b"\x51\x63\x68\x68",        # extra ENDIF
                       b"\x51\x63\x67\x67"):       # ELSEs, no ENDIF
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "unbalanced" in why, why
    embed_refuses(with_scriptsig(b"\x68"))
    embed_refuses(with_scriptsig(b"\x51\x63"))
    # Balanced shapes still verify, including repeated
    # OP_ELSE toggling one level and a nested pair in an
    # unexecuted branch.
    for script_sig in (b"\x51\x63\x68",
                       b"\x00\x64\x51\x67\x51\x68",
                       b"\x51\x63\x67\x67\x51\x68",
                       b"\x00\x63\x63\x68\x68",
                       b"\x51\x63\x51\x63\x68\x67\x68"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # Conditional bytes inside a push payload are data, not
    # opcodes, and the same shapes in the change output's
    # scriptPubKey -- not executed at creation -- still verify.
    ok, why = verdict(with_scriptsig(b"\x04\x63\x64\x67\x68"))
    assert ok, why
    for change in (b"\x68", b"\x67", b"\x51\x63"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_executed_failure_opcodes_reject():
    # Round 48: the reserved forms and OP_RETURN fail only
    # when executed (round 46 left their mere presence alone),
    # but at conditional depth zero in a scriptSig execution
    # necessarily reaches them -- there are no jumps, and an
    # earlier failure is invalid anyway -- whatever output is
    # spent. Reproduced before the fix: OP_RETURN,
    # OP_RESERVED, OP_VER, OP_RESERVED1 and OP_RESERVED2 in
    # the open, and OP_RETURN after a balanced conditional,
    # each verified as included with an honest branch. Inside
    # a conditional the same opcode may sit in the branch that
    # never executes, so presence there still verifies; its
    # bytes inside a push payload are data; and an output
    # script is not executed at creation.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        # Splice the scriptSig: version(4) + input count(1) +
        # outpoint(36), then the script length varint (0 here).
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "necessarily executes a failure opcode")

    # Every executed-only failure opcode rejects in the open,
    # named, and after a balanced conditional closes back to
    # depth zero.
    failure = {0x50: "OP_RESERVED", 0x62: "OP_VER",
               0x6A: "OP_RETURN", 0x89: "OP_RESERVED1",
               0x8A: "OP_RESERVED2"}
    for opcode, name in failure.items():
        for script_sig in (bytes([opcode]),
                           b"\x51\x63\x68" + bytes([opcode]),
                           b"\x00\x63\x63\x68\x68"
                           + bytes([opcode])):
            ok, why = verdict(with_scriptsig(script_sig))
            assert not ok and "scriptSig" in why \
                and name in why \
                and "outside any conditional" in why, why
    embed_refuses(with_scriptsig(b"\x6a"))
    embed_refuses(with_scriptsig(b"\x51\x63\x68\x50"))
    # Inside a conditional the same opcodes may be unexecuted
    # and still verify, including in an OP_ELSE branch and
    # nested two levels deep.
    for opcode in failure:
        for script_sig in (b"\x00\x63" + bytes([opcode])
                           + b"\x68",
                           b"\x51\x63\x51\x67" + bytes([opcode])
                           + b"\x68",
                           b"\x00\x63\x63" + bytes([opcode])
                           + b"\x68\x68"):
            ok, why = verdict(with_scriptsig(script_sig))
            assert ok, why
    # The same bytes inside a push payload are data, not
    # opcodes, and in the change output's scriptPubKey --
    # not executed at creation -- they still verify.
    ok, why = verdict(with_scriptsig(
        b"\x05\x50\x62\x6a\x89\x8a"))
    assert ok, why
    for change in (b"\x51\x6a", b"\x50", b"\x62", b"\x89",
                   b"\x8a", b"\x51\x63\x68\x6a"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_guaranteed_stack_depth_rejects():
    # Round 49: the combined main-plus-alt stack holds at
    # most 1,000 elements, checked after every opcode, and
    # a scriptSig starts on an empty stack. Depth-zero
    # pushes and OP_DUP guarantee one more element each,
    # OP_DROP one fewer, and OP_NOP / OP_TOALTSTACK /
    # OP_FROMALTSTACK leave the combined count unchanged --
    # the alt stack is no refuge from a limit that counts
    # both. Reproduced before the fix: 1,001 OP_1, 1,001
    # data pushes, 1,000 pushes then OP_TOALTSTACK then a
    # push, and 999 pushes then two OP_DUP each verified as
    # included with an honest branch. The guarantee resets
    # at every conditional and unmodelled opcode, so pushes
    # inside a conditional (which may never execute) and a
    # depth only an unmodelled opcode completes still
    # verify, as does exactly 1,000 and the same pushes in
    # the change output's scriptPubKey, not executed at
    # creation.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        if len(script_sig) >= 253:
            varint = b"\xfd" + len(script_sig).to_bytes(
                2, "little")
        else:
            varint = bytes([len(script_sig)])
        # Splice the scriptSig: version(4) + input count(1) +
        # outpoint(36), then the script length varint (0 here).
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "necessarily exceeds the stack size limit")

    push = b"\x51"  # OP_1
    # Every guaranteed excess rejects, named as the stack
    # limit: plain pushes of every form, an alt-stack move
    # that does not reduce the combined count, OP_DUP
    # growth, OP_DROP priced in, and pushes after a balanced
    # conditional closes back to depth zero.
    for script_sig in (
            push * 1001,
            b"\x01\xaa" * 1001,               # data pushes
            b"\x00" * 501 + b"\x4f" * 500,    # OP_0, OP_1NEGATE
            b"\x60" * 1001,                   # OP_16
            push * 1000 + b"\x6b" + push,     # OP_TOALTSTACK
            push * 1000 + b"\x6b\x6c" + push,  # and back
            push * 999 + b"\x76\x76",         # two OP_DUP
            push * 1000 + b"\x75" + push * 2,  # OP_DROP priced
            push * 1000 + b"\x61" + push,     # OP_NOP between
            b"\x00\x63\x51\x68" + push * 1001):
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "stack" in why and "1000" in why, why
    embed_refuses(with_scriptsig(push * 1001))
    embed_refuses(with_scriptsig(push * 1000 + b"\x6b" + push))
    # Exactly at the limit still verifies, including with
    # OP_DROP making room and an alt-stack move at 1,000.
    for script_sig in (push * 1000,
                       push * 1000 + b"\x75" + push,
                       push * 999 + b"\x76",
                       push * 1000 + b"\x6b\x6c"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # Pushes inside a conditional may never execute, and a
    # depth an unmodelled opcode completes
    # (OP_CHECKMULTISIG, whose pop count is read off the
    # stack; OP_SWAP joined the priced set in round 50 and
    # OP_EQUAL in round 51) resets the guarantee -- both
    # still verify, the stated incompleteness (empty
    # dummy since round 62).
    for script_sig in (b"\x00\x63" + push * 1001 + b"\x68",
                       b"\x51\x63\x51\x67" + push * 1001
                       + b"\x68",
                       push * 997 + b"\x00\x00\x00\xae" + push):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same pushes in the change output's scriptPubKey --
    # not executed at creation -- still verify.
    tx = build_op_return_anchor_transaction(
        root, prev, change_value=1000,
        change_script=push * 1001)
    ok, why = verdict(tx)
    assert ok, why


def test_anchor_scriptsig_stack_opcode_deltas_reject():
    # Round 50: the remaining stack-manipulation opcodes
    # have a fixed net effect on the combined main-plus-alt
    # count whenever they succeed, so round 49's guaranteed
    # floor prices them instead of resetting: OP_3DUP +3,
    # OP_2DUP / OP_2OVER +2, OP_OVER / OP_TUCK / OP_DEPTH /
    # OP_SIZE +1, the reorder forms (OP_SWAP / OP_2SWAP /
    # OP_ROT / OP_2ROT), OP_PICK (index out, copy in) and
    # OP_IFDUP (duplicates only a nonzero top) never shrink
    # the floor, OP_NIP / OP_ROLL -1, OP_2DROP -2.
    # Reproduced before the fix: 999 pushes then OP_2DUP,
    # 998 then OP_3DUP, 999 then OP_2OVER, 1,000 then
    # OP_OVER / OP_TUCK / OP_DEPTH / OP_SIZE, and 1,000
    # pushes, OP_SWAP and one more push each verified as
    # included past the 1,000-element limit. Exactly 1,000
    # through the same opcodes, growth inside a conditional
    # (may never execute), a depth only an unmodelled opcode
    # completes, and the same shapes in the change output's
    # scriptPubKey still verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        if len(script_sig) >= 253:
            varint = b"\xfd" + len(script_sig).to_bytes(
                2, "little")
        else:
            varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "necessarily exceeds the stack size limit")

    push = b"\x51"  # OP_1
    for script_sig in (
            push * 999 + b"\x6e",        # OP_2DUP
            push * 998 + b"\x6f",        # OP_3DUP
            push * 999 + b"\x70",        # OP_2OVER
            push * 1000 + b"\x78",       # OP_OVER
            push * 1000 + b"\x7d",       # OP_TUCK
            push * 1000 + b"\x74",       # OP_DEPTH
            push * 1000 + b"\x82",       # OP_SIZE
            push * 1000 + b"\x7c" + push,   # OP_SWAP
            push * 1000 + b"\x72" + push,   # OP_2SWAP
            push * 1000 + b"\x7b" + push,   # OP_ROT
            push * 1000 + b"\x71" + push,   # OP_2ROT
            push * 1000 + b"\x79" + push,   # OP_PICK
            push * 1000 + b"\x73" + push,   # OP_IFDUP
            push * 1000 + b"\x77" + push * 2,  # OP_NIP priced
            push * 1000 + b"\x7a" + push * 2,  # OP_ROLL priced
            push * 1000 + b"\x6d" + push * 3):  # OP_2DROP
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "stack" in why and "1000" in why, why
    embed_refuses(with_scriptsig(push * 999 + b"\x6e"))
    embed_refuses(with_scriptsig(push * 1000 + b"\x7c" + push))
    # Exactly at the limit through the same opcodes still
    # verifies, including the shrinking forms making room.
    for script_sig in (push * 998 + b"\x6e",
                       push * 997 + b"\x6f",
                       push * 999 + b"\x78",
                       push * 1000 + b"\x7c",
                       push * 999 + b"\x00\x73",  # OP_0, OP_IFDUP
                       push * 1000 + b"\x77" + push,
                       push * 1000 + b"\x6d" + push * 2):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # Growth inside a conditional may never execute, and an
    # unmodelled opcode still resets the guarantee
    # (empty dummy since round 62).
    for script_sig in (b"\x00\x63" + push * 999 + b"\x6e\x68",
                       push * 997 + b"\x00\x00\x00\xae" + push):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same shape in the change output's scriptPubKey --
    # not executed at creation -- still verifies.
    tx = build_op_return_anchor_transaction(
        root, prev, change_value=1000,
        change_script=push * 999 + b"\x6e")
    ok, why = verdict(tx)
    assert ok, why


def test_anchor_scriptsig_fixed_effect_opcode_deltas_reject():
    # Round 51: the arithmetic, logic, hash and signature
    # opcodes have a fixed net effect on the combined
    # main-plus-alt count whenever they succeed, so round
    # 49's guaranteed floor prices them instead of
    # resetting: unary and hash forms, OP_CODESEPARATOR,
    # the OP_NOP1 / OP_NOP4..OP_NOP10 forms and the
    # timelock peeks (OP_CHECKLOCKTIMEVERIFY /
    # OP_CHECKSEQUENCEVERIFY) change nothing; binary forms,
    # OP_VERIFY and OP_CHECKSIG remove one net; the VERIFY
    # pairs and OP_WITHIN remove two. Reproduced before the
    # fix: 1,000 pushes then OP_SHA256, OP_1ADD,
    # OP_CODESEPARATOR or OP_CHECKLOCKTIMEVERIFY then one
    # more push, 1,000 then OP_ADD, OP_EQUAL or
    # OP_CHECKSIG then two pushes, and 1,000 then OP_WITHIN
    # then three pushes each verified as included past the
    # 1,000-element limit. Exactly 1,000 through the same
    # opcodes, growth inside a conditional (may never
    # execute), a depth only OP_CHECKMULTISIG -- whose pop
    # count is read off the stack -- completes, and the
    # same shapes in the change output's scriptPubKey
    # still verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        if len(script_sig) >= 253:
            varint = b"\xfd" + len(script_sig).to_bytes(
                2, "little")
        else:
            varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "necessarily exceeds the stack size limit")

    push = b"\x51"  # OP_1
    for script_sig in (
            push * 1000 + b"\xa8" + push,        # OP_SHA256
            push * 1000 + b"\xa6" + push,        # OP_RIPEMD160
            push * 1000 + b"\x8b" + push,        # OP_1ADD
            push * 1000 + b"\x92" + push,        # OP_0NOTEQUAL
            push * 1000 + b"\xab" + push,        # CODESEPARATOR
            push * 1000 + b"\xb0" + push,        # OP_NOP1
            push * 1000 + b"\xb9" + push,        # OP_NOP10
            # CLTV / CSV peeks (delta 0): the argument
            # must pass the round-64 comparison -- zero
            # against nLockTime 0, and a disable-flagged
            # CSV argument, which checks nothing.
            push * 999 + b"\x00\xb1" + push,
            push * 999 + b"\x05\x00\x00\x00\x80\x00\xb2"
            + push,
            push * 1000 + b"\x93" + push * 2,    # OP_ADD
            push * 1000 + b"\x87" + push * 2,    # OP_EQUAL
            push * 1000 + b"\x9c" + push * 2,    # OP_NUMEQUAL
            push * 1000 + b"\xa3" + push * 2,    # OP_MIN
            push * 1000 + b"\x69" + push * 2,    # OP_VERIFY
            push * 998 + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
            + b"\x21\x02" + _GENERATOR_X
            + b"\xac" + push * 2,    # OP_CHECKSIG
            push * 1000 + b"\x88" + push * 3,    # EQUALVERIFY
            push * 1000 + b"\x9d" + push * 3,    # NUMEQUALVERIFY
            push * 998 + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
            + b"\x21\x02" + _GENERATOR_X
            + b"\xad" + push * 3,    # CHECKSIGVERIFY
            push * 1000 + b"\xa5" + push * 3):   # OP_WITHIN
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "stack" in why and "1000" in why, why
    embed_refuses(with_scriptsig(push * 1000 + b"\xa8" + push))
    embed_refuses(with_scriptsig(push * 1000 + b"\x93"
                                 + push * 2))
    # Exactly at the limit through the same opcodes still
    # verifies, including the shrinking forms making room.
    for script_sig in (push * 1000 + b"\xa8",
                       push * 999 + b"\x8b" + push,
                       push * 1000 + b"\x93" + push,
                       push * 998 + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
                       + b"\x21\x02" + _GENERATOR_X
                       + b"\xac" + push,
                       push * 1000 + b"\xa5" + push * 2,
                       push * 998 + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
                       + b"\x21\x02" + _GENERATOR_X
                       + b"\xad" + push * 2):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # Growth inside a conditional may never execute, and
    # OP_CHECKMULTISIG with an unknown key count (a
    # signature result against a well-formed key) -- pop
    # count read off the stack -- still resets the
    # guarantee. (Plain pushes under the form made its
    # counts known, and since round 58 its malformed key
    # makes the VERIFY form fail outright; the signature
    # is a possible one, strict-DER r = s = 1, since
    # round 61.)
    unknown_count = (push * 998 + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
                     + b"\x21\x02" + _GENERATOR_X + b"\xac")
    for script_sig in (b"\x00\x63" + push * 1000 + b"\xa8"
                       + push + b"\x68",
                       unknown_count + b"\xae" + push,
                       unknown_count + b"\xaf" + push):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same shape in the change output's scriptPubKey --
    # not executed at creation -- still verifies.
    tx = build_op_return_anchor_transaction(
        root, prev, change_value=1000,
        change_script=push * 1000 + b"\xa8" + push)
    ok, why = verdict(tx)
    assert ok, why


def test_anchor_scriptsig_undefined_opcodes_reject():
    # Round 52: every byte up to OP_NOP10 (0xB9) is assigned,
    # but 0xBA is OP_CHECKSIGADD (tapscript-only), 0xBB..0xFE
    # are unassigned outside tapscript and 0xFF is the invalid
    # opcode. A scriptSig is never a tapscript, so executed
    # each fails as a bad opcode; at conditional depth zero
    # execution necessarily reaches it (round 48's argument).
    # Reproduced before the fix: 0xBA, 0xBB, 0xFE and 0xFF in
    # the open, and 0xBA after a balanced conditional, each
    # verified as included with an honest branch. Inside a
    # conditional the same byte may be unexecuted and still
    # verifies; its bytes inside a push payload are data;
    # and an output script is not executed at creation.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "necessarily executes an undefined opcode")

    # The boundary forms reject in the open, named, and after
    # a balanced conditional closes back to depth zero; every
    # byte from 0xBA up rejects in the open.
    named = {0xBA: "OP_CHECKSIGADD", 0xBB: "unassigned",
             0xFE: "unassigned", 0xFF: "OP_INVALIDOPCODE"}
    for opcode, name in named.items():
        for script_sig in (bytes([opcode]),
                           b"\x51\x63\x68" + bytes([opcode]),
                           b"\x00\x63\x63\x68\x68"
                           + bytes([opcode])):
            ok, why = verdict(with_scriptsig(script_sig))
            assert not ok and "scriptSig" in why \
                and name in why \
                and "outside any conditional" in why \
                and "undefined opcode" in why, why
    for opcode in range(0xBA, 0x100):
        ok, why = verdict(with_scriptsig(bytes([opcode])))
        assert not ok and "undefined opcode" in why, why
    embed_refuses(with_scriptsig(b"\xba"))
    embed_refuses(with_scriptsig(b"\x51\x63\x68\xff"))
    # Inside a conditional the same bytes may be unexecuted
    # and still verify, including in an OP_ELSE branch and
    # nested two levels deep.
    for opcode in named:
        for script_sig in (b"\x00\x63" + bytes([opcode])
                           + b"\x68",
                           b"\x51\x63\x51\x67" + bytes([opcode])
                           + b"\x68",
                           b"\x00\x63\x63" + bytes([opcode])
                           + b"\x68\x68"):
            ok, why = verdict(with_scriptsig(script_sig))
            assert ok, why
    # The same bytes inside a push payload are data, not
    # opcodes, and in the change output's scriptPubKey --
    # not executed at creation -- they still verify. The
    # highest assigned opcode, OP_NOP10, still verifies in
    # the open.
    ok, why = verdict(with_scriptsig(b"\x04\xba\xbb\xfe\xff"))
    assert ok, why
    ok, why = verdict(with_scriptsig(b"\xb9"))
    assert ok, why
    for change in (b"\xba", b"\xbb", b"\xff",
                   b"\x51\x63\x68\xba"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_guaranteed_underflow_rejects():
    # Round 53: a scriptSig starts on empty main and alt
    # stacks, so before the first conditional or
    # OP_CHECKMULTISIG form the greatest reachable main-stack
    # depth is decidable from the bytes alone. An opcode
    # needing more than that ceiling -- or OP_FROMALTSTACK
    # with an empty alt stack -- underflows necessarily.
    # Reproduced before the fix: OP_DROP alone, OP_1 OP_ADD,
    # OP_IF..OP_ENDIF on an empty stack, a push then
    # OP_FROMALTSTACK, five pushes then OP_2ROT, and two
    # pushes then OP_CHECKMULTISIG each verified as included
    # with an honest branch. After a conditional or a
    # CHECKMULTISIG form the depth is undecidable here, the
    # timelock peeks are charged no minimum (no-ops where
    # their check is not enabled), and an output script is
    # not executed at creation, so those shapes still verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "necessarily underflows the stack")

    push = b"\x51"  # OP_1
    named = {
        b"\x75": "OP_DROP",                    # empty stack
        b"\x76": "OP_DUP",
        b"\x63\x68": "OP_IF",
        b"\x64\x68": "OP_NOTIF",
        push + b"\x93": "OP_ADD",              # needs two
        push + b"\xac": "OP_CHECKSIG",
        push * 2 + b"\xa5": "OP_WITHIN",       # needs three
        push + b"\x79": "OP_PICK",             # index + element
        push * 5 + b"\x71": "OP_2ROT",         # needs six
        push * 3 + b"\x70": "OP_2OVER",        # needs four
        push * 2 + b"\xae": "OP_CHECKMULTISIG",  # dummy+counts
        push * 2 + b"\xaf": "OP_CHECKMULTISIGVERIFY",
        push + b"\x6c": "OP_FROMALTSTACK",     # alt empty
        push + b"\x6b\x6c\x6c": "OP_FROMALTSTACK",
        # Depth spent by earlier opcodes counts too.
        push * 2 + b"\x93\x93": "OP_ADD",
        push + b"\x75\x75": "OP_DROP",
        push * 2 + b"\x6b\x93": "OP_ADD",      # one moved away
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why \
            and "guaranteed stack underflow" in why, why
    embed_refuses(with_scriptsig(b"\x75"))
    embed_refuses(with_scriptsig(push + b"\x93"))
    # Exactly enough depth still verifies, including the
    # alt-stack round trip, OP_IFDUP's possible duplicate,
    # OP_DEPTH's push, and a three-element CHECKMULTISIG
    # form (dummy and both counts present, both counts
    # zero -- round 54 reads the known counts, so three
    # OP_1 no longer verifies: 1 signature and 1 key need
    # five elements).
    for script_sig in (push + b"\x75",
                       push * 2 + b"\x93",
                       push * 3 + b"\xa5",
                       push * 6 + b"\x71",
                       push + b"\x6b\x6c",
                       push + b"\x73\x93",
                       b"\x74\x75",
                       b"\x00\x00\x00\xae",
                       b"\x00\x00\x00\xaf"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # After an unknown conditional or a CHECKMULTISIG form
    # the depth is undecidable here and no underflow is
    # claimed; a timelock peek on a known zero CLTV
    # argument, and a disable-flagged CSV argument
    # (which checks nothing), pass rounds 63-64.
    # (OP_IFDUP on a known false top
    # was in this list until round 54 made the exact depth
    # decidable, and OP_1 OP_IF OP_DROP OP_ENDIF until
    # round 55 made the known branch decidable; both reject
    # in their rounds now.)
    for script_sig in (b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x21\x02" + _GENERATOR_X + b"\xac\x63\x75\x68",
                       b"\x00\x00\x00\xae\x75",
                       b"\x00\xb1",
                       b"\x05\x00\x00\x00\x80\x00\xb2"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x75\x93\x6c"))
    assert ok, why
    for change in (b"\x75", push + b"\x93", b"\x63\x68"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_known_stack_values_reject():
    # Round 54: before the first conditional the stack
    # contents are decidable too -- a scriptSig starts empty
    # and pushes everything on it -- so failures that follow
    # from the known values alone reject whatever output is
    # spent: OP_VERIFY on a known false top, the VERIFY
    # comparisons on known unequal operands, OP_PICK /
    # OP_ROLL with a known index negative or past the
    # elements below it, a numeric opcode on a known
    # operand over the 4-byte script-number limit,
    # OP_IFDUP on a known false top leaving the exact depth
    # short, and OP_CHECKMULTISIG whose known counts are
    # out of range or need more elements than are there.
    # Reproduced before the fix: OP_0 OP_VERIFY, OP_1 OP_2
    # OP_EQUALVERIFY, OP_1 OP_5 OP_PICK, a 5-byte push then
    # OP_1ADD, OP_1 OP_1 OP_SUB OP_VERIFY, OP_0 OP_IFDUP
    # OP_ADD, and dummy / 0 signatures / 2 keys then
    # OP_CHECKMULTISIG each verified as included with an
    # honest branch. Hash and signature results stay unknown
    # placeholders, the timelock peeks stay uncharged
    # (era-dependent), tracking stops at a CHECKMULTISIG
    # form (round 55 carries it through known conditionals,
    # round 56 through a known-count form), and an output
    # script is not executed at creation, so those shapes
    # still verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "fails on its known stack values")

    named = {
        b"\x00\x69": "OP_VERIFY",              # known false
        b"\x01\x80\x69": "OP_VERIFY",          # negative zero
        b"\x51\x51\x94\x69": "OP_VERIFY",      # 1 - 1 computed
        b"\x51\x52\x88": "OP_EQUALVERIFY",
        b"\x51\x52\x9d": "OP_NUMEQUALVERIFY",
        b"\x51\x55\x79": "OP_PICK",            # index past depth
        b"\x51\x4f\x7a": "OP_ROLL",            # negative index
        b"\x05\x01\x02\x03\x04\x05\x8b": "OP_1ADD",  # 5-byte num
        # A 5-byte overflow result may sit on the stack, but
        # no numeric opcode may consume it again.
        b"\x04\xff\xff\xff\x7f\x51\x93\x8b": "OP_1ADD",
        b"\x00\x73\x93": "OP_ADD",             # IFDUP false top
        b"\x00\x00\x52\xae": "OP_CHECKMULTISIG",  # keys missing
        b"\x51\x51\x52\x51\xae": "OP_CHECKMULTISIG",  # no dummy
        b"\x00\x00\x01\x15\xae": "OP_CHECKMULTISIG",  # 21 keys
        b"\x00\x00\x4f\xae": "OP_CHECKMULTISIG",      # -1 keys
        # 2 signatures against 1 key.
        b"\x00\x51\x51\x52\x51\x51\xae": "OP_CHECKMULTISIG",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why, why
    embed_refuses(with_scriptsig(b"\x00\x69"))
    embed_refuses(with_scriptsig(b"\x00\x00\x52\xae"))
    # Known values that pass still verify, including a
    # computed true top, an in-range pick, a 4-byte numeric
    # operand, a 5-byte overflow result left unconsumed, and
    # a well-formed 1-of-1 CHECKMULTISIG form.
    for script_sig in (b"\x51\x69",
                       b"\x52\x51\x94\x69",
                       b"\x51\x51\x88",
                       b"\x51\x00\x79\x69",
                       b"\x04\x01\x02\x03\x04\x8b",
                       b"\x04\xff\xff\xff\x7f\x51\x93",
                       b"\x51\x73\x93",
                       b"\x00\x00\x00\xae",
                       b"\x00\x00\x51\x52\x51\xae"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # Unknown results, era-dependent peeks and shapes past
    # the decidable prefix still verify: a known digest
    # (nonzero) under OP_VERIFY, a 5-byte timelock peek
    # operand naming zero (the 6-byte form rejects since
    # round 63, a nonzero one past nLockTime since 64),
    # and known-false shapes inside an unknown
    # branch or after a CHECKMULTISIG form with an unknown
    # count. (OP_1 OP_IF OP_0 OP_VERIFY OP_ENDIF was in
    # this list until round 55 made the known branch
    # decidable, dummy / 0 / 0 OP_CHECKMULTISIG OP_0
    # OP_VERIFY until round 56 carried the known contents
    # through a known-count form, and the unknown-branch /
    # unknown-count shapes here read a hash result until
    # round 57 made digests of known elements known, and
    # the signature-result forms here used a malformed
    # one-byte key until round 58 made that result a
    # known false; they now sign against a well-formed
    # key, and since round 61 with a possible signature
    # -- strict-DER r = s = 1 -- which stays
    # undecidable.)
    for script_sig in (b"\x51\xa8\x69",
                       b"\x05\x00\x00\x00\x00\x00\xb1",
                       b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x21\x02" + _GENERATOR_X + b"\xac\x63\x00\x69\x68",
                       b"\x00\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x21\x02" + _GENERATOR_X + b"\xac\xae\x00\x69"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x02\x00\x69"))
    assert ok, why
    for change in (b"\x00\x69", b"\x51\x52\x88",
                   b"\x00\x00\x52\xae"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_known_conditional_branch_rejects():
    # Round 55: a conditional whose top element is known
    # has a decidable branch, so the execution state of
    # each level is tracked the way the interpreter tracks
    # it -- a level opened inside an unexecuted branch is
    # unexecuted and pops nothing, OP_ELSE toggles its
    # level, OP_ENDIF closes it, a level is unknown only
    # when the element it tests is unknown. Inside a
    # branch that necessarily executes, the executed-
    # failure and undefined opcodes and the known-value
    # failures reject as at depth zero, and the exact
    # known depth prices underflow there. Reproduced
    # before the fix: OP_1 OP_IF OP_RETURN OP_ENDIF, OP_0
    # OP_IF OP_1 OP_ELSE OP_RETURN OP_ENDIF, OP_0 OP_NOTIF
    # OP_RETURN OP_ENDIF, OP_1 OP_IF OP_0 OP_VERIFY
    # OP_ENDIF, OP_1 OP_IF OP_DROP OP_ENDIF, and OP_1 OP_IF
    # OP_1 OP_IF 0xBA OP_ENDIF OP_ENDIF each verified as
    # included with an honest branch. A necessarily
    # unexecuted or unknown branch claims nothing, and an
    # output script is not executed at creation, so those
    # shapes still verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "fails in a known conditional branch")

    named = {
        b"\x51\x63\x6a\x68": "OP_RETURN",          # taken branch
        b"\x00\x63\x51\x67\x6a\x68": "OP_RETURN",  # ELSE taken
        b"\x00\x64\x6a\x68": "OP_RETURN",          # OP_NOTIF
        b"\x51\x63\x00\x69\x68": "OP_VERIFY",      # known false
        b"\x51\x63\x75\x68": "OP_DROP",            # OP_IF spent it
        b"\x51\x63\x6c\x68": "OP_FROMALTSTACK",    # alt empty
        # Undefined opcode in a nested taken branch.
        b"\x51\x63\x51\x63\xba\x68\x68": "OP_CHECKSIGADD",
        # Known contents survive the conditional: the ELSE
        # value 3 is not the 2 the OP_EQUALVERIFY claims.
        b"\x00\x63\x52\x67\x53\x68\x52\x88": "OP_EQUALVERIFY",
        # Bad CHECKMULTISIG counts inside a taken branch.
        b"\x51\x63\x00\x00\x52\xae\x68": "OP_CHECKMULTISIG",
        # A repeated OP_ELSE toggles the level back to
        # executed, so the second OP_RETURN runs.
        b"\x51\x63\x51\x67\x6a\x67\x6a\x68": "OP_RETURN",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why, why
    embed_refuses(with_scriptsig(b"\x51\x63\x6a\x68"))
    embed_refuses(with_scriptsig(b"\x51\x63\x75\x68"))
    # Necessarily unexecuted and unknown branches still
    # verify, including a nested conditional opened inside
    # an unexecuted branch (it pops nothing, and its
    # OP_ELSE cannot revive it past the outer level), the
    # ELSE value that does match, and a drop with an
    # element below the tested one.
    for script_sig in (b"\x00\x63\x6a\x67\x51\x68",
                       b"\x51\x63\x51\x67\x6a\x68",
                       b"\x00\x63\x63\x67\x6a\x68\x68",
                       b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x21\x02" + _GENERATOR_X + b"\xac\x63\x6a\x68",
                       b"\x00\x63\x52\x67\x53\x68\x53\x88",
                       b"\x52\x51\x63\x75\x68"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x04\x51\x63\x6a\x68"))
    assert ok, why
    for change in (b"\x51\x63\x6a\x68", b"\x51\x63\x75\x68"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_known_multisig_continuation_rejects():
    # Round 56: a CHECKMULTISIG form whose counts are both
    # known no longer ends the known-contents tracking --
    # it pops exactly keys + signatures + 3 elements, the
    # contents below survive, and the result is a known
    # true when no signatures are required (the matching
    # loop never runs) and an unknown placeholder
    # otherwise; the VERIFY form pops the same count and
    # pushes nothing. Reproduced before the fix: dummy /
    # 0 / 0 OP_CHECKMULTISIG OP_DROP OP_0 OP_VERIFY, the
    # same with OP_DROP OP_DROP, a known false below the
    # form then OP_DROP OP_VERIFY, dummy / 0 / 0
    # OP_CHECKMULTISIG OP_IF OP_RETURN OP_ENDIF, a 1-of-1
    # form then OP_DROP OP_0 OP_VERIFY, a known false
    # below a 1-of-1 OP_CHECKMULTISIGVERIFY then
    # OP_VERIFY, and dummy / 0 / 0 OP_CHECKMULTISIGVERIFY
    # OP_0 OP_VERIFY each verified as included with an
    # honest branch. An unknown count still ends
    # decidability, and an output script is not executed
    # at creation, so those shapes still verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_026

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "fails after a known-count CHECKMULTISIG form")

    named = {
        # 0-of-0 pushes a known true; dropping it leaves
        # the known false for OP_VERIFY.
        b"\x00\x00\x00\xae\x75\x00\x69": "OP_VERIFY",
        # Exact depth after the form: one drop empties it.
        b"\x00\x00\x00\xae\x75\x75": "OP_DROP",
        # Contents below the form survive it.
        b"\x00\x00\x00\x00\xae\x75\x69": "OP_VERIFY",
        # The known true makes the branch decidable.
        b"\x00\x00\x00\xae\x63\x6a\x68": "OP_RETURN",
        # 1-of-1: unknown result, exact pop count (the
        # key is well-formed; a malformed one is a known
        # false since round 58).
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51\x21\x02"
        + _GENERATOR_X + b"\x51\xae\x75\x00\x69":
            "OP_VERIFY",
        # VERIFY form: if the check passes, the known
        # false below is what OP_VERIFY meets.
        b"\x00\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51\x21\x02"
        + _GENERATOR_X + b"\x51\xaf\x69": "OP_VERIFY",
        b"\x00\x00\x00\xaf\x00\x69": "OP_VERIFY",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why, why
    embed_refuses(with_scriptsig(b"\x00\x00\x00\xae\x75\x75"))
    embed_refuses(with_scriptsig(b"\x00\x00\x00\xae\x63\x6a\x68"))
    # Shapes that still verify: the known true consumed
    # exactly, the 1-of-1 result testing an unknown
    # branch, and an unknown key count (signature result)
    # ending decidability before a known-false shape.
    for script_sig in (b"\x00\x00\x00\xae\x75",
                       b"\x00\x00\x00\xae\x69",
                       b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51\x21\x02" + _GENERATOR_X + b"\x51\xae\x63\x6a\x68",
                       b"\x00\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x21\x02" + _GENERATOR_X + b"\xac\xae\x00\x69"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x06\x00\x00\x00\xae\x75\x75"))
    assert ok, why
    for change in (b"\x00\x00\x00\xae\x75\x75",
                   b"\x00\x00\x00\xae\x63\x6a\x68"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_known_hash_digest_rejects():
    # Round 57: a hash opcode on a known element leaves a
    # known digest -- the verifier runs OP_RIPEMD160,
    # OP_SHA1, OP_SHA256, OP_HASH160 and OP_HASH256 itself
    # (RIPEMD-160 in pure Python, so the verdict does not
    # depend on the platform crypto library offering it).
    # Every digest is 20 or 32 bytes, past the 4-byte
    # script-number limit, so a numeric opcode or a
    # multisig count reading one fails necessarily, and a
    # branch testing one is decidable. Reproduced before
    # the fix: OP_1 OP_SHA256 OP_1ADD (likewise OP_SHA1,
    # OP_RIPEMD160, OP_HASH160, OP_HASH256), dummy / 0 /
    # OP_1 OP_HASH256 OP_CHECKMULTISIG OP_0 OP_VERIFY,
    # OP_1 OP_SHA256 OP_IF OP_RETURN OP_ENDIF, OP_1
    # OP_SHA256 OP_SIZE <31> OP_EQUALVERIFY, and OP_1
    # OP_SHA256 <32 zero bytes> OP_EQUALVERIFY each
    # verified as included with an honest branch. A hash
    # of an unknown element stays a placeholder, and an
    # output script is not executed at creation, so those
    # shapes still verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_027

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "fails on a known hash digest")

    # Pinned digests of the one-byte element 0x01.
    sha256_of_1 = bytes.fromhex(
        "4bf5122f344554c53bde2ebb8cd2b7e3d"
        "1600ad631c385a5d7cce23c7785459a")
    ripemd160_of_1 = bytes.fromhex(
        "f291ba5015df348c80853fa5bb0f7946f5c9e1b3")
    hash160_of_1 = bytes.fromhex(
        "c51b66bced5e4491001bd702669770dccf440982")
    named = {
        # A 20- or 32-byte digest is past the 4-byte
        # script-number limit for OP_1ADD.
        b"\x51\xa8\x8b": "OP_1ADD",   # OP_SHA256
        b"\x51\xa7\x8b": "OP_1ADD",   # OP_SHA1
        b"\x51\xa6\x8b": "OP_1ADD",   # OP_RIPEMD160
        b"\x51\xa9\x8b": "OP_1ADD",   # OP_HASH160
        b"\x51\xaa\x8b": "OP_1ADD",   # OP_HASH256
        # A digest as the multisig key count.
        b"\x00\x00\x51\xaa\xae\x00\x69": "OP_CHECKMULTISIG",
        # The known nonzero digest makes the branch
        # decidable.
        b"\x51\xa8\x63\x6a\x68": "OP_RETURN",
        # OP_SIZE of a SHA-256 digest is 32, not 31.
        b"\x51\xa8\x82\x01\x1f\x88": "OP_EQUALVERIFY",
        # The digest is not 32 zero bytes.
        b"\x51\xa8\x20" + bytes(32) + b"\x88":
            "OP_EQUALVERIFY",
        # Nor is the RIPEMD-160 digest 20 zero bytes.
        b"\x51\xa6\x14" + bytes(20) + b"\x88":
            "OP_EQUALVERIFY",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why, why
    embed_refuses(with_scriptsig(b"\x51\xa8\x8b"))
    embed_refuses(with_scriptsig(b"\x51\xa8\x63\x6a\x68"))
    # Shapes that still verify: the exact pinned digests
    # under OP_EQUALVERIFY, OP_SIZE reading 32, the
    # nonzero digest under OP_VERIFY, and a hash of an
    # unknown (signature) result feeding OP_1ADD.
    for script_sig in (
            b"\x51\xa8\x20" + sha256_of_1 + b"\x88",
            b"\x51\xa6\x14" + ripemd160_of_1 + b"\x88",
            b"\x51\xa9\x14" + hash160_of_1 + b"\x88",
            b"\x51\xa8\x82\x01\x20\x88",
            b"\x51\xa8\x69",
            b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x21\x02" + _GENERATOR_X + b"\xac\xa8\x8b"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x51\xa8\x8b"))
    assert ok, why
    for change in (b"\x51\xa8\x8b", b"\x51\xa8\x63\x6a\x68"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_known_false_signature_check_rejects():
    # Round 58: a signature check that cannot pass leaves
    # a known false, not an unknown placeholder. An empty
    # signature never verifies, and neither does any
    # signature against a public key that is neither a
    # 33-byte compressed form (0x02/0x03) nor a 65-byte
    # uncompressed/hybrid form (0x04/0x06/0x07); eras
    # whose encoding flags refuse such a key fail the
    # script there instead, which only strengthens the
    # rejection. A known-count multisig form is likewise
    # a known false when a required signature is empty
    # or fewer keys could possibly match than signatures
    # are required. Reproduced before the fix: an empty
    # signature under OP_CHECKSIGVERIFY, the same under
    # OP_CHECKSIG OP_VERIFY, OP_1 OP_1 OP_CHECKSIG
    # OP_VERIFY, and 1-of-1 multisig forms with an empty
    # signature or a malformed key under OP_VERIFY each
    # verified as included with an honest branch. A
    # non-empty signature against a well-formed key stays
    # undecidable here, and an output script is not
    # executed at creation, so those shapes still verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_028
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    hybrid = (b"\x41\x06" + _GENERATOR_X + _GENERATOR_Y
              )  # 65-byte hybrid form, on-curve
    bad_key = b"\x21\x05" + bytes(32)   # 33 bytes, bad header

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "carries a signature check that cannot pass")

    named = {
        # Empty signature, well-formed key.
        b"\x00" + key + b"\xad": "OP_CHECKSIGVERIFY",
        b"\x00" + key + b"\xac\x69": "OP_VERIFY",
        # Empty signature, hybrid key: still cannot pass.
        b"\x00" + hybrid + b"\xad": "OP_CHECKSIGVERIFY",
        # Malformed keys: one byte, and a bad header.
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51\xac\x69": "OP_VERIFY",
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + bad_key + b"\xad": "OP_CHECKSIGVERIFY",
        # The known false makes the ELSE branch decidable.
        b"\x00" + key + b"\xac\x63\x51\x67\x6a\x68":
            "OP_RETURN",
        # 1-of-1 multisig, empty required signature.
        b"\x00\x00\x51" + key + b"\x51\xae\x69": "OP_VERIFY",
        b"\x00\x00\x51" + key + b"\x51\xaf":
            "OP_CHECKMULTISIGVERIFY",
        # 1-of-1 multisig, malformed key.
        b"\x00\x00\x51\x51\x51\xaf":
            "OP_CHECKMULTISIGVERIFY",
        # 2-of-2, one required signature empty.
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x00\x52" + key + key + b"\x52\xae\x69":
            "OP_VERIFY",
        # 2 required, only one key could possibly match.
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51\x52" + key + b"\x51\x52\xaf":
            "OP_CHECKMULTISIGVERIFY",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why, why
    embed_refuses(with_scriptsig(b"\x00" + key + b"\xad"))
    embed_refuses(with_scriptsig(
        b"\x00\x00\x51" + key + b"\x51\xaf"))
    # Shapes that still verify: a possible signature
    # (strict-DER r = s = 1 since round 61) against a
    # well-formed or hybrid key (undecidable without
    # the spent output), the known false negated,
    # and a 1-of-2 form where one key could still match.
    for script_sig in (
b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + key + b"\xad",
            b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + hybrid + b"\xac\x69",
            b"\x00" + key + b"\xac\x91\x69",
            b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + b"\x51" + key + b"\x52\xaf"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x00\x51\xad"))
    assert ok, why
    for change in (b"\x00" + key + b"\xad",
                   b"\x51\x51\xac\x69"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_off_curve_key_check_rejects():
    # Round 59: a well-formed key encoding that names no
    # point on the curve leaves a known false, not an
    # unknown placeholder. A compressed x at or past the
    # field prime, or with x^3 + 7 a quadratic
    # non-residue modulo the prime (x = 0: 7 has no
    # square root there), and an uncompressed/hybrid
    # pair with a coordinate at or past the prime or
    # y^2 != x^3 + 7, can never verify any signature, in
    # any era. Reproduced before the fix: OP_1 against a
    # compressed x = 0 key under OP_CHECKSIGVERIFY, and
    # a 1-of-1 multisig form with that key under
    # OP_VERIFY, each verified as included with an
    # honest branch. A key naming a real point stays
    # undecidable here, and an output script is not
    # executed at creation, so those shapes still verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_028
    prime = (2 ** 256 - 2 ** 32 - 977).to_bytes(32, "big")
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    uncompressed = (b"\x41\x04" + _GENERATOR_X
                    + _GENERATOR_Y)
    hybrid = (b"\x41\x06" + _GENERATOR_X + _GENERATOR_Y)
    off_curve = b"\x21\x02" + bytes(32)      # x = 0: no point
    past_prime = b"\x21\x02" + prime         # x = p: no point
    zero_pair = b"\x41\x04" + bytes(64)      # y^2 != x^3 + 7
    y_past_prime = (b"\x41\x04" + _GENERATOR_X + prime)

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "carries a check against an off-curve key")

    named = {
        # Compressed keys naming no point.
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + off_curve + b"\xad": "OP_CHECKSIGVERIFY",
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + off_curve + b"\xac\x69": "OP_VERIFY",
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + past_prime + b"\xad": "OP_CHECKSIGVERIFY",
        # Uncompressed keys naming no point.
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + zero_pair + b"\xad": "OP_CHECKSIGVERIFY",
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + y_past_prime + b"\xac\x69": "OP_VERIFY",
        # The known false makes the ELSE branch decidable.
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + off_curve + b"\xac\x63\x51\x67\x6a\x68":
            "OP_RETURN",
        # 1-of-1 multisig, off-curve key.
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + off_curve + b"\x51\xae\x69":
            "OP_VERIFY",
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + off_curve + b"\x51\xaf":
            "OP_CHECKMULTISIGVERIFY",
        # 2 required, only one key names a point.
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51\x52" + key + off_curve + b"\x52\xaf":
            "OP_CHECKMULTISIGVERIFY",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why, why
    embed_refuses(with_scriptsig(b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + off_curve + b"\xad"))
    embed_refuses(with_scriptsig(
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + off_curve + b"\x51\xaf"))
    # Shapes that still verify: a possible signature
    # (strict-DER r = s = 1 since round 61) against a
    # key naming a real point, compressed,
    # uncompressed or hybrid (undecidable without the
    # spent output), the known false negated, and a
    # 1-of-2 form where one key could still match.
    for script_sig in (
b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + key + b"\xad",
            b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + uncompressed + b"\xac\x69",
            b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + hybrid + b"\xac\x69",
            b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + off_curve + b"\xac\x91\x69",
            b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + off_curve + key + b"\x52\xaf"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x51\x51\xad"))
    assert ok, why
    for change in (b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + off_curve + b"\xad",
                   b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + off_curve + b"\x51\xaf"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_parity_mismatched_hybrid_key_rejects():
    # Round 60: a hybrid key whose header parity
    # disagrees with its own y coordinate leaves a
    # known false, not an unknown placeholder. The
    # 0x06 header promises an even y and 0x07 an odd
    # one, redundantly, since y is written out in
    # full; point parsing refuses the inconsistent
    # encoding, so no signature verifies against it
    # in any era (strict-encoding eras refuse the
    # hybrid shape outright instead). Reproduced
    # before the fix: OP_1 against a 0x07 header over
    # the generator's even y under OP_CHECKSIGVERIFY,
    # and a 1-of-1 multisig form with that key under
    # OP_VERIFY, each verified as included with an
    # honest branch. A hybrid key whose parity agrees
    # stays undecidable here, and an output script is
    # not executed at creation, so those shapes still
    # verify.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_028
    prime = 2 ** 256 - 2 ** 32 - 977
    negated_y = (prime - int.from_bytes(
        _GENERATOR_Y, "big")).to_bytes(32, "big")
    assert _GENERATOR_Y[-1] % 2 == 0
    assert negated_y[-1] % 2 == 1
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    hybrid_even = (b"\x41\x06" + _GENERATOR_X
                   + _GENERATOR_Y)
    hybrid_odd = b"\x41\x07" + _GENERATOR_X + negated_y
    # Headers promising the opposite parity of the y
    # written out in full: no such key parses.
    mismatch_even = (b"\x41\x07" + _GENERATOR_X
                     + _GENERATOR_Y)
    mismatch_odd = b"\x41\x06" + _GENERATOR_X + negated_y

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "carries a check against a parity-mismatched "
            "hybrid key")

    named = {
        # Both mismatch directions.
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + mismatch_even + b"\xad":
            "OP_CHECKSIGVERIFY",
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + mismatch_odd + b"\xac\x69": "OP_VERIFY",
        # The known false makes the ELSE branch decidable.
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + mismatch_even + b"\xac\x63\x51\x67\x6a\x68":
            "OP_RETURN",
        # 1-of-1 multisig, parity-mismatched key.
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + mismatch_even + b"\x51\xae\x69":
            "OP_VERIFY",
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + mismatch_odd + b"\x51\xaf":
            "OP_CHECKMULTISIGVERIFY",
        # 2 required, only one key could match.
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51\x52" + key + mismatch_even + b"\x52\xaf":
            "OP_CHECKMULTISIGVERIFY",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why, why
    embed_refuses(
        with_scriptsig(b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + mismatch_even + b"\xad"))
    embed_refuses(with_scriptsig(
        b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + mismatch_odd + b"\x51\xaf"))
    # Shapes that still verify: a possible signature
    # (strict-DER r = s = 1 since round 61) against a
    # hybrid key whose parity agrees, even
    # or odd (undecidable without the spent output),
    # the known false negated, and a 1-of-2 form where
    # one key could still match.
    for script_sig in (
            b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + hybrid_even + b"\xad",
            b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + hybrid_odd + b"\xac\x69",
            b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + mismatch_even + b"\xac\x91\x69",
            b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + mismatch_even + key + b"\x52\xaf"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x51\x51\xad"))
    assert ok, why
    for change in (b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + mismatch_even + b"\xad",
                   b"\x00" + b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01" + b"\x51" + mismatch_odd + b"\x51\xaf"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_impossible_signature_rejects():
    # Round 61: a signature that cannot verify from
    # its own bytes leaves a known false, not an
    # unknown placeholder. The last byte is the
    # sighash flag, so the DER form before it must
    # carry two integers, r and s, each at least one
    # nonzero byte: a known signature shorter than 9
    # bytes either does not parse under any era's
    # parser or names a zero scalar. A strict-DER
    # signature -- the encoding every era parses
    # identically -- whose r or s is zero or at or
    # past the curve order fails ECDSA verification
    # itself, which requires both scalars in
    # [1, n - 1]. A non-strict encoding stays
    # undecidable (the lax parser and pre-strict eras
    # accept some), and so does a high s (eras
    # without the low-s rule verify it). Reproduced
    # before the fix: OP_1 as the signature against a
    # well-formed key under OP_CHECKSIGVERIFY, a
    # strict-DER r = 0 signature against the same
    # key, and a 1-of-1 multisig form requiring the
    # OP_1 signature each verified as included with
    # an honest branch. An output script is not
    # executed at creation, so those shapes still
    # verify there.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_028
    order = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6"
                "AF48A03BBFD25E8CD0364141", 16)
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve

    def der_push(r_bytes, s_bytes):
        # Strict-DER signature plus sighash flag, pushed.
        sig = (b"\x30" + bytes([len(r_bytes) + len(s_bytes) + 4])
               + b"\x02" + bytes([len(r_bytes)]) + r_bytes
               + b"\x02" + bytes([len(s_bytes)]) + s_bytes
               + b"\x01")
        return bytes([len(sig)]) + sig

    possible = der_push(b"\x01", b"\x01")       # r = s = 1
    r_zero = der_push(b"\x00", b"\x01")
    s_zero = der_push(b"\x01", b"\x00")
    # r / s at the curve order, sign-padded to 33 bytes.
    at_order = b"\x00" + order.to_bytes(32, "big")
    r_at_order = der_push(at_order, b"\x01")
    s_at_order = der_push(b"\x01", at_order)
    # High s, one below the order: verifies in eras
    # without the low-s rule, so still undecidable.
    high_s = der_push(
        b"\x01", b"\x00" + (order - 1).to_bytes(32, "big"))
    # Non-strict encodings the lax parser still reads
    # as r = 1 / r = 129: undecidable here.
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    negative_r = b"\x09\x30\x06\x02\x01\x81\x02\x01\x01\x01"

    def verdict(tx):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "carries a signature that cannot verify")

    named = {
        # Sighash flag only, and an 8-byte signature:
        # too short to carry two nonzero scalars.
        b"\x51" + key + b"\xad": "OP_CHECKSIGVERIFY",
        b"\x51" + key + b"\xac\x69": "OP_CHECKSIG",
        b"\x08\x30\x05\x02\x01\x01\x02\x01\x01"
        + key + b"\xad": "OP_CHECKSIGVERIFY",
        # Strict-DER scalars outside [1, n - 1].
        r_zero + key + b"\xad": "OP_CHECKSIGVERIFY",
        s_zero + key + b"\xac\x69": "OP_VERIFY",
        r_at_order + key + b"\xad": "OP_CHECKSIGVERIFY",
        s_at_order + key + b"\xad": "OP_CHECKSIGVERIFY",
        # The known false makes the ELSE branch decidable.
        b"\x51" + key + b"\xac\x63\x51\x67\x6a\x68":
            "OP_CHECKSIG",
        # 1-of-1 multisig requiring an impossible
        # signature, and 2-of-2 with one of two.
        b"\x00\x51\x51" + key + b"\x51\xae\x69":
            "OP_CHECKMULTISIG",
        b"\x00" + r_zero + b"\x51" + key + b"\x51\xaf":
            "OP_CHECKMULTISIGVERIFY",
        b"\x00" + possible + b"\x51\x52" + key + key
        + b"\x52\xaf": "OP_CHECKMULTISIGVERIFY",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why, why
    embed_refuses(with_scriptsig(b"\x51" + key + b"\xad"))
    embed_refuses(with_scriptsig(
        b"\x00\x51\x51" + key + b"\x51\xaf"))
    # Shapes that still verify: a possible signature,
    # a high s, the known false negated (strict-DER
    # r = 0), and a 1-of-2 form requiring the
    # possible signature. (Non-strict encodings were
    # in this list until round 65 read BIP 66 at
    # this height.)
    for script_sig in (
            possible + key + b"\xad",
            high_s + key + b"\xac\x69",
            r_zero + key + b"\xac\x91\x69",
            b"\x00" + possible + b"\x51" + key + key
            + b"\x52\xaf"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x51\x51\xad"))
    assert ok, why
    for change in (b"\x51" + key + b"\xad",
                   r_zero + key + b"\xad"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        ok, why = verdict(tx)
        assert ok, why


def test_anchor_scriptsig_nulldummy_dummy_rejects():
    # Round 62: the dummy element a CHECKMULTISIG
    # form pops must be the empty byte array where
    # the NULLDUMMY rule (BIP 147, deployed with
    # SegWit) is enforced; anything else fails
    # execution immediately, whatever the signatures
    # and keys do. An era rule, read the round-43
    # way from the verifier-pinned chain and the
    # claimed height, never a bundle assertion:
    # pinned mainnet at or after SegWit activation
    # (481,824) and pinned Signet at every height
    # (SegWit rules there from genesis). Before
    # activation, unpinned, an unknown dummy, and a
    # form whose counts are unknown (which element
    # is the dummy is then undecidable) stay
    # uninspected. Reproduced before the fix: OP_1
    # as the dummy of a 0-of-0 OP_CHECKMULTISIG form
    # verified as included at a modern
    # pinned-mainnet height and on pinned Signet.
    # An output script is not executed at creation,
    # so the shape still verifies there.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_029
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "carries a non-empty multisig dummy")

    named = {
        # 0-of-0 and 1-of-1 forms, OP_1 and data-push
        # dummies, both opcode forms.
        b"\x51\x00\x00\xae\x69": "OP_CHECKMULTISIG",
        b"\x51\x00\x00\xaf": "OP_CHECKMULTISIGVERIFY",
        b"\x01\xaa\x00\x00\xae\x69": "OP_CHECKMULTISIG",
        b"\x51" + possible + b"\x51" + key + b"\x51\xaf":
            "OP_CHECKMULTISIGVERIFY",
        # Inside a branch that necessarily executes.
        b"\x51\x63\x51\x00\x00\xae\x68\x69":
            "OP_CHECKMULTISIG",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why and "dummy" in why, why
    # Exactly at mainnet activation, and on pinned
    # Signet at a low height, the rule already binds.
    ok, why = verdict(with_scriptsig(b"\x51\x00\x00\xae\x69"),
                      at=481_824)
    assert not ok and "dummy" in why, why
    ok, why = verdict(with_scriptsig(b"\x51\x00\x00\xae\x69"),
                      at=100_026, chain_name="signet",
                      expected="signet")
    assert not ok and "dummy" in why, why
    embed_refuses(with_scriptsig(b"\x51\x00\x00\xae\x69"))
    # Shapes that still verify: the empty dummy,
    # before activation, unpinned (era unchecked),
    # an unknown dummy (a hash result), unknown
    # counts, and a necessarily unexecuted branch.
    ok, why = verdict(with_scriptsig(b"\x00\x00\x00\xae\x69"))
    assert ok, why
    ok, why = verdict(with_scriptsig(b"\x51\x00\x00\xae\x69"),
                      at=481_823)
    assert ok, why
    ok, why = verdict(with_scriptsig(b"\x51\x00\x00\xae\x69"),
                      expected=None)
    assert ok, why
    for script_sig in (
            # Unknown dummy / key count: a signature
            # check's result is a placeholder.
            possible + key + b"\xac\x00\x00\xae\x69",
            b"\x51\x00" + possible + key + b"\xac\xae\x69",
            b"\x00\x63\x51\x00\x00\xae\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # The same bytes inside a push payload are data, and in
    # the change output's scriptPubKey -- not executed at
    # creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x05\x51\x00\x00\xae\x69"))
    assert ok, why
    tx = build_op_return_anchor_transaction(
        root, prev, change_value=1000,
        change_script=b"\x51\x00\x00\xae\x69")
    ok, why = verdict(tx)
    assert ok, why


def test_anchor_scriptsig_timelock_argument_rejects():
    # Round 63: the timelock peeks read their argument
    # where enforced. OP_CHECKLOCKTIMEVERIFY (BIP 65)
    # and OP_CHECKSEQUENCEVERIFY (BIP 112) redefine
    # NOP2 / NOP3, so before activation they are
    # no-ops; where enforced, each fails execution on
    # an empty stack, on an argument longer than the
    # 5-byte script-number limit, or on a negative
    # argument. Era is read the round-43/62 way from
    # the verifier-pinned chain and the claimed
    # height, never a bundle assertion: pinned
    # mainnet at or after 388,381 (CLTV) / 419,328
    # (CSV), pinned Signet at every height an anchor
    # can sit at (both heights are 1 there). Before
    # activation, unpinned, and an unknown top
    # element stay uninspected. Reproduced before
    # the fix: OP_1NEGATE under either peek, either
    # peek on an empty stack, a 6-byte argument
    # under either, and a known 32-byte hash digest
    # under OP_CHECKLOCKTIMEVERIFY each verified as
    # included at a modern pinned-mainnet height.
    # An output script is not executed at creation,
    # so the shape still verifies there.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_029
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        varint = bytes([len(script_sig)])
        return tx[:41] + varint + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "carries a failing timelock argument")

    named = {
        # Negative, empty-stack and over-long arguments
        # under both peeks.
        b"\x4f\xb1\x51": "OP_CHECKLOCKTIMEVERIFY",
        b"\x4f\xb2\x51": "OP_CHECKSEQUENCEVERIFY",
        b"\xb1\x51": "OP_CHECKLOCKTIMEVERIFY",
        b"\xb2\x51": "OP_CHECKSEQUENCEVERIFY",
        b"\x06\x01\x00\x00\x00\x00\x00\xb1\x51":
            "OP_CHECKLOCKTIMEVERIFY",
        b"\x06\x01\x00\x00\x00\x00\x00\xb2\x51":
            "OP_CHECKSEQUENCEVERIFY",
        # A known hash digest is a known 32-byte argument.
        b"\x51\xa8\xb1\x51": "OP_CHECKLOCKTIMEVERIFY",
        # Computed negative, and inside a branch that
        # necessarily executes.
        b"\x51\x52\x94\xb2\x51": "OP_CHECKSEQUENCEVERIFY",
        b"\x51\x63\x4f\xb1\x68\x51": "OP_CHECKLOCKTIMEVERIFY",
    }
    for script_sig, name in named.items():
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and name in why, why
    # Exactly at each mainnet activation the rule
    # already binds, and on pinned Signet at a low
    # height; embed_anchor refuses to construct it.
    ok, why = verdict(with_scriptsig(b"\x4f\xb1\x51"),
                      at=388_381)
    assert not ok and "negative" in why, why
    ok, why = verdict(with_scriptsig(b"\x4f\xb2\x51"),
                      at=419_328)
    assert not ok and "negative" in why, why
    ok, why = verdict(with_scriptsig(b"\x4f\xb1\x51"),
                      at=100_026, chain_name="signet",
                      expected="signet")
    assert not ok and "negative" in why, why
    embed_refuses(with_scriptsig(b"\x4f\xb1\x51"))
    # Shapes that still verify: a zero (and negative-
    # zero) CLTV argument, a disable-flagged CSV
    # argument (round 64: checks nothing), a 5-byte
    # zero argument, before each
    # activation -- CSV still a no-op in the window
    # where CLTV already binds -- unpinned (era
    # unchecked), an unknown top element, and a
    # necessarily unexecuted branch.
    for script_sig in (
            b"\x00\xb1\x51",
            b"\x05\x00\x00\x00\x80\x00\xb2\x51",
            b"\x01\x80\xb1\x51",
            b"\x05\x00\x00\x00\x00\x00\xb1\x51",
            possible + key + b"\xac\xb1\x51",
            b"\x00\x63\x4f\xb1\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(b"\x4f\xb1\x51"),
                      at=388_380)
    assert ok, why
    ok, why = verdict(with_scriptsig(b"\x4f\xb2\x51"),
                      at=419_327)
    assert ok, why
    ok, why = verdict(with_scriptsig(b"\x4f\xb1\x51"),
                      expected=None)
    assert ok, why
    # The same bytes inside a push payload are data, and
    # in the change output's scriptPubKey -- not executed
    # at creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x4f\xb1\x51"))
    assert ok, why
    tx = build_op_return_anchor_transaction(
        root, prev, change_value=1000,
        change_script=b"\x4f\xb1\x51")
    ok, why = verdict(tx)
    assert ok, why


def test_anchor_scriptsig_timelock_comparison_rejects():
    # Round 64: the timelock peeks' comparisons are read
    # against transaction fields the bundle carries.
    # CLTV (BIP 65) fails on a lock-type mismatch with
    # nLockTime (height below 500,000,000, timestamp at
    # or above), an argument past nLockTime, or a final
    # input sequence -- the last whatever the argument
    # is, unknown top included. CSV (BIPs 68/112) checks
    # nothing under a disable-flagged argument
    # (1 << 31); otherwise it fails on a version below
    # 2, a disable-flagged sequence, a relative-type
    # mismatch, or a masked argument (type flag plus
    # low 16 bits) past the masked sequence. Era gating
    # is round 63's. Reproduced before the fix: each
    # rejecting form below verified as included at a
    # modern pinned-mainnet height. BIP 68 satisfaction
    # against the spent output's confirmation remains
    # unread -- that context is not in the bundle.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_029
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def push_num(value):
        if value == 0:
            return b"\x00"
        encoded = value.to_bytes(
            (value.bit_length() + 8) // 8, "little")
        if encoded[-1] & 0x80:
            encoded += b"\x00"
        return bytes([len(encoded)]) + encoded

    def with_scriptsig(script_sig, sequence=0xFFFFFFFD,
                       locktime=0, version=2,
                       change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change,
            sequence=sequence, locktime=locktime)
        tx = version.to_bytes(4, "little") + tx[4:]
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "carries a failing timelock comparison")

    rejecting = [
        # CLTV: argument past nLockTime, both type
        # mismatches, final sequence (known and unknown
        # argument alike).
        (with_scriptsig(b"\x51\xb1\x51"),
         "past the transaction nLockTime"),
        (with_scriptsig(push_num(500_000_000) + b"\xb1\x51",
                        locktime=900_028),
         "lock type"),
        (with_scriptsig(b"\x51\xb1\x51",
                        locktime=1_600_000_000),
         "lock type"),
        (with_scriptsig(b"\x00\xb1\x51",
                        sequence=0xFFFFFFFF),
         "sequence is final"),
        (with_scriptsig(possible + key + b"\xac\xb1\x51",
                        sequence=0xFFFFFFFF),
         "sequence is final"),
        # CSV: disable-flagged sequence (the builder
        # default), version 1, masked argument past the
        # sequence, both relative-type mismatches, and
        # inside a branch that necessarily executes.
        (with_scriptsig(b"\x00\xb2\x51"), "disable flag"),
        (with_scriptsig(b"\x55\xb2\x51", sequence=5,
                        version=1),
         "version-1"),
        (with_scriptsig(b"\x55\xb2\x51", sequence=3),
         "past the input sequence"),
        (with_scriptsig(push_num(1 << 22) + b"\xb2\x51",
                        sequence=5),
         "OP_CHECKSEQUENCEVERIFY"),
        (with_scriptsig(b"\x55\xb2\x51",
                        sequence=(1 << 22) | 5),
         "relative lock type"),
        (with_scriptsig(b"\x51\x63\x55\xb2\x68\x51",
                        sequence=3),
         "past the input sequence"),
    ]
    for tx, fragment in rejecting:
        ok, why = verdict(tx)
        assert not ok and "scriptSig" in why \
            and fragment in why, why
    # On pinned Signet at a low height the comparison
    # already binds; embed_anchor refuses to build it.
    ok, why = verdict(with_scriptsig(b"\x00\xb2\x51"),
                      at=100_026, chain_name="signet",
                      expected="signet")
    assert not ok and "disable flag" in why, why
    embed_refuses(with_scriptsig(b"\x51\xb1\x51"))
    # Shapes that still verify: argument equal to
    # nLockTime in both lock types; CSV at the masked
    # sequence, unused bits on either side ignored, a
    # time-type pair; a disable-flagged CSV argument in
    # a version-1 transaction on a final sequence
    # (checks nothing); an unknown CSV argument, which
    # might carry the disable flag; before each
    # activation; unpinned; a necessarily unexecuted
    # branch.
    for tx in (
            with_scriptsig(b"\x51\xb1\x51", locktime=1),
            with_scriptsig(push_num(1_600_000_000)
                           + b"\xb1\x51",
                           locktime=1_600_000_000),
            with_scriptsig(b"\x55\xb2\x51", sequence=5),
            with_scriptsig(b"\x55\xb2\x51",
                           sequence=(1 << 30) | 5),
            with_scriptsig(push_num((1 << 23) | 5)
                           + b"\xb2\x51", sequence=5),
            with_scriptsig(push_num((1 << 22) | 5)
                           + b"\xb2\x51",
                           sequence=(1 << 22) | 5),
            with_scriptsig(push_num(1 << 31) + b"\xb2\x51",
                           sequence=0xFFFFFFFF, version=1),
            with_scriptsig(possible + key + b"\xac\xb2\x51",
                           version=1),
            with_scriptsig(b"\x00\x63\x51\xb1\x68\x51")):
        ok, why = verdict(tx)
        assert ok, why
    ok, why = verdict(with_scriptsig(b"\x51\xb1\x51"),
                      at=388_380)
    assert ok, why
    ok, why = verdict(with_scriptsig(b"\x00\xb2\x51"),
                      at=419_327)
    assert ok, why
    ok, why = verdict(with_scriptsig(b"\x51\xb1\x51"),
                      expected=None)
    assert ok, why
    # The same bytes inside a push payload are data, and
    # in the change output's scriptPubKey -- not executed
    # at creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x51\xb1\x51"))
    assert ok, why
    tx = build_op_return_anchor_transaction(
        root, prev, change_value=1000,
        change_script=b"\x51\xb1\x51")
    ok, why = verdict(tx)
    assert ok, why


def test_anchor_scriptsig_strict_der_signature_rejects():
    # Round 65: BIP 66 strict DER. Where it is enforced
    # (pinned mainnet at or after 363,725, pinned Signet
    # at every height an anchor can sit at), a known
    # non-empty signature that is not strict DER is a
    # script error, not round 61's recoverable known
    # false: OP_NOT cannot revive it. The empty
    # signature is exempt by design and stays a known
    # false; a strict-DER r = 0 passes the encoding
    # check and stays a known false too. In a
    # known-count multisig form only the first required
    # signature is decidable: the matching loop reaches
    # a later slot only if the previous signature
    # matched a key, which the bundle cannot show, so a
    # non-DER signature there may never be
    # encoding-checked. Before activation or unpinned,
    # a non-strict encoding may still parse under the
    # lax parser and stays a placeholder (or round
    # 61's known false when too short). Reproduced
    # before the fix: the rejecting forms below each
    # verified as included at a modern pinned-mainnet
    # height.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction, restamp_block,
                             simulated_chain, tx_merkle_branch,
                             tx_merkle_root, verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_029
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    negative_r = b"\x09\x30\x06\x02\x01\x81\x02\x01\x01\x01"
    r_zero = b"\x09\x30\x06\x02\x01\x00\x02\x01\x01\x01"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig, change=b"\x51"):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=change)
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    def embed_refuses(tx):
        try:
            embed_anchor(
                simulated_chain(height - 26, 1_700_000_000, 40),
                height, root, tx_bytes=tx)
        except ValueError:
            return
        raise AssertionError(
            "embed_anchor built an anchor whose scriptSig "
            "carries a non-strict-DER signature")

    rejecting = [
        # Too short, recovered by OP_NOT: a known false
        # before BIP 66, a script error where enforced.
        b"\x51" + key + b"\xac\x91\x69\x51",
        # Non-strict encodings the lax parser reads.
        padded_r + key + b"\xad",
        negative_r + key + b"\xad",
        padded_r + key + b"\xac\x91\x69\x51",
        # Encoding is checked before the key is read.
        padded_r + b"\x51\xad",
        # First required signature of a multisig form.
        b"\x00" + padded_r + b"\x51" + key + b"\x51\xae\x51",
        b"\x00" + padded_r + b"\x51" + key + b"\x51\xaf",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + padded_r + key + b"\xad\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    ok, why = verdict(with_scriptsig(padded_r + key + b"\xad"),
                      at=100_026, chain_name="signet",
                      expected="signet")
    assert not ok and "strict DER" in why, why
    embed_refuses(with_scriptsig(padded_r + key + b"\xad"))
    # Shapes that still verify: a possible signature;
    # the empty signature and strict-DER r = 0 as known
    # falses negated; a non-DER signature in a later
    # multisig slot, which the matching loop may never
    # reach; a necessarily unexecuted branch.
    for script_sig in (
            possible + key + b"\xad",
            b"\x00" + key + b"\xac\x91\x69",
            r_zero + key + b"\xac\x91\x69",
            b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae\x51",
            b"\x00\x63" + padded_r + key + b"\xad\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    # Before activation and unpinned, the lax forms
    # stay placeholders and the short form a known
    # false.
    ok, why = verdict(with_scriptsig(padded_r + key + b"\xad"),
                      at=363_724)
    assert ok, why
    ok, why = verdict(
        with_scriptsig(b"\x51" + key + b"\xac\x91\x69\x51"),
        at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(padded_r + key + b"\xad"),
                      expected=None)
    assert ok, why
    # The same bytes inside a push payload are data, and
    # in the change output's scriptPubKey -- not executed
    # at creation -- they still verify.
    ok, why = verdict(with_scriptsig(b"\x03\x51\xac\x91"))
    assert ok, why
    tx = build_op_return_anchor_transaction(
        root, prev, change_value=1000,
        change_script=padded_r + key + b"\xad")
    ok, why = verdict(tx)
    assert ok, why


def test_anchor_scriptsig_sighash_single_bug_rejects():
    # Round 66: legacy SIGHASH_SINGLE (0x03, or 0x83
    # with ANYONECANPAY) on an input whose index has no
    # corresponding output signs the constant hash 1 --
    # the original error return, kept as consensus --
    # so a known strict-DER such signature against a
    # known real-point key decides exactly, true or
    # false, with no spent-output context. The check
    # opcode can only be executing in a legacy spend
    # (a witness scriptSig is empty, a P2SH scriptSig
    # is push-only), so the legacy sighash applies. A
    # known-count multisig form requiring such a
    # signature that matches no known key is a known
    # false. Any other flag, an input with a
    # corresponding output, a non-strict encoding and
    # an unknown signature or key stay placeholders.
    # Reproduced before the fix: the rejecting forms
    # below each verified as included with an honest
    # branch.
    from merkle_demo import (anchor_root, embed_anchor,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_029
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    # Strict DER r = s = 1: does not verify against
    # hash 1 for the generator key.
    false_single = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x03"
    false_single_acp = \
        b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x83"
    false_all = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    # Strict DER signature over hash 1 for private key
    # 1 (nonce 1: r = Gx, s = 1 + r), flag SIGHASH_SINGLE.
    true_single = b"\x47" + bytes.fromhex(
        "3044022079be667ef9dcbbac55a06295ce870b07029bfc"
        "db2dce28d959f2815b16f81798022079be667ef9dcbbac"
        "55a06295ce870b07029bfcdb2dce28d959f2815b16f81"
        "79903")

    def verdict(tx, at=height):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def tx_with(script_sigs, change=b"\x51", extra_output=False):
        raw = (2).to_bytes(4, "little") \
            + bytes([len(script_sigs)])
        for i, script_sig in enumerate(script_sigs):
            raw += bytes([i + 1]) * 32 \
                + (0).to_bytes(4, "little") \
                + bytes([len(script_sig)]) + script_sig \
                + (0xFFFFFFFD).to_bytes(4, "little")
        outputs = [(0, b"\x6a\x20" + root), (1000, change)]
        if extra_output:
            outputs.append((1000, b"\x51"))
        raw += bytes([len(outputs)])
        for value, script in outputs:
            raw += value.to_bytes(8, "little") \
                + bytes([len(script)]) + script
        return raw + (0).to_bytes(4, "little")

    def at_input_2(script_sig, **kwargs):
        return tx_with([b"\x51", b"\x51", script_sig], **kwargs)

    rejecting = [
        false_single + key + b"\xad",
        false_single_acp + key + b"\xad",
        false_single + key + b"\xac\x69",
        # A known true cannot be negated away either.
        true_single + key + b"\xac\x91\x69",
        # Required signature matching no known key.
        b"\x00" + false_single + b"\x51" + key + b"\x51\xaf",
        b"\x00" + false_single + b"\x51" + key
        + b"\x51\xae\x69",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + false_single + key + b"\xad\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(at_input_2(script_sig))
        assert not ok and "scriptSig" in why, why
    ok, why = verdict(at_input_2(false_single + key + b"\xad"))
    assert "SIGHASH_SINGLE" in why, why
    # embed_anchor refuses to build it.
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root,
            tx_bytes=at_input_2(false_single + key + b"\xad"))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose third "
            "input carries a SIGHASH_SINGLE signature "
            "that does not verify against hash 1")
    # Shapes that still verify: the known false
    # negated, the known true required, a matching
    # multisig signature, another sighash flag, an
    # unknown signature or key, a necessarily
    # unexecuted branch.
    for script_sig in (
            false_single + key + b"\xac\x91\x69",
            true_single + key + b"\xad",
            b"\x00" + true_single + b"\x51" + key + b"\x51\xaf",
            false_all + key + b"\xad",
            # An unknown signature / key: a placeholder
            # signature-check result in that slot.
            false_all + key + b"\xac" + key + b"\xad",
            false_single + false_all + key + b"\xac\xad",
            b"\x00\x63" + false_single + key + b"\xad\x68\x51"):
        ok, why = verdict(at_input_2(script_sig))
        assert ok, why
    # An input with a corresponding output signs a
    # real digest: index 1 of two outputs, and index 2
    # once a third output exists.
    ok, why = verdict(tx_with(
        [b"\x51", false_single + key + b"\xad"]))
    assert ok, why
    ok, why = verdict(at_input_2(false_single + key + b"\xad",
                                 extra_output=True))
    assert ok, why
    # A non-strict encoding stays a placeholder where
    # BIP 66 is not enforced (before activation): the
    # lax parser might read other scalars.
    padded_single = \
        b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x03"
    ok, why = verdict(at_input_2(padded_single + key + b"\xad"),
                      at=363_724)
    assert ok, why
    # The same bytes in the change output's
    # scriptPubKey -- not executed at creation -- and
    # inside a push payload still verify.
    ok, why = verdict(tx_with(
        [b"\x51"],
        change=false_single + key + b"\xad"))
    assert ok, why
    ok, why = verdict(at_input_2(b"\x03\x51\xac\x91"))
    assert ok, why


def test_anchor_witness_form_rejects():
    # Round 67: BIP 141 gives a non-empty witness
    # exactly two homes -- a native witness program
    # (scriptSig exactly empty) and a P2SH witness
    # program (scriptSig exactly a push of the
    # redeemScript, itself a witness program: version
    # byte OP_0/OP_1..OP_16, then a direct push of
    # 2..40 bytes). A non-witness-program input must
    # carry an empty witness field, so a witness
    # beside any other scriptSig spends no output
    # type at all. Reproduced before the fix: each
    # rejecting form below verified as included with
    # an honest branch; the witness bytes were never
    # read.
    from merkle_demo import (anchor_root, embed_anchor,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030

    def verdict(tx, expected="bitcoin"):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height,
                             chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def tx_with(script_sig, witness_items, second=None):
        inputs = [(script_sig, witness_items)]
        if second is not None:
            inputs.append(second)
        raw = (2).to_bytes(4, "little") + b"\x00\x01" \
            + bytes([len(inputs)])
        for i, (sig, _wit) in enumerate(inputs):
            raw += bytes([i + 7]) * 32 \
                + (0).to_bytes(4, "little") \
                + bytes([len(sig)]) + sig \
                + (0xFFFFFFFD).to_bytes(4, "little")
        raw += b"\x02" + (0).to_bytes(8, "little") \
            + b"\x22\x6a\x20" + root \
            + (1000).to_bytes(8, "little") + b"\x01\x51"
        for _sig, wit in inputs:
            raw += bytes([len(wit)])
            for item in wit:
                raw += bytes([len(item)]) + item
        return raw + (0).to_bytes(4, "little")

    wit = [b"\x51" * 32]
    v0_program = b"\x00\x14" + b"\x11" * 20
    rejecting = [
        b"\x51",                       # OP_1, not a push
        b"\x01\x51\x01\x51",           # two pushes
        b"\x03\x51\x52\x53",           # push of non-program
        b"\x00",                       # push of empty
        # Push of a program-shaped payload whose
        # version byte is no witness version.
        bytes([len(b"\x50\x14" + b"\x11" * 20)])
        + b"\x50\x14" + b"\x11" * 20,
        # Program push one byte short of its length.
        bytes([len(b"\x00\x14" + b"\x11" * 19)])
        + b"\x00\x14" + b"\x11" * 19,
        # Program longer than 40 bytes.
        bytes([len(b"\x00\x29" + b"\x11" * 41)])
        + b"\x00\x29" + b"\x11" * 41,
        v0_program,                    # program, not pushed
    ]
    for script_sig in rejecting:
        ok, why = verdict(tx_with(script_sig, wit))
        assert not ok and "witness" in why, why
    # A witness item that is itself empty still makes
    # the field non-empty.
    ok, why = verdict(tx_with(b"\x51", [b""]))
    assert not ok and "witness" in why, why
    # The second input is read too, and the form
    # rejects unpinned as well: a block containing
    # the SegWit serialization at all is past
    # activation, where BIP 141's forms apply.
    ok, why = verdict(tx_with(b"", wit,
                              second=(b"\x51", wit)))
    assert not ok and "witness" in why, why
    ok, why = verdict(tx_with(b"\x51", wit), expected=None)
    assert not ok and "witness" in why, why
    # embed_anchor refuses to build it.
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=tx_with(b"\x51", wit))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose input "
            "carries a witness beside an OP_1 scriptSig")
    # Shapes that still verify: native (empty
    # scriptSig), nested v1 programs pushed, the
    # shortest (2-byte, version 1) and longest
    # (40-byte) programs, a PUSHDATA1 encoding of the
    # push (left unjudged), and an empty witness
    # beside any scriptSig in a SegWit serialization
    # whose other input carries the witness. (A
    # nested v0 program beside this witness no
    # longer verifies since round 69 reads the
    # witness contents bound to it.)
    v1_program = b"\x51\x14" + b"\x11" * 20
    for script_sig in (
            b"",
            bytes([len(v1_program)]) + v1_program,
            bytes([len(b"\x51\x20" + b"\x22" * 32)])
            + b"\x51\x20" + b"\x22" * 32,
            b"\x04\x51\x02\x11\x11",
            bytes([len(b"\x60\x28" + b"\x33" * 40)])
            + b"\x60\x28" + b"\x33" * 40,
            b"\x4c" + bytes([len(v1_program)]) + v1_program):
        ok, why = verdict(tx_with(script_sig, wit))
        assert ok, why
    ok, why = verdict(tx_with(b"\x51", [],
                              second=(b"", wit)))
    assert ok, why


def test_anchor_nested_v0_program_length_rejects():
    # Round 68: round 67 read the witness form but
    # accepted any nested program length 2..40. BIP 141
    # narrows version 0: 20 bytes is P2WPKH, 32 bytes
    # is P2WSH, and "if the version byte is 0, but the
    # witness program is neither 20 nor 32 bytes, the
    # script must fail". The nested (P2SH) form puts
    # the program in the scriptSig, so the length is
    # decidable from the anchor bytes alone.
    # Reproduced before the fix: nested v0 programs of
    # 2, 19, 21, 31, 33 and 40 bytes each verified as
    # included with an honest branch.
    from merkle_demo import (anchor_root, embed_anchor,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030

    def verdict(tx, expected="bitcoin"):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height,
                             chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def tx_with(script_sig, witness_items, second=None):
        inputs = [(script_sig, witness_items)]
        if second is not None:
            inputs.append(second)
        raw = (2).to_bytes(4, "little") + b"\x00\x01" \
            + bytes([len(inputs)])
        for i, (sig, _wit) in enumerate(inputs):
            raw += bytes([i + 7]) * 32 \
                + (0).to_bytes(4, "little") \
                + bytes([len(sig)]) + sig \
                + (0xFFFFFFFD).to_bytes(4, "little")
        raw += b"\x02" + (0).to_bytes(8, "little") \
            + b"\x22\x6a\x20" + root \
            + (1000).to_bytes(8, "little") + b"\x01\x51"
        for _sig, wit in inputs:
            raw += bytes([len(wit)])
            for item in wit:
                raw += bytes([len(item)]) + item
        return raw + (0).to_bytes(4, "little")

    def nested(version, n):
        program = bytes([version, n]) + b"\x11" * n
        return bytes([len(program)]) + program

    wit = [b"\x51" * 32]
    for n in (2, 19, 21, 31, 33, 40):
        ok, why = verdict(tx_with(nested(0x00, n), wit))
        assert not ok and "version-0" in why, (n, why)
    # Unpinned and second input reject too; a
    # PUSHDATA1 encoding of the same push is read the
    # same way.
    ok, why = verdict(tx_with(nested(0x00, 21), wit),
                      expected=None)
    assert not ok and "version-0" in why, why
    ok, why = verdict(tx_with(b"", wit,
                              second=(nested(0x00, 2), wit)))
    assert not ok and "version-0" in why, why
    program = b"\x00\x15" + b"\x11" * 21
    ok, why = verdict(tx_with(
        b"\x4c" + bytes([len(program)]) + program, wit))
    assert not ok and "version-0" in why, why
    # embed_anchor refuses to build it.
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root,
            tx_bytes=tx_with(nested(0x00, 21), wit))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor with a nested "
            "version-0 program of 21 bytes")
    # Still verify: nested future versions at
    # lengths v0 forbids (no v0 length rule applies
    # to them here), the native form (no program
    # exposed to judge), and an empty witness beside
    # the same scriptSig -- without a witness the
    # push need not be a redeemScript at all. (Nested
    # v0 at exactly 20 and 32 beside this witness no
    # longer verifies since round 69 reads the
    # witness contents bound to the program; round
    # 69's test carries the matching-contents forms.)
    for script_sig in (nested(0x51, 2), nested(0x51, 21),
                       nested(0x60, 40), b""):
        ok, why = verdict(tx_with(script_sig, wit))
        assert ok, why
    ok, why = verdict(tx_with(nested(0x00, 21), [],
                              second=(b"", wit)))
    assert ok, why


def test_anchor_nested_v0_witness_contents_rejects():
    # Round 69: rounds 67-68 read the witness form
    # and the nested program's version-0 length, but
    # never the witness contents BIP 141 binds to
    # that program. A 20-byte program (P2WPKH)
    # requires exactly 2 witness items (each at most
    # 520 bytes), the HASH160 of the second (the
    # public key) matching the program. A 32-byte
    # program (P2WSH) requires the last item to be a
    # witnessScript of at most 10,000 bytes whose
    # SHA256 matches the program, the preceding stack
    # items each at most 520 bytes. The nested form
    # puts the program in the scriptSig, so all of it
    # is decidable from the anchor bytes alone.
    # Reproduced before the fix: a 1-item and a
    # 3-item P2WPKH witness, a public key whose
    # HASH160 misses the program, and a witnessScript
    # whose SHA256 misses its program each verified
    # as included with an honest branch.
    from merkle_demo import (_ripemd160, anchor_root,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030

    def verdict(tx, expected="bitcoin"):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height,
                             chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def varint(n):
        if n < 0xFD:
            return bytes([n])
        if n <= 0xFFFF:
            return b"\xfd" + n.to_bytes(2, "little")
        return b"\xfe" + n.to_bytes(4, "little")

    def tx_with(script_sig, witness_items, second=None):
        inputs = [(script_sig, witness_items)]
        if second is not None:
            inputs.append(second)
        raw = (2).to_bytes(4, "little") + b"\x00\x01" \
            + varint(len(inputs))
        for i, (sig, _wit) in enumerate(inputs):
            raw += bytes([i + 7]) * 32 \
                + (0).to_bytes(4, "little") \
                + varint(len(sig)) + sig \
                + (0xFFFFFFFD).to_bytes(4, "little")
        raw += b"\x02" + (0).to_bytes(8, "little") \
            + b"\x22\x6a\x20" + root \
            + (1000).to_bytes(8, "little") + b"\x01\x51"
        for _sig, wit in inputs:
            raw += varint(len(wit))
            for item in wit:
                raw += varint(len(item)) + item
        return raw + (0).to_bytes(4, "little")

    def nested(program):
        return bytes([len(program)]) + program

    def hash160(data):
        return _ripemd160(hashlib.sha256(data).digest())

    pubkey = b"\x02" + _GENERATOR_X
    p2wpkh = nested(b"\x00\x14" + hash160(pubkey))
    witness_script = b"\x51"  # OP_1
    p2wsh = nested(b"\x00\x20"
                   + hashlib.sha256(witness_script).digest())
    # Strict-DER plausible signature (round 71:
    # a non-DER one beside nested P2WPKH rejects
    # at this pinned height).
    sig = (bytes([0x30, 0x44, 0x02, 0x20])
           + b"\x11" * 32
           + bytes([0x02, 0x20]) + b"\x22" * 32
           + b"\x01")
    rejecting = [
        (p2wpkh, [sig]),                # 1 item, not 2
        (p2wpkh, [sig, pubkey, sig]),   # 3 items, not 2
        # Public key whose HASH160 misses the program.
        (p2wpkh, [sig, b"\x02" + b"\x22" * 32]),
        (p2wpkh, [b"\x30" * 521, pubkey]),   # item > 520
        (p2wpkh, [sig, b"\x02" * 521]),      # item > 520
        # witnessScript whose SHA256 misses the program.
        (p2wsh, [b"\x52"]),
        (p2wsh, [b"\x01", b"\x52"]),
        # Stack item over 520 before a matching script.
        (p2wsh, [b"\x01" * 521, witness_script]),
        # witnessScript over 10,000 bytes (its hash
        # cannot match either, but the size alone
        # already fails).
        (p2wsh, [b"\x51" * 10_001]),
    ]
    for script_sig, wit in rejecting:
        ok, why = verdict(tx_with(script_sig, wit))
        assert not ok and "witness" in why, why
    # Unpinned and second input reject too.
    ok, why = verdict(tx_with(p2wpkh, [sig]), expected=None)
    assert not ok and "witness" in why, why
    ok, why = verdict(tx_with(b"", [sig],
                              second=(p2wsh, [b"\x52"])))
    assert not ok and "witness" in why, why
    # embed_anchor refuses to build it.
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root,
            tx_bytes=tx_with(p2wsh, [b"\x52"]))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose "
            "witnessScript misses its nested program")
    # Still verify: matching P2WPKH contents (the
    # signature itself is not read -- its sighash
    # needs the spent output), matching P2WSH
    # contents with stack items and with an empty
    # witnessScript whose hash is the program,
    # a nested future version with any witness (no
    # contents rule here), the native form (no
    # program exposed to match), and an empty witness
    # beside the same scriptSig.
    empty_script_program = nested(
        b"\x00\x20" + hashlib.sha256(b"").digest())
    # Round 72: a stack item beside OP_1 leaves two
    # elements, not a single TRUE, so the with-stack
    # form now carries a script that consumes it.
    drop_script = b"\x75\x51"  # OP_DROP OP_1
    p2wsh_drop = nested(
        b"\x00\x20" + hashlib.sha256(drop_script).digest())
    for script_sig, wit in (
            (p2wpkh, [sig, pubkey]),
            (p2wsh, [witness_script]),
            (p2wsh_drop, [b"\x01", drop_script]),
            (empty_script_program, [b"\x01", b""]),
            (nested(b"\x51\x14" + b"\x11" * 20), [sig]),
            (b"", [sig])):
        ok, why = verdict(tx_with(script_sig, wit))
        assert ok, why
    ok, why = verdict(tx_with(p2wpkh, [],
                              second=(b"", [sig])))
    assert ok, why


def test_anchor_nested_p2wpkh_impossible_checksig_rejects():
    # Round 70: round 69 matched the witness contents
    # to the nested program by hash, but BIP 141 then
    # verifies the first item as a signature against
    # the second as a public key with CHECKSIG, and
    # the result must be a single TRUE. A signature
    # that cannot verify from its own bytes (round
    # 61) or a key naming no curve point (rounds
    # 58-60) makes that false in every era, whatever
    # the sighash -- and a program built from such a
    # key's HASH160 passed round 69. Reproduced
    # before the fix: an empty signature, a 1-byte
    # signature, a malformed key, an off-curve x = 0
    # key and a parity-mismatched hybrid key, each
    # with its hash as the nested program, verified
    # as included with an honest branch (round 69's
    # own still-verify list even carried the empty
    # signature).
    from merkle_demo import (_ripemd160, anchor_root,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030

    def verdict(tx, expected="bitcoin"):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height,
                             chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def varint(n):
        if n < 0xFD:
            return bytes([n])
        if n <= 0xFFFF:
            return b"\xfd" + n.to_bytes(2, "little")
        return b"\xfe" + n.to_bytes(4, "little")

    def tx_with(script_sig, witness_items, second=None):
        inputs = [(script_sig, witness_items)]
        if second is not None:
            inputs.append(second)
        raw = (2).to_bytes(4, "little") + b"\x00\x01" \
            + varint(len(inputs))
        for i, (sig, _wit) in enumerate(inputs):
            raw += bytes([i + 7]) * 32 \
                + (0).to_bytes(4, "little") \
                + varint(len(sig)) + sig \
                + (0xFFFFFFFD).to_bytes(4, "little")
        raw += b"\x02" + (0).to_bytes(8, "little") \
            + b"\x22\x6a\x20" + root \
            + (1000).to_bytes(8, "little") + b"\x01\x51"
        for _sig, wit in inputs:
            raw += varint(len(wit))
            for item in wit:
                raw += varint(len(item)) + item
        return raw + (0).to_bytes(4, "little")

    def hash160(data):
        return _ripemd160(hashlib.sha256(data).digest())

    def nested_p2wpkh(pubkey):
        program = b"\x00\x14" + hash160(pubkey)
        return bytes([len(program)]) + program

    pubkey = b"\x02" + _GENERATOR_X
    # Strict DER with r = 0: encoding passes, the
    # scalar range does not (round 61).
    zero_r_sig = bytes.fromhex("300602010002010101")
    # Strict-DER plausible signature (round 71:
    # a non-DER one beside nested P2WPKH rejects
    # at this pinned height).
    sig = (bytes([0x30, 0x44, 0x02, 0x20])
           + b"\x11" * 32
           + bytes([0x02, 0x20]) + b"\x22" * 32
           + b"\x01")
    rejecting = [
        (nested_p2wpkh(pubkey), [b"", pubkey]),
        (nested_p2wpkh(pubkey), [b"\x01", pubkey]),
        (nested_p2wpkh(pubkey), [zero_r_sig, pubkey]),
        # Keys whose HASH160 is the program, naming
        # no curve point.
        (nested_p2wpkh(b"\x05" * 33), [sig, b"\x05" * 33]),
        (nested_p2wpkh(b"\x02" + b"\x00" * 32),
         [sig, b"\x02" + b"\x00" * 32]),
        (nested_p2wpkh(b"\x07" + _GENERATOR_X + _GENERATOR_Y),
         [sig, b"\x07" + _GENERATOR_X + _GENERATOR_Y]),
    ]
    for script_sig, wit in rejecting:
        ok, why = verdict(tx_with(script_sig, wit))
        assert not ok and "witness" in why, why
    # Unpinned and second input reject too.
    ok, why = verdict(
        tx_with(nested_p2wpkh(pubkey), [b"", pubkey]),
        expected=None)
    assert not ok and "witness" in why, why
    ok, why = verdict(tx_with(
        b"", [sig],
        second=(nested_p2wpkh(b"\x02" + b"\x00" * 32),
                [sig, b"\x02" + b"\x00" * 32])))
    assert not ok and "witness" in why, why
    # embed_anchor refuses to build it.
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root,
            tx_bytes=tx_with(nested_p2wpkh(pubkey),
                             [b"", pubkey]))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose nested "
            "P2WPKH witness carries an empty signature")
    # Still verify: a plausible signature against the
    # compressed key (its sighash needs the spent
    # output), an uncompressed and a parity-matching
    # hybrid key naming a real point (compressed-only
    # in version-0 programs is relay policy, BIP 143,
    # not consensus), the native form (no program
    # exposed to match), and an empty witness beside
    # the same scriptSig.
    uncompressed = b"\x04" + _GENERATOR_X + _GENERATOR_Y
    hybrid = b"\x06" + _GENERATOR_X + _GENERATOR_Y
    for script_sig, wit in (
            (nested_p2wpkh(pubkey), [sig, pubkey]),
            (nested_p2wpkh(uncompressed), [sig, uncompressed]),
            (nested_p2wpkh(hybrid), [sig, hybrid]),
            (b"", [b"", b"\x05" * 33])):
        ok, why = verdict(tx_with(script_sig, wit))
        assert ok, why
    ok, why = verdict(tx_with(nested_p2wpkh(pubkey), [],
                              second=(b"", [sig])))
    assert ok, why


def test_anchor_nested_p2wpkh_strict_der_rejects():
    # Round 71: round 70 read the era-free impossible
    # forms inside a nested P2WPKH witness but left a
    # non-strict-DER signature of plausible length
    # unread, its BIP 66 reading needing the pinned
    # era. That era is already computed for round
    # 65's scriptSig reading. BIP 66 covers every
    # signature ECDSA verification is applied to, and
    # BIP 141's P2WPKH CHECKSIG is one, so where
    # strict DER is enforced (mainnet from 363,725,
    # Signet at every height) a non-DER first witness
    # item fails the script immediately. Reproduced
    # before the fix: a 71-byte non-DER signature, a
    # non-minimal encoding and a negative-integer
    # encoding beside a nested P2WPKH program
    # verified as included at pinned mainnet height
    # 900,030 (rounds 69-70 fixtures even used the
    # 71-byte form as their still-verify signature).
    from merkle_demo import (_ripemd160, anchor_root,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030

    def verdict(tx, expected="bitcoin"):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height,
                             chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def varint(n):
        if n < 0xFD:
            return bytes([n])
        if n <= 0xFFFF:
            return b"\xfd" + n.to_bytes(2, "little")
        return b"\xfe" + n.to_bytes(4, "little")

    def tx_with(script_sig, witness_items, second=None):
        inputs = [(script_sig, witness_items)]
        if second is not None:
            inputs.append(second)
        raw = (2).to_bytes(4, "little") + b"\x00\x01" \
            + varint(len(inputs))
        for i, (sig, _wit) in enumerate(inputs):
            raw += bytes([i + 7]) * 32 \
                + (0).to_bytes(4, "little") \
                + varint(len(sig)) + sig \
                + (0xFFFFFFFD).to_bytes(4, "little")
        raw += b"\x02" + (0).to_bytes(8, "little") \
            + b"\x22\x6a\x20" + root \
            + (1000).to_bytes(8, "little") + b"\x01\x51"
        for _sig, wit in inputs:
            raw += varint(len(wit))
            for item in wit:
                raw += varint(len(item)) + item
        return raw + (0).to_bytes(4, "little")

    def hash160(data):
        return _ripemd160(hashlib.sha256(data).digest())

    pubkey = b"\x02" + _GENERATOR_X
    program = b"\x00\x14" + hash160(pubkey)
    p2wpkh = bytes([len(program)]) + program
    strict = (bytes([0x30, 0x44, 0x02, 0x20]) + b"\x11" * 32
              + bytes([0x02, 0x20]) + b"\x22" * 32 + b"\x01")
    rejecting = [
        b"\x30" * 71,                      # not DER at all
        bytes.fromhex("30070202001102010101"),  # non-minimal r
        bytes.fromhex("300602018002010101"),    # negative r
        strict[:-1] + b"\x00\x01",         # length fields lie
    ]
    for bad_sig in rejecting:
        ok, why = verdict(tx_with(p2wpkh, [bad_sig, pubkey]))
        assert not ok and "strict-DER" in why, why
    # Second input rejects too.
    ok, why = verdict(tx_with(
        b"", [strict],
        second=(p2wpkh, [b"\x30" * 71, pubkey])))
    assert not ok and "strict-DER" in why, why
    # embed_anchor refuses to build it.
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root,
            tx_bytes=tx_with(p2wpkh, [b"\x30" * 71, pubkey]))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose nested "
            "P2WPKH witness carries a non-DER signature")
    # Still verify: a strict-DER signature (its
    # sighash needs the spent output), the same with
    # a SIGHASH_SINGLE|ANYONECANPAY flag and with a
    # high s (the flag byte is outside BIP 66 and
    # low-s is relay policy, not consensus), the
    # non-DER form unpinned (era unknown, as in
    # round 65), the native form and a nested future
    # version (no program/contents rule to tie the
    # signature to), and an empty witness.
    high_s = (bytes([0x30, 0x44, 0x02, 0x20]) + b"\x11" * 32
              + bytes([0x02, 0x20]) + b"\x7f" * 32 + b"\x01")
    for script_sig, wit in (
            (p2wpkh, [strict, pubkey]),
            (p2wpkh, [strict[:-1] + b"\x83", pubkey]),
            (p2wpkh, [high_s, pubkey]),
            (b"", [b"\x30" * 71, pubkey]),
            (bytes([22]) + b"\x51\x14" + b"\x11" * 20,
             [b"\x30" * 71, pubkey])):
        ok, why = verdict(tx_with(script_sig, wit))
        assert ok, why
    ok, why = verdict(tx_with(p2wpkh, [b"\x30" * 71, pubkey]),
                      expected=None)
    assert ok, why
    ok, why = verdict(tx_with(p2wpkh, [],
                              second=(b"", [strict])))
    assert ok, why


def test_anchor_nested_p2wsh_witness_script_execution_rejects():
    # Round 72: round 69 matched a nested P2WSH
    # witnessScript to its program by SHA256 but never
    # read the script. BIP 141 then executes it with
    # the remaining witness stack, and it must not
    # fail and must result in exactly a single TRUE.
    # Both script and initial stack are in hand, so
    # the decidable reading rounds 45-66 built for
    # scriptSigs applies whole. Reproduced before the
    # fix, each beside a hash-matching nested program
    # at pinned mainnet height 900,030: OP_0, an empty
    # script on an empty stack, OP_1 OP_1 and a stack
    # item beside OP_1 (dirty final stacks), OP_CAT,
    # an executed OP_RETURN, an unbalanced OP_IF, 202
    # non-push operations, a 521-byte push inside the
    # script, OP_0 OP_VERIFY and an underflowing
    # OP_DROP each verified as included (round 69's
    # own still-verify list even carried the dirty
    # stack-item-beside-OP_1 form).
    from merkle_demo import (anchor_root, embed_anchor,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030

    def verdict(tx, expected="bitcoin"):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height,
                             chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def varint(n):
        if n < 0xFD:
            return bytes([n])
        if n <= 0xFFFF:
            return b"\xfd" + n.to_bytes(2, "little")
        return b"\xfe" + n.to_bytes(4, "little")

    def tx_with(inputs):
        raw = (2).to_bytes(4, "little") + b"\x00\x01" \
            + varint(len(inputs))
        for i, (sig, _wit) in enumerate(inputs):
            raw += bytes([i + 7]) * 32 \
                + (0).to_bytes(4, "little") \
                + varint(len(sig)) + sig \
                + (0xFFFFFFFD).to_bytes(4, "little")
        raw += b"\x02" + (0).to_bytes(8, "little") \
            + b"\x22\x6a\x20" + root \
            + (1000).to_bytes(8, "little") + b"\x01\x51"
        for _sig, wit in inputs:
            raw += varint(len(wit))
            for item in wit:
                raw += varint(len(item)) + item
        return raw + (0).to_bytes(4, "little")

    def p2wsh(script, stack=()):
        program = b"\x00\x20" \
            + hashlib.sha256(script).digest()
        return (bytes([len(program)]) + program,
                list(stack) + [script])

    def push(data):
        return bytes([len(data)]) + data

    pubkey = b"\x02" + _GENERATOR_X
    strict = (bytes([0x30, 0x44, 0x02, 0x20])
              + b"\x11" * 32
              + bytes([0x02, 0x20]) + b"\x22" * 32
              + b"\x01")
    non_der = b"\x30" * 71
    checksig = b"\xac"  # OP_CHECKSIG
    rejecting = [
        p2wsh(b"\x00"),                    # single FALSE
        p2wsh(b""),                       # empty stack
        p2wsh(b"\x51\x51"),               # dirty stack
        p2wsh(b"\x51", [b"\x01"]),        # dirty stack
        p2wsh(b"\x51\x7e"),               # OP_CAT disabled
        p2wsh(b"\x6a"),                   # OP_RETURN
        p2wsh(b"\x63\x51", [b"\x01"]),    # unbalanced IF
        p2wsh(b"\x61" * 202 + b"\x51"),   # 202 operations
        p2wsh(b"\x4d\x09\x02" + b"\x11" * 521
              + b"\x75\x51"),             # 521-byte push
        p2wsh(b"\x00\x69\x51"),           # OP_VERIFY false
        p2wsh(b"\x75\x51"),               # underflow
        # Non-DER signature in a CHECKSIG, era pinned.
        p2wsh(push(non_der) + push(pubkey) + checksig),
        # Impossible signature (empty) in a CHECKSIG.
        p2wsh(push(b"") + push(pubkey) + checksig),
    ]
    for script_sig, wit in rejecting:
        ok, why = verdict(tx_with([(script_sig, wit)]))
        assert not ok and "witnessScript" in why, why
    # Era-free forms reject unpinned and as a second
    # input too; embed_anchor refuses to build one.
    ok, why = verdict(tx_with([p2wsh(b"\x00")]),
                      expected=None)
    assert not ok and "witnessScript" in why, why
    ok, why = verdict(tx_with([(b"", [strict]),
                               p2wsh(b"\x51\x51")]))
    assert not ok and "witnessScript" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=tx_with([p2wsh(b"\x00")]))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose "
            "witnessScript leaves a single FALSE")
    # Still verify: OP_1, a stack item consumed before
    # OP_1, an empty script on a single TRUE stack
    # item, a plausible CHECKSIG (its BIP 143 sighash
    # needs the spent output's value, so the result
    # is an unknown single element), the non-DER
    # CHECKSIG unpinned (era unknown, as in round
    # 65), a nested future version and the native
    # form (no program exposed), and an empty witness
    # beside the same scriptSig.
    for script_sig, wit in (
            p2wsh(b"\x51"),
            p2wsh(b"\x75\x51", [b"\x09"]),
            p2wsh(b"", [b"\x01"]),
            p2wsh(push(strict) + push(pubkey) + checksig),
            (bytes([34]) + b"\x51\x20" + b"\x11" * 32,
             [b"\x00"]),
            (b"", [b"\x00"])):
        ok, why = verdict(tx_with([(script_sig, wit)]))
        assert ok, why
    ok, why = verdict(
        tx_with([p2wsh(push(non_der) + push(pubkey)
                       + checksig)]),
        expected=None)
    assert ok, why
    # The legacy SIGHASH_SINGLE bug is not read here:
    # as a third input (index 2, past the 2 outputs) a
    # strict-DER SIGHASH_SINGLE signature in the
    # witnessScript still verifies unread, because
    # the BIP 143 sighash has no constant-1 case.
    single = strict[:-1] + b"\x03"
    ok, why = verdict(tx_with([
        (b"", [strict]), (b"", [strict]),
        p2wsh(push(single) + push(pubkey) + checksig)]))
    assert ok, why
    script_sig, _wit = p2wsh(b"\x00")
    ok, why = verdict(tx_with([(script_sig, []),
                               (b"", [strict])]))
    assert ok, why


def test_anchor_nested_witness_sigop_cost_must_fit_block_budget():
    # Round 73: round 44 counted only the legacy sigop
    # term, on the ground that the P2SH/witness terms
    # read the spent outputs. The nested form exposes
    # the witness term: a non-empty witness beside a
    # pushed version-0 program is necessarily a P2SH
    # witness spend, charged 1 sigop per P2WPKH input
    # and the accurate count of a hash-matching P2WSH
    # witnessScript (CHECKSIG 1; CHECKMULTISIG the
    # preceding OP_1..OP_16 number, else 20), at cost 1
    # against the 80,000 whole-block cap (BIP 141).
    # Reproduced before the fix: 21 inputs each carrying
    # a witnessScript of 199 CHECKMULTISIG in an
    # unexecuted branch (3,980 sigops each, 83,580 in
    # all) verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (_ripemd160, anchor_root,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030

    def verdict(tx, change=b"\x51"):
        chain = simulated_chain(height - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, height)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, height, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=height,
                             chain="bitcoin")
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain="bitcoin")

    def varint(n):
        if n < 0xFD:
            return bytes([n])
        return b"\xfd" + n.to_bytes(2, "little")

    def tx_with(inputs, change=b"\x51"):
        raw = (2).to_bytes(4, "little") + b"\x00\x01" \
            + varint(len(inputs))
        for i, (sig, _wit) in enumerate(inputs):
            raw += bytes([i + 7]) * 32 \
                + (0).to_bytes(4, "little") \
                + varint(len(sig)) + sig \
                + (0xFFFFFFFD).to_bytes(4, "little")
        raw += b"\x02" + (0).to_bytes(8, "little") \
            + b"\x22\x6a\x20" + root \
            + (1000).to_bytes(8, "little") \
            + varint(len(change)) + change
        for _sig, wit in inputs:
            raw += varint(len(wit))
            for item in wit:
                raw += varint(len(item)) + item
        return raw + (0).to_bytes(4, "little")

    def p2wsh(script):
        program = b"\x00\x20" \
            + hashlib.sha256(script).digest()
        return (bytes([len(program)]) + program, [script])

    # 199 CHECKMULTISIG in an unexecuted branch: 201
    # non-push operations, 199 x 20 = 3,980 sigops.
    heavy = b"\x00\x63" + b"\xae" * 199 + b"\x68\x51"
    ok, why = verdict(tx_with([p2wsh(heavy)] * 21))
    assert not ok and "sigop" in why and "83580" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=tx_with([p2wsh(heavy)] * 21))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built a witness-sigop-busting anchor")
    # 20 such inputs (79,600) verify; with 100 legacy
    # CHECKSIG in the change script (cost 400) the total
    # is exactly the 80,000 cap and still verifies, and
    # one more legacy CHECKSIG passes it.
    ok, why = verdict(tx_with([p2wsh(heavy)] * 20))
    assert ok, why
    ok, why = verdict(tx_with([p2wsh(heavy)] * 20,
                              change=b"\xac" * 100))
    assert ok, why
    ok, why = verdict(tx_with([p2wsh(heavy)] * 20,
                              change=b"\xac" * 101))
    assert not ok and "sigop" in why and "80004" in why, why
    # A nested P2WPKH input counts exactly 1: beside the
    # exact-cap form it alone passes the cap.
    pubkey = b"\x02" + _GENERATOR_X
    program = b"\x00\x14" + _ripemd160(
        hashlib.sha256(pubkey).digest())
    strict = (bytes([0x30, 0x44, 0x02, 0x20])
              + b"\x11" * 32
              + bytes([0x02, 0x20]) + b"\x22" * 32
              + b"\x01")
    p2wpkh = (bytes([len(program)]) + program,
              [strict, pubkey])
    ok, why = verdict(tx_with([p2wsh(heavy)] * 20 + [p2wpkh],
                              change=b"\xac" * 100))
    assert not ok and "sigop" in why and "80001" in why, why
    # The count is accurate, not the legacy flat 20:
    # OP_16 CHECKMULTISIG counts 16, so 41 inputs of 99
    # such pairs (64,944) verify where a flat count
    # (81,180) would reject, and OP_1 CHECKMULTISIG
    # counts 1.
    sixteen = b"\x00\x63" + b"\x60\xae" * 99 + b"\x68\x51"
    ok, why = verdict(tx_with([p2wsh(sixteen)] * 41))
    assert ok, why
    one = b"\x00\x63" + b"\x51\xae" * 99 + b"\x68\x51"
    ok, why = verdict(tx_with([p2wsh(one)] * 51))
    assert ok, why
    # Still verify unread: the native form (no program
    # exposed), a nested future version, and an empty
    # witness beside the same push (the spend may be a
    # non-P2SH output, so no witness term is forced).
    ok, why = verdict(tx_with([(b"", [heavy])] * 21))
    assert ok, why
    future = (bytes([34]) + b"\x51\x20" + b"\x11" * 32,
              [heavy])
    ok, why = verdict(tx_with([future] * 21))
    assert ok, why
    script_sig, _wit = p2wsh(heavy)
    ok, why = verdict(tx_with([(script_sig, [])] * 21
                              + [(b"", [strict])]))
    assert ok, why


def test_anchor_multisigverify_later_slot_strict_der_rejects():
    # Round 74: round 65 read only the first required
    # signature of a known-count multisig form,
    # because the matching loop reaches a later slot
    # only if the previous signature matched a key.
    # In the CHECKMULTISIGVERIFY form that gap is
    # decidable anyway: a known non-empty non-DER
    # signature in any slot either is reached --
    # every earlier signature matched, so BIP 66's
    # encoding check runs and refuses it -- or is
    # never reached because an earlier signature
    # failed to match the remaining keys, so the
    # form's result is false and the VERIFY fails on
    # it. Reproduced before the fix: 2-of-2 and
    # 3-of-3 VERIFY forms whose last slot carried a
    # padded-r signature verified as included at
    # pinned mainnet height 900,030. The plain form
    # keeps round 65's reading: its false result can
    # be negated, and the later slot may never be
    # encoding-checked.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    negative_r = b"\x09\x30\x06\x02\x01\x81\x02\x01\x01\x01"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    verify2 = (b"\x00" + possible + padded_r + b"\x52"
               + key + key + b"\x52\xaf\x51")
    rejecting = [
        verify2,  # non-DER in slot 2 of 2
        # Non-DER in slot 3 of 3.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xaf\x51",
        # Negative-r encoding in slot 2.
        b"\x00" + possible + negative_r + b"\x52"
        + key + key + b"\x52\xaf\x51",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + verify2 + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    ok, why = verdict(with_scriptsig(verify2), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(verify2))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose "
            "CHECKMULTISIGVERIFY carries a non-DER "
            "signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = verify2  # pushes are already in script form
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: the plain form (false negatable,
    # later slot maybe never checked), the plain
    # form negated, a strict-DER second slot, a
    # necessarily unexecuted branch, and the VERIFY
    # form before activation or unpinned, where the
    # lax parser may still read the encoding.
    for script_sig in (
            b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae\x51",
            b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae\x91\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xaf\x51",
            b"\x00\x63" + verify2 + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(verify2), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(verify2), expected=None)
    assert ok, why


def test_anchor_checkmultisig_verify_adjacent_strict_der_rejects():
    # Round 75: round 74 left one adjacent form open
    # deliberately -- plain OP_CHECKMULTISIG
    # immediately followed by OP_VERIFY. It has the
    # same either-way structure as the VERIFY form:
    # a known non-empty non-DER signature in a later
    # slot either is reached and refused by BIP 66's
    # encoding check, or is never reached because an
    # earlier signature failed to match, leaving the
    # false result the immediately following
    # OP_VERIFY refuses. The next byte is necessarily
    # executed in the same branch, so adjacency is
    # decidable from the script alone. Reproduced
    # before the fix: the 2-of-2 plain form followed
    # by OP_VERIFY, last slot padded-r, verified as
    # included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    plain_verify = (b"\x00" + possible + padded_r + b"\x52"
                    + key + key + b"\x52\xae\x69\x51")
    rejecting = [
        plain_verify,  # non-DER in slot 2 of 2, then VERIFY
        # Non-DER in slot 3 of 3, then VERIFY.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\x69\x51",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + plain_verify + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    ok, why = verdict(with_scriptsig(plain_verify), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(plain_verify))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG followed by OP_VERIFY carries "
            "a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = plain_verify
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: the plain form alone (false
    # negatable, later slot maybe never checked),
    # negated before VERIFY, a strict-DER second
    # slot, a necessarily unexecuted branch, and the
    # form before activation or unpinned, where the
    # lax parser may still read the encoding.
    for script_sig in (
            b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae\x51",
            b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae\x91\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x69\x51",
            b"\x00\x63" + plain_verify + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(plain_verify), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(plain_verify), expected=None)
    assert ok, why



def test_anchor_checkmultisig_truth_chain_verify_strict_der_rejects():
    # Round 76: round 75 read only an immediate
    # OP_VERIFY after a plain OP_CHECKMULTISIG and
    # left other consumers open, double negation
    # named. The adjacent unary run is decidable the
    # same way: OP_NEGATE / OP_ABS / OP_0NOTEQUAL
    # preserve the result's truthiness and OP_NOT
    # inverts it, so a run ending in OP_VERIFY with
    # an even OP_NOT count succeeds only when the
    # multisig result is true. A known non-empty
    # non-DER signature in a later slot either is
    # reached and refused by BIP 66's encoding
    # check, or is never reached because an earlier
    # signature failed to match, leaving the false
    # result the run + OP_VERIFY refuses. Reproduced
    # before the fix: NOT NOT VERIFY, 0NOTEQUAL
    # VERIFY, NEGATE VERIFY and ABS VERIFY forms
    # with a padded-r last slot verified as included
    # at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        base + b"\x91\x91\x69",        # NOT NOT VERIFY
        base + b"\x92\x69",            # 0NOTEQUAL VERIFY
        base + b"\x8f\x69",            # NEGATE VERIFY
        base + b"\x90\x69",            # ABS VERIFY
        base + b"\x91\x92\x91\x69",    # even NOT count, mixed
        # Non-DER in slot 3 of 3, then NOT NOT VERIFY.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\x91\x91\x69",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\x91\x91\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    chained = base + b"\x91\x91\x69"
    ok, why = verdict(with_scriptsig(chained), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(chained))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a truth-preserving "
            "VERIFY chain carries a non-DER signature "
            "in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = chained + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: odd OP_NOT counts (the false
    # result is inverted into the VERIFY), OP_1ADD /
    # OP_1SUB (a false result becomes truthy), the
    # plain form alone, a strict-DER second slot
    # under the chain, a necessarily unexecuted
    # branch, and the form before activation or
    # unpinned, where the lax parser may still read
    # the encoding.
    for script_sig in (
            base + b"\x91\x69",
            base + b"\x91\x91\x91\x69",
            base + b"\x8b\x69",        # 1ADD VERIFY
            base + b"\x8c\x69",        # 1SUB VERIFY
            base + b"\x51",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x91\x91\x69",
            b"\x00\x63" + chained + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(chained), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(chained), expected=None)
    assert ok, why


def test_anchor_checkmultisig_constant_consumer_strict_der_rejects():
    # Round 77: rounds 75-76 read only unary consumers
    # of a plain OP_CHECKMULTISIG result. A binary
    # consumer against a pushed small constant is
    # decidable the same way -- the result is canonical
    # (b"\x01" / b""), so simulate the adjacent consumer
    # on both cases: OP_1 OP_BOOLAND OP_VERIFY, OP_0
    # OP_BOOLOR OP_VERIFY, OP_1 OP_NUMEQUAL OP_VERIFY,
    # OP_0 OP_NUMNOTEQUAL OP_VERIFY and the verify
    # forms OP_1 OP_NUMEQUALVERIFY / OP_1
    # OP_EQUALVERIFY all succeed only when the result
    # is true. A known non-empty non-DER signature in
    # a later slot then fails either way where BIP 66
    # is enforced, as in rounds 74-76. Reproduced
    # before the fix: every form below verified as
    # included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        base + b"\x51\x9a\x69",        # OP_1 BOOLAND VERIFY
        base + b"\x00\x9b\x69",        # OP_0 BOOLOR VERIFY
        base + b"\x51\x9c\x69",        # OP_1 NUMEQUAL VERIFY
        base + b"\x00\x9e\x69",        # OP_0 NUMNOTEQUAL VERIFY
        base + b"\x51\x9d",            # OP_1 NUMEQUALVERIFY
        base + b"\x51\x87\x69",        # OP_1 EQUAL VERIFY
        base + b"\x51\x88",            # OP_1 EQUALVERIFY
        base + b"\x91\x00\x9c\x69",    # NOT, OP_0 NUMEQUAL VERIFY
        base + b"\x8f\x4f\x9d",        # NEGATE, OP_1NEGATE NUMEQUALVERIFY
        base + b"\x8b\x8c\x69",        # 1ADD 1SUB VERIFY
        base + b"\x00\xa0\x69",        # OP_0 GREATERTHAN VERIFY
        # Non-DER in slot 3 of 3, then OP_1 NUMEQUALVERIFY.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\x51\x9d",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\x51\x9a\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + b"\x51\x9d"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a constant consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: consumers that succeed on the
    # false result (OP_0 NUMEQUAL inverts it, OP_1
    # BOOLOR is always true, OP_0 EQUAL matches the
    # false result's bytes), a strict-DER second
    # slot under the consumer, a necessarily
    # unexecuted branch, and the form before
    # activation or unpinned. (Round 83: a consumer
    # failing on both results, OP_0 BOOLAND VERIFY,
    # now rejects -- see the round-83 test.)
    for script_sig in (
            base + b"\x00\x9c\x69",
            base + b"\x51\x9b\x69",
            base + b"\x00\x87\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x51\x9d",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_data_push_consumer_strict_der_rejects():
    # Round 78: round 77 simulated a plain
    # OP_CHECKMULTISIG consumer only against a pushed
    # small constant (OP_0, OP_1NEGATE, OP_1..OP_16)
    # and left a data push open, although the pushed
    # bytes are just as known: <01> OP_NUMEQUALVERIFY,
    # <01> OP_EQUALVERIFY, <01> OP_BOOLAND OP_VERIFY
    # and their PUSHDATA forms succeed only when the
    # canonical result is true. The pushed encoding
    # matters exactly as execution reads it: a
    # non-minimal 1 (<0100>) requires truth under
    # OP_NUMEQUALVERIFY but matches neither canonical
    # result under OP_EQUALVERIFY, and a negative
    # zero (<80>) is numerically 0 under
    # OP_NUMNOTEQUAL while bytewise distinct from
    # both. A known non-empty non-DER signature in a
    # later slot then fails either way where BIP 66
    # is enforced, as in rounds 74-77. Reproduced
    # before the fix: every rejecting form below
    # verified as included at pinned mainnet height
    # 900,030.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        base + b"\x01\x01\x9d",        # <01> NUMEQUALVERIFY
        base + b"\x01\x01\x88",        # <01> EQUALVERIFY
        base + b"\x01\x01\x9a\x69",    # <01> BOOLAND VERIFY
        base + b"\x4c\x01\x01\x9d",    # PUSHDATA1 <01> NUMEQUALVERIFY
        base + b"\x4d\x01\x00\x01\x88",  # PUSHDATA2 <01> EQUALVERIFY
        base + b"\x4e\x01\x00\x00\x00\x01\x9d",  # PUSHDATA4 form
        base + b"\x02\x01\x00\x9d",    # non-minimal 1, numeric
        base + b"\x01\x80\x9e\x69",    # negative zero NUMNOTEQUAL VERIFY
        base + b"\x01\x01\xa2\x69",    # result >= 1, GREATERTHANOREQUAL VERIFY
        base + b"\x8f\x01\x81\x9d",    # NEGATE, <-1> NUMEQUALVERIFY
        # Non-DER in slot 3 of 3, then <01> NUMEQUALVERIFY.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\x01\x01\x9d",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\x01\x01\x9d\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + b"\x01\x01\x9d"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a data-push consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: consumers that succeed on the
    # false result (<00> NUMEQUAL inverts it, <01>
    # BOOLOR is always true), a strict-DER second
    # slot under the consumer, a necessarily
    # unexecuted branch, and the form before
    # activation or unpinned. (Round 83: consumers
    # failing on both canonical results -- non-minimal
    # 1 or negative zero under EQUALVERIFY, result
    # > 2, <00> BOOLAND VERIFY -- now reject.)
    for script_sig in (
            base + b"\x01\x00\x9c\x69",
            base + b"\x01\x01\x9b\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x01\x01\x9d",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_stack_move_consumer_strict_der_rejects():
    # Round 79: rounds 75-78 simulated a plain
    # OP_CHECKMULTISIG consumer as a single top element
    # and left stack moves open, although a known stack
    # seeded with the canonical result (b"\x01" / b"")
    # simulates them exactly: OP_DUP OP_VERIFY,
    # OP_IFDUP OP_VERIFY (the false result is not
    # duplicated, so the OP_VERIFY pops it),
    # OP_TOALTSTACK OP_FROMALTSTACK OP_VERIFY, OP_DUP
    # OP_SWAP OP_VERIFY, OP_0 OP_PICK / OP_ROLL
    # OP_VERIFY and OP_SIZE OP_VERIFY succeed only when
    # the result is true, and a verifying opcode that
    # succeeds in both cases (OP_1 OP_VERIFY before the
    # OP_VERIFY on the result) is popped and the
    # simulation continues past it. A known non-empty
    # non-DER signature in a later slot then fails
    # either way where BIP 66 is enforced, as in rounds
    # 74-78. Reproduced before the fix: every rejecting
    # form below verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        base + b"\x76\x69",            # DUP VERIFY
        base + b"\x73\x69",            # IFDUP VERIFY
        base + b"\x6b\x6c\x69",        # TOALTSTACK FROMALTSTACK VERIFY
        base + b"\x76\x75\x69",        # DUP DROP VERIFY
        base + b"\x76\x7c\x69",        # DUP SWAP VERIFY
        base + b"\x76\x77\x69",        # DUP NIP VERIFY
        base + b"\x76\x78\x69",        # DUP OVER VERIFY
        base + b"\x76\x6e\x69",        # DUP 2DUP VERIFY
        base + b"\x76\x7d\x69",        # DUP TUCK VERIFY
        base + b"\x00\x79\x69",        # OP_0 PICK VERIFY
        base + b"\x00\x7a\x69",        # OP_0 ROLL VERIFY
        base + b"\x82\x69",            # SIZE VERIFY
        base + b"\x82\x51\x9d",        # SIZE OP_1 NUMEQUALVERIFY
        base + b"\x76\x51\x9d\x69",    # DUP OP_1 NUMEQUALVERIFY VERIFY
        base + b"\x51\x69\x69",        # OP_1 VERIFY, then VERIFY result
        base + b"\x76\x51\x9b\x69\x69",  # DUP OP_1 BOOLOR VERIFY VERIFY
        # Non-DER in slot 3 of 3, then DUP VERIFY.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\x76\x69",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\x76\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + b"\x76\x69"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a stack-move consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x75\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a consumer that discards the result
    # (DROP OP_1 VERIFY; TOALTSTACK OP_1 VERIFY
    # FROMALTSTACK DROP), one that succeeds only on the
    # false result (DUP OP_NOT VERIFY), one that
    # succeeds on both (IFDUP DROP OP_1 VERIFY), a stack
    # move reaching below the simulated stack whose
    # false case survives (OP_1 below the form, then
    # SWAP VERIFY verifies that element and leaves the
    # result unverified; 2DUP's copies dropped the same
    # way -- round 118 reads the elements below, so
    # 2DUP VERIFY VERIFY now rejects), a
    # strict-DER second slot under the consumer, a
    # necessarily unexecuted branch, and the form
    # before activation or unpinned.
    for script_sig in (
            base + b"\x75\x51\x69",
            base + b"\x6b\x51\x69\x6c\x75",
            base + b"\x76\x91\x69",
            base + b"\x73\x75\x51\x69",
            b"\x51" + base + b"\x7c\x69",
            b"\x51" + base + b"\x6e\x75\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x76\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_within_hash_consumer_strict_der_rejects():
    # Round 80: rounds 75-79 left OP_WITHIN and hash
    # consumers of the plain form's result open,
    # although both simulate exactly on the canonical
    # results (b"\x01" / b""): OP_WITHIN's three
    # operands are all in the simulated stack
    # (OP_1 OP_2 OP_WITHIN OP_VERIFY reads the result
    # as x in [1, 2); OP_0 OP_0 OP_ROT OP_WITHIN
    # OP_VERIFY reads it as the exclusive upper
    # bound), and a hash opcode's digest of a known
    # element is known (OP_SHA256 <sha256(b"\x01")>
    # OP_EQUALVERIFY, likewise OP_RIPEMD160 / OP_SHA1
    # / OP_HASH160 / OP_HASH256). A known non-empty
    # non-DER signature in a later slot then fails
    # either way where BIP 66 is enforced, as in
    # rounds 74-79. Reproduced before the fix: every
    # rejecting form below verified as included at
    # pinned mainnet height 900,030.
    from merkle_demo import (_ripemd160, anchor_root,
                             build_op_return_anchor_transaction,
                             embed_anchor, header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def push(data):
        return bytes([len(data)]) + data

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    sha256_1 = hashlib.sha256(b"\x01").digest()
    rejecting = [
        base + b"\x51\x52\xa5\x69",        # OP_1 OP_2 WITHIN VERIFY
        base + b"\x01\x01\x01\x02\xa5\x69",  # <01> <02> WITHIN VERIFY
        base + b"\x00\x00\x7b\xa5\x69",    # OP_0 OP_0 ROT WITHIN VERIFY
        base + b"\x76\x51\x52\xa5\x69\x69",  # DUP WITHIN VERIFY VERIFY
        base + b"\xa6" + push(_ripemd160(b"\x01")) + b"\x88",
        base + b"\xa7" + push(hashlib.sha1(b"\x01").digest()) + b"\x88",
        base + b"\xa8" + push(sha256_1) + b"\x88",
        base + b"\xa9" + push(_ripemd160(sha256_1)) + b"\x88",
        base + b"\xaa" + push(
            hashlib.sha256(sha256_1).digest()) + b"\x88",
        base + b"\xa8\xa8" + push(
            hashlib.sha256(sha256_1).digest()) + b"\x88",
        base + b"\xa8" + push(sha256_1) + b"\x87\x69",  # EQUAL VERIFY
        base + b"\x76\xa8" + push(sha256_1) + b"\x88\x69",
        # Hash size succeeds in both cases; the
        # simulation continues to the VERIFY.
        base + b"\x76\xa8\x82\x01\x20\x9d\x75\x69",
        # Non-DER in slot 3 of 3, then a hash consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\xa8" + push(sha256_1)
        + b"\x88",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\x51\x52\xa5\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + b"\x51\x52\xa5\x69"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an OP_WITHIN consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x75\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: OP_WITHIN consumers succeeding on
    # both canonical results (result in [0, 2)) or
    # only on the false result (result in [-1, 1)); a
    # hash consumer matching the false result's
    # digest; a hash consumer discarding the digest;
    # a strict-DER second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned. (Round 83:
    # OP_WITHIN over [2, 3) and a hash consumer
    # matching neither digest now reject.)
    for script_sig in (
            base + b"\x00\x52\xa5\x69",
            base + b"\x4f\x51\xa5\x69",
            base + b"\xa8" + push(
                hashlib.sha256(b"").digest()) + b"\x88",
            base + b"\xa8\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x51\x52\xa5\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_conditional_nop_consumer_strict_der_rejects():
    # Round 81: rounds 75-80 simulated the plain form's
    # consumer as straight-line code and stopped at any
    # other opcode, so a no-op or a conditional on the
    # result hid the consumer: OP_NOP / OP_CODESEPARATOR
    # / OP_NOP1 / OP_NOP4..OP_NOP10 move nothing, so
    # OP_NOP OP_VERIFY requires truth as the bare
    # OP_VERIFY does, and OP_IF OP_1 OP_ELSE OP_RETURN
    # OP_ENDIF OP_VERIFY / OP_NOTIF OP_RETURN OP_ENDIF
    # OP_1 OP_VERIFY succeed only in the true case,
    # because the executed-failure opcode runs only in
    # the false case. A known non-empty non-DER
    # signature in a later slot then fails either way
    # where BIP 66 is enforced, as in rounds 74-80.
    # Reproduced before the fix: the NOP, CODESEPARATOR,
    # IF/ELSE-RETURN and NOTIF-RETURN forms verified as
    # included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        base + b"\x61\x69",              # OP_NOP OP_VERIFY
        base + b"\xab\x69",              # OP_CODESEPARATOR
        base + b"\xb0\xb3\xb9\x69",      # OP_NOP1/4/10
        base + b"\x63\x51\x67\x6a\x68\x69",  # IF 1 ELSE RETURN
        base + b"\x64\x6a\x68\x51\x69",  # NOTIF RETURN
        base + b"\x63\x67\x00\x69\x68\x51\x69",  # ELSE 0 VERIFY
        base + b"\x76\x63\x69\x67\x6a\x68",  # DUP IF VERIFY
        # Nested conditional dead in both cases, tracked
        # for nesting; its OP_RETURN never executes.
        base + b"\x63\x00\x63\x6a\x68\x51\x67\x6a\x68\x69",
        # A repeated OP_ELSE toggles its level.
        base + b"\x63\x67\x6a\x67\x51\x68\x69",
        base + b"\x63\x51\x67\x50\x68\x69",  # ELSE OP_RESERVED
        base + b"\x63\x51\x67\x89\x68\x69",  # ELSE OP_RESERVED1
        # A branch dead in both cases hides OP_DEPTH;
        # the OP_VERIFY after it still reads the result.
        base + b"\x00\x63\x74\x68\x69",
        # Non-DER in slot 3 of 3, then a conditional.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\x63\x51\x67\x6a\x68\x69",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\x61\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + b"\x63\x51\x67\x6a\x68\x69"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a conditional consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x75\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a conditional succeeding in both
    # cases or only in the false case; a NOP before
    # the result is discarded; a strict-DER second
    # slot under the conditional; a necessarily
    # unexecuted branch; and the form before activation
    # or unpinned. (Round 83: a conditional returning
    # in both branches now rejects.)
    for script_sig in (
            base + b"\x63\x51\x67\x51\x68\x69",
            base + b"\x63\x6a\x67\x51\x68\x69",
            base + b"\x61\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x63\x51\x67\x6a\x68\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_depth_consumer_strict_der_rejects():
    # Round 82: rounds 75-81 stopped the plain form's
    # consumer simulation at OP_DEPTH, because the depth
    # below the simulated stack is unknown. But that
    # unknown base is the same in both canonical cases,
    # so the pushed depth is base + simulated offset:
    # discarding it (OP_DEPTH OP_DROP OP_VERIFY),
    # verifying it where the offset makes it necessarily
    # positive (OP_DEPTH OP_VERIFY OP_VERIFY), or
    # comparing it with itself (OP_DEPTH OP_DUP
    # OP_EQUALVERIFY OP_VERIFY) all leave the result
    # exactly where the bare OP_VERIFY reads it. A known
    # non-empty non-DER signature in a later slot then
    # fails either way where BIP 66 is enforced, as in
    # rounds 74-81. Reproduced before the fix: the
    # DROP, VERIFY and EQUALVERIFY forms verified as
    # included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        base + b"\x74\x75\x69",        # DEPTH DROP VERIFY
        base + b"\x74\x69\x69",        # DEPTH VERIFY VERIFY
        base + b"\x74\x76\x88\x69",    # DEPTH DUP EQUALVERIFY
        base + b"\x73\x74\x75\x69",    # IFDUP DEPTH DROP VERIFY
        base + b"\x74\x73\x75\x75\x69",  # DEPTH IFDUP DROP DROP
        base + b"\x74\x63\x67\x6a\x68\x69",  # DEPTH IF ELSE RETURN
        base + b"\x74\x6b\x6c\x75\x69",  # DEPTH TOALT FROMALT DROP
        # Non-DER in slot 3 of 3, then a depth consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\x74\x75\x69",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\x74\x75\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + b"\x74\x75\x69"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an OP_DEPTH consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x75\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a depth element compared with a
    # constant some base satisfies, or sized with
    # the size dropped before it is verified; a depth
    # before the result is discarded; a strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before activation
    # or unpinned. (Round 95 reads the binary form
    # OP_DEPTH OP_1 OP_NUMEQUALVERIFY OP_VERIFY: the
    # verifier may pass, then the result verifier
    # fails the false case either way. Round 97 reads
    # the hashed form OP_DEPTH OP_SHA256 OP_DROP
    # OP_VERIFY the same way.)
    for script_sig in (
            base + b"\x74\x01\x01\x88\x75\x51\x69",
            base + b"\x74\x52\xa3\x75\x51\x69",
            base + b"\x74\x82\x75\x69",
            base + b"\x74\x75\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x74\x75\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_false_result_failure_strict_der_rejects():
    # Round 83: rounds 75-82 claimed a plain
    # OP_CHECKMULTISIG consumer only when it succeeded
    # on the true canonical result and failed on the
    # false one, but the either-way argument never
    # needed the true case to succeed -- a later
    # non-DER slot is either reached, and the BIP 66
    # encoding check refuses it, or unreached because
    # an earlier signature failed to match, leaving
    # the false result for the following code. So a
    # consumer failing on both canonical results
    # (OP_0 OP_BOOLAND OP_VERIFY, OP_2
    # OP_NUMEQUALVERIFY, a non-minimal 1 under
    # OP_EQUALVERIFY, OP_WITHIN over [2, 3), a hash
    # consumer matching neither digest, a conditional
    # returning in both branches) now reads the same
    # way, and a true case failing first (OP_NOT
    # OP_VERIFY) is dead while the false case is
    # followed on (OP_NOT OP_VERIFY OP_0 OP_VERIFY,
    # OP_NOT OP_VERIFY OP_RETURN). Reproduced before
    # the fix: every rejecting form below verified as
    # included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def push(data):
        return bytes([len(data)]) + data

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        base + b"\x00\x9a\x69",        # OP_0 BOOLAND VERIFY
        base + b"\x52\x9d",            # OP_2 NUMEQUALVERIFY
        base + b"\x02\x01\x00\x88",    # <0100> EQUALVERIFY
        base + b"\x01\x80\x88",        # <80> EQUALVERIFY
        base + b"\x52\x53\xa5\x69",    # WITHIN [2, 3) VERIFY
        base + b"\xa8" + push(
            hashlib.sha256(b"\x02").digest()) + b"\x88",
        base + b"\x63\x6a\x67\x6a\x68\x51\x69",  # IF/ELSE RETURN
        base + b"\x91\x69\x00\x69",    # NOT VERIFY, OP_0 VERIFY
        base + b"\x91\x69\x6a",        # NOT VERIFY, RETURN
        # Non-DER in slot 3 of 3, then OP_0 BOOLAND VERIFY.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\x00\x9a\x69",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\x00\x9a\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + b"\x00\x9a\x69"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a both-failing consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x75\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: consumers succeeding on the false
    # result (OP_NOT VERIFY, OP_0 NUMEQUAL VERIFY) or
    # on both (OP_1 BOOLOR VERIFY); a consumer reading
    # what lay below the result (OP_1 before the form,
    # OP_SWAP OP_VERIFY verifies that element); a depth
    # compared with a constant
    # (the unknown base decides); a strict-DER second
    # slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            base + b"\x91\x69",
            base + b"\x00\x9c\x69",
            base + b"\x51\x9b\x69",
            b"\x51" + base + b"\x7c\x69",
            base + b"\x74\x51\x88\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x00\x9a\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_checksig_consumer_strict_der_rejects():
    # Round 84: the plain OP_CHECKMULTISIG consumer
    # simulation now follows a signature-checking
    # consumer. The result itself as the signature
    # (<key> OP_CHECKSIG OP_VERIFY, <key>
    # OP_CHECKSIGVERIFY): the true result b"\x01" is a
    # non-empty non-DER signature the BIP 66 encoding
    # check refuses, the false result b"" is the empty
    # signature that checks false. The result as the
    # public key (<sig> OP_SWAP OP_CHECKSIG OP_VERIFY):
    # neither canonical result can verify. A check on
    # pushed constants above the result leaves a known
    # false (empty signature, malformed key) or an
    # unknown placeholder; a verifying opcode on a
    # placeholder may fail or pass, so a later opcode
    # that necessarily fails the false case claims
    # either way (<sig> <key> OP_CHECKSIGVERIFY
    # OP_VERIFY, <sig> <key> OP_CHECKSIG OP_DROP
    # OP_VERIFY). Reproduced before the fix: every
    # rejecting form below verified as included at
    # pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        base + key + b"\xac\x69",      # result as sig, VERIFY
        base + key + b"\xad",          # result as sig, VERIFY form
        base + possible + b"\x7c\xac\x69",  # result as key
        base + possible + key + b"\xac\x75\x69",  # check dropped
        base + possible + key + b"\xad\x69",  # CHECKSIGVERIFY, VERIFY
        base + possible + key + b"\xac\x69\x69",  # VERIFY placeholder
        base + b"\x00" + key + b"\xac\x75\x69",  # empty-sig check
        base + possible + b"\x01\x02\xac\x75\x69",  # malformed key
        base + possible + key + b"\xac\x51\x88\x69",  # EQUALVERIFY ph.
        base + possible + key + b"\xac\xa8\x75\x69",  # hashed, dropped
        # Non-DER in slot 3 of 3, then result as signature.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae" + key + b"\xad",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + key + b"\xad\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + key + b"\xad"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a CHECKSIG consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x75\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a check whose outcome is discarded
    # before a consumer succeeding on the false result
    # (OP_NOT OP_VERIFY); the result as signature under
    # OP_NOT OP_VERIFY (the empty signature checks
    # false, negated true); a CHECKSIGVERIFY on pushed
    # constants with nothing after it reading the
    # result; a conditional on the unknown check
    # result whose untaken branch may survive
    # (round 88 forks it; OP_NOT of one is round
    # 87) or OP_1ADD on it (not followed); a
    # strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before activation
    # or unpinned.
    for script_sig in (
            base + possible + key + b"\xac\x75\x91\x69",
            base + key + b"\xac\x91\x69",
            base + possible + key + b"\xad\x51",
            base + possible + key + b"\xac\x63\x6a\x68\x51",
            base + possible + key + b"\xac\x8b\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae" + key + b"\xad",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_chained_checksig_strict_der_rejects():
    # Round 85: round 84 left a signature check's
    # unknown outcome as a placeholder of unknown
    # bytes, but that outcome is canonical -- b"\x01"
    # or b"" -- so a chained check reading it is
    # decidable the same way the bare multisig result
    # is: as a signature it is either the non-empty
    # non-DER b"\x01" the BIP 66 encoding check
    # refuses or the empty signature that checks
    # false, and as a public key neither canonical
    # form can verify. An OP_EQUAL result over an
    # unknown outcome is canonical the same way.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # Chained check, canonical result as signature.
        base + possible + key + b"\xac" + key + b"\xad",
        base + possible + key + b"\xac" + key + b"\xac\x69",
        # Chained check, canonical result as public key.
        base + possible + key + b"\xac" + possible
        + b"\x7c\xac\x69",
        # OP_EQUAL over the unknown outcome, then chained.
        base + possible + key + b"\xac\x51\x87" + key + b"\xad",
        # Canonical result duplicated as signature and key.
        base + possible + key + b"\xac\x76\xad",
        # Non-DER in slot 3 of 3, then a chained check.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac" + key + b"\xad",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + possible + key + b"\xac"
        + key + b"\xad\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + possible + key + b"\xac" + key + b"\xad"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a chained CHECKSIG "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x75\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a digest of the canonical result
    # read as a signature (unknown bytes again); the
    # chained check discarded before a consumer
    # succeeding on the false result (OP_NOT
    # OP_VERIFY); a conditional on the canonical
    # result whose untaken branch may survive
    # (round 88 forks it; OP_NOT of one is round
    # 87) or OP_1ADD on it (not followed); a
    # strict-DER second slot under the chained check;
    # a necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            base + possible + key + b"\xac\xa8" + key + b"\xad",
            base + possible + key + b"\xac" + key
            + b"\xac\x75\x91\x69",
            base + possible + key + b"\xac\x63\x6a\x68\x51",
            base + possible + key + b"\xac\x8b\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac" + key + b"\xad",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_multisig_consumer_strict_der_rejects():
    # Round 86: the plain form's consumer simulation
    # stopped at a second multisig, but a consumer whose
    # counts are simulated constants pops exactly its
    # dummy, signatures, counts and keys, so every slot
    # is decidable the same way round 84's check was:
    # the result as a required signature (true result
    # is a non-empty non-DER signature the BIP 66
    # encoding check refuses, false result is the empty
    # signature that cannot match), the result as a key
    # (neither canonical result can verify), the result
    # as the key count (false result is a count of 0
    # under a signature count of 1, which fails
    # execution), a canonical unknown result in a
    # signature slot, a 0-of-0 consumer verified before
    # the result, or an undecidable consumer above the
    # result verified or dropped before it. Reproduced
    # before the fix: every rejecting form below
    # verified as included at pinned mainnet height
    # 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # Result as the required signature of a 1-of-1.
        base + b"\x6b\x00\x6c\x51" + key + b"\x51\xaf",
        base + b"\x6b\x00\x6c\x51" + key + b"\x51\xae\x69",
        # Result as the only key of a 1-of-1.
        base + b"\x6b\x00" + possible + b"\x51\x6c\x51\xaf",
        # 0-of-0 consumer verified before the result.
        base + b"\x00\x00\x00\xae\x69\x69",
        # Undecidable consumer above the result, verified
        # or dropped before the result is verified.
        base + b"\x00" + possible + b"\x51" + key
        + b"\x51\xaf\x69",
        base + b"\x00" + possible + b"\x51" + key
        + b"\x51\xae\x75\x69",
        # Canonical unknown result in a signature slot.
        base + possible + key + b"\xac\x6b\x00\x6c\x51"
        + key + b"\x51\xaf",
        # Result as the key count under a count of 1.
        base + b"\x6b\x00" + possible + b"\x51" + key
        + b"\x6c\xae\x69",
        # Non-DER in slot 3 of 3, then a multisig consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + b"\x6b\x00\x6c\x51" + key + b"\x51\xaf",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\x6b\x00\x6c\x51" + key
        + b"\x51\xaf\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    # On pinned Signet at a low height BIP 66 already
    # binds; embed_anchor refuses to build it.
    consumed = base + b"\x6b\x00\x6c\x51" + key + b"\x51\xaf"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a multisig consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72's execution reading, era pinned).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x75\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: the result as a signature under
    # OP_NOT OP_VERIFY (the empty signature cannot
    # match, negated true); the result as the signature
    # count (a count of 0 needs no signature and checks
    # true); a digest of a canonical unknown result in
    # a signature slot (unknown bytes again); a
    # canonical unknown result as the key count (counts
    # not simulated constants stay unread); a
    # strict-DER second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            base + b"\x6b\x00\x6c\x51" + key
            + b"\x51\xae\x91\x69",
            base + b"\x6b\x00" + possible + b"\x6c" + key
            + b"\x51\xae\x69",
            base + possible + key + b"\xac\xa8\x6b\x00\x6c\x51"
            + key + b"\x51\xaf",
            base + possible + key + b"\xac\x6b\x00" + possible
            + b"\x51" + key + b"\x6c\xae\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + b"\x6b\x00\x6c\x51" + key + b"\x51\xaf",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_canonical_numeric_strict_der_rejects():
    # Round 87: a canonical unknown result (round 85) is
    # 0 or 1, so a numeric consumer of one is decidable
    # over that pair, but the simulation read it as an
    # unknown-bytes placeholder: OP_2 OP_NUMEQUALVERIFY,
    # OP_2 OP_EQUALVERIFY, OP_0 OP_BOOLAND OP_VERIFY,
    # OP_NOT / OP_ABS / OP_SIZE of one then OP_2
    # OP_NUMEQUALVERIFY, and OP_WITHIN over [2, 3) all
    # fail either way yet claimed nothing. Reproduced
    # before the fix: every rejecting form below verified
    # as included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    # Result to the alt stack, then a canonical unknown
    # result alone on the main stack.
    canon = base + b"\x6b" + possible + key + b"\xac"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        canon + b"\x52\x9d",          # OP_2 NUMEQUALVERIFY
        canon + b"\x52\x88",          # OP_2 EQUALVERIFY
        canon + b"\x52\x87\x69",      # OP_2 EQUAL VERIFY
        canon + b"\x00\x9a\x69",      # OP_0 BOOLAND VERIFY
        canon + b"\x51\x9b\x00\x88",  # OP_1 BOOLOR, = 0?
        canon + b"\x91\x52\x9d",      # OP_NOT, then = 2?
        canon + b"\x90\x52\x9d",      # OP_ABS, then = 2?
        canon + b"\x92\x52\x9d",      # OP_0NOTEQUAL, = 2?
        canon + b"\x82\x52\x9d",      # OP_SIZE, then = 2?
        canon + b"\x52\x53\xa5\x69",  # WITHIN [2, 3) VERIFY
        canon + b"\x00\x52\xa5\x00\x88",  # WITHIN [0, 2), = 0?
        canon + b"\x51\xa3\x52\x9d",  # OP_1 MIN, then = 2?
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + b"\x6b" + possible + key + b"\xac\x52\x9d",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + canon + b"\x52\x9d\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = canon + b"\x52\x9d"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a canonical-numeric "
            "consumer carries a non-DER signature in a "
            "later slot")
    # The same form inside a nested P2WSH witnessScript
    # rejects on the witness path too (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a comparison the canonical result may
    # pass (OP_1 / OP_0 OP_NUMEQUALVERIFY); a result set
    # leaving {0, 1} compared where it may pass
    # (OP_1ADD / OP_1 OP_ADD, then OP_2
    # OP_NUMEQUALVERIFY -- round 115 reads the bounded
    # result, so the OP_3 form that stood here now
    # rejects); a digest of
    # the canonical result compared against its own
    # length (round 104 reads its length, so the
    # OP_2 OP_NUMEQUALVERIFY form that stood here now
    # rejects; equality at 32 bytes stays undecided);
    # a conditional testing it; a strict-DER second slot
    # under the consumer; a necessarily unexecuted
    # branch; and the form before activation or unpinned.
    for script_sig in (
            canon + b"\x51\x9d",
            canon + b"\x00\x9d",
            canon + b"\x8b\x52\x9d",
            canon + b"\x51\x93\x52\x9d",
            canon + b"\xa8\x20" + bytes(32)
            + b"\x87\x51\x93\x75\x51\x69\x6c\x51\x69",
            canon + b"\x63\x6a\x68\x51",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + b"\x6b" + possible + key + b"\xac\x52\x9d",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_unknown_conditional_strict_der_rejects():
    # Round 88: a conditional testing an element whose
    # truthiness the consumer simulation cannot decide --
    # a canonical unknown result (round 85), a digest of
    # one (unknown bytes), or a depth element at offset 0
    # (round 82) -- claimed nothing, although the branch
    # taken is the only unknown: when both branches
    # necessarily fail the false case, the following code
    # fails it either way. Reproduced before the fix:
    # every rejecting form below verified as included at
    # pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    # Result to the alt stack, then a canonical unknown
    # result alone on the main stack.
    canon = base + b"\x6b" + possible + key + b"\xac"
    both_return = b"\x63\x6a\x67\x6a\x68"  # IF RETURN ELSE RETURN ENDIF

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        canon + both_return,
        # OP_NOTIF swaps the branches; both still return.
        canon + b"\x64\x6a\x67\x6a\x68",
        # Both branches verify a known false.
        canon + b"\x63\x00\x69\x67\x00\x69\x68",
        # Taken branch returns; untaken falls through to
        # verifying the false result itself.
        canon + b"\x63\x6a\x68\x6c\x69",
        # Both branches leave a known true, dropped before
        # verifying the false result.
        canon + b"\x63\x51\x67\x51\x68\x75\x6c\x69",
        # A digest of the canonical result: unknown bytes,
        # truthiness still either way.
        canon + b"\xa8" + both_return,
        # A depth element at offset 0: zero or positive.
        base + b"\x6b\x74" + both_return,
        # Nested unknown conditionals, every leaf returns.
        canon + b"\x63" + possible + key + b"\xac"
        + both_return + b"\x67\x6a\x68",
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + b"\x6b" + possible + key + b"\xac" + both_return,
        # Inside a branch that necessarily executes.
        b"\x51\x63" + canon + both_return + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = canon + both_return
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an unknown-conditional "
            "consumer carries a non-DER signature in a "
            "later slot")
    # The same form inside a nested P2WSH witnessScript
    # rejects on the witness path too (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a branch the false case may survive
    # (one returning branch, then a known true; both
    # branches leaving a verified true); a strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before activation
    # or unpinned.
    for script_sig in (
            canon + b"\x63\x6a\x68\x51",
            canon + b"\x63\x51\x67\x51\x68\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + b"\x6b" + possible + key + b"\xac"
            + both_return,
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_unknown_ifdup_strict_der_rejects():
    # Round 89: OP_IFDUP on an element whose truthiness
    # the consumer simulation cannot decide -- a canonical
    # unknown result (round 85), a digest of one (unknown
    # bytes), or a depth element at offset 0 (round 82) --
    # claimed nothing, although whether it duplicates is
    # the only unknown: when every fork necessarily fails
    # the false case, the following code fails it either
    # way. Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet height
    # 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    # A canonical unknown result above the multisig result.
    canon = base + possible + key + b"\xac"
    # Result to the alt stack, canonical result alone.
    alone = base + b"\x6b" + possible + key + b"\xac"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # Duplicated b"\x01" verified twice, then the
        # false result; unduplicated b"" verified at once.
        canon + b"\x73\x69\x69\x69",
        # A digest of the canonical result: unknown bytes,
        # duplicated or not, a known false is verified.
        alone + b"\xa8\x73\x69\x00\x69",
        # A depth element at offset 0: an unknown positive
        # value duplicated, or the zero b"" verified.
        base + b"\x6b\x74\x73\x69\x69\x00\x69",
        # Nested OP_IFDUP on the canonical result.
        canon + b"\x73\x73\x69\x69\x69\x69",
        # OP_IFDUP feeding a conditional returning in both
        # branches (round 88 composition).
        canon + b"\x73\x75\x63\x6a\x67\x6a\x68",
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac\x73\x69\x69\x69",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + canon + b"\x73\x69\x69\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = canon + b"\x73\x69\x69\x69"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an unknown-OP_IFDUP "
            "consumer carries a non-DER signature in a "
            "later slot")
    # The same form inside a nested P2WSH witnessScript
    # rejects on the witness path too (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a fork the false case may survive
    # (duplicated b"\x01" verified, then a known true; a
    # digest verified, then a known true); a strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before activation
    # or unpinned.
    for script_sig in (
            canon + b"\x73\x69\x51",
            alone + b"\xa8\x73\x69\x51",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x73\x69\x69\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_timelock_consumer_strict_der_rejects():
    # Round 90: a timelock consumer after the plain form
    # claimed nothing, although OP_CHECKLOCKTIMEVERIFY /
    # OP_CHECKSEQUENCEVERIFY only peek at the top element:
    # enforced (BIP 65 / BIP 112) each either fails the
    # script outright or leaves the stack exactly as it
    # was, and unenforced each is a NOP that also leaves
    # it -- so following code that necessarily fails the
    # false case fails it either way, whatever the
    # transaction's locktime, sequence or version, and
    # whatever the peeked argument is. Reproduced before
    # the fix: every rejecting form below verified as
    # included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    # A canonical unknown result above the multisig result.
    canon = base + possible + key + b"\xac"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # The peek leaves the false result for OP_VERIFY,
        # or fails the script itself first.
        base + b"\xb1\x69",   # CLTV VERIFY
        base + b"\xb2\x69",   # CSV VERIFY
        base + b"\xb1\xb2\xb1\x69",
        # A known negative argument: enforced, the peek
        # fails; unenforced, it is dropped and the false
        # result is verified.
        base + b"\x4f\xb1\x75\x69",
        base + b"\x4f\xb2\x75\x69",
        # A canonical unknown result peeked, verified
        # (may pass or fail), then the false result.
        canon + b"\xb1\x69\x69",
        # A depth element at offset 0 peeked and dropped,
        # then a known false verified.
        base + b"\x6b\x74\xb2\x75\x00\x69",
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae\xb1\x69",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + base + b"\xb2\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = base + b"\xb1\x69"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a timelock consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH witnessScript
    # rejects on the witness path too (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a peek the false case may survive
    # (the result dropped after it, then a known true
    # verified; the peek alone at the end); a strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before activation
    # or unpinned.
    for script_sig in (
            base + b"\xb1\x75\x51\x69",
            base + b"\xb1",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\xb1\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_canonical_count_strict_der_rejects():
    # Round 91: a multisig consumer whose count was a
    # canonical unknown result claimed nothing, although
    # the count is 0 or 1 and that is the only unknown:
    # forking over every assignment (round 88's budget)
    # decides it -- a canonical key count under a
    # signature count of 1 either fails execution (a
    # count of 0) or leaves an unknown result the
    # following verifiers refuse in the false case, a
    # canonical signature count under one key either
    # needs no signature (the element below it becomes
    # the dummy and a known false is verified next) or
    # one, and both counts canonical fork in turn, the
    # key count first and then the signature count its
    # layout locates. Reproduced before the fix: every
    # rejecting form below verified as included at
    # pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    # A canonical unknown result above the multisig result.
    canon = base + possible + key + b"\xac"
    # The canonical result restored as the key count of
    # a consumer requiring one signature, or none.
    key_count = canon + b"\x6b\x00" + possible + b"\x51" \
        + key + b"\x6c"
    key_count_0 = canon + b"\x6b\x00\x00" + key + b"\x6c"
    # The canonical result restored as the signature
    # count under one key.
    sig_count = canon + b"\x6b\x00" + possible + b"\x6c" \
        + key + b"\x51"
    # Both counts canonical: the signature count
    # restored from the alt stack, the key count a
    # second check's result on top.
    both_counts = canon + b"\x6b\x00" + possible + b"\x6c" \
        + key + possible + key + b"\xac"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # Canonical key count: a count of 0 under a
        # signature count of 1 fails execution, a count
        # of 1 leaves an unknown result; either way the
        # two verifiers refuse the false case.
        key_count + b"\xae\x69\x69",
        key_count + b"\xaf\x69",
        # No signature required either way: the consumer
        # result is true under both counts.
        key_count_0 + b"\xae\x69\x69",
        # Canonical signature count under one key.
        sig_count + b"\xae\x69\x69",
        sig_count + b"\xaf\x69",
        # Both counts canonical, forked in turn.
        both_counts + b"\xae\x69\x69",
        both_counts + b"\xaf\x69",
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac\x6b\x00" + possible
        + b"\x51" + key + b"\x6c\xae\x69\x69",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + key_count + b"\xae\x69\x69\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = key_count + b"\xae\x69\x69"
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a canonical-count "
            "consumer carries a non-DER signature in a "
            "later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a fork the false case may survive
    # (one verifier where two are needed, a negated
    # consumer result, the consumer result dropped
    # before a known true is verified); a strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned. (A digest of a canonical
    # unknown result as the key count stood here as
    # unknown bytes unread; round 104 reads its exact
    # length and it now rejects.)
    for script_sig in (
            key_count + b"\xae\x69",
            key_count + b"\xae\x91\x69",
            key_count_0 + b"\xae\x75\x51\x69",
            sig_count + b"\xae\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x6b\x00" + possible
            + b"\x51" + key + b"\x6c\xae\x69\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_depth_slot_strict_der_rejects():
    # Round 92: a depth element in a signature or key
    # slot claimed nothing, although the 1,000-element
    # combined stack limit bounds its value, so its
    # script-number encoding is at most two bytes
    # whatever the unknown base: as a key it can never
    # verify (neither the 33- nor the 65-byte form),
    # and as a signature it is empty (offset 0 with an
    # empty base) or non-empty non-DER the encoding
    # check refuses, known non-empty at offset >= 1 --
    # exactly the canonical unknown result's readings.
    # The consumer sits inside a conditional testing a
    # canonical unknown result, where exact stack
    # tracking is lost and the false-result simulation
    # (round 88's fork; the other branch returns) is
    # the only reading. Reproduced before the fix:
    # every rejecting form below verified as included
    # at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    # A canonical unknown result above the multisig
    # result, tested by a conditional whose other
    # branch returns.
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # Depth element as a CHECKSIG signature (known
        # non-empty non-DER at offset >= 1) or key
        # (never verifies), plain and VERIFY forms.
        wrap(b"\x74" + key + b"\xac\x69\x69"),
        wrap(b"\x74" + key + b"\xad\x69"),
        wrap(possible + b"\x74\xac\x69\x69"),
        wrap(possible + b"\x74\xad\x69"),
        # Depth at offset 0 as the signature: empty or
        # non-empty non-DER, either way a known false
        # (the result restored from the alt stack is
        # verified next) or a VERIFY failure.
        wrap(b"\x6b\x74" + key + b"\xac\x6c\x69\x69"),
        wrap(b"\x6b\x74" + key + b"\xad\x6c\x69"),
        # Depth element as a multisig key: the only
        # key, one of two keys under two signatures
        # (too few possibly-matching keys), and one
        # of two keys under one signature (the
        # consumer result stays unknown and the two
        # verifiers refuse the false case).
        wrap(b"\x00" + possible + b"\x51\x74\x51\xae\x69\x69"),
        wrap(b"\x00" + possible + possible + b"\x52\x74"
             + key + b"\x52\xae\x69\x69"),
        wrap(b"\x00" + possible + b"\x51\x74"
             + key + b"\x52\xae\x69\x69"),
        wrap(b"\x00" + possible + b"\x51\x74\x51\xaf\x69"),
        # Depth element as a multisig signature: first
        # slot (known non-empty non-DER, refused where
        # reached), second slot, VERIFY form, and
        # offset 0.
        wrap(b"\x00\x74\x51" + key + b"\x51\xae\x69\x69"),
        wrap(b"\x00" + possible + b"\x74\x52"
             + key + key + b"\x52\xae\x69\x69"),
        wrap(b"\x00" + possible + b"\x74\x52"
             + key + key + b"\x52\xaf\x69"),
        wrap(b"\x6b\x00\x74\x51" + key
             + b"\x51\xae\x6c\x69\x69"),
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53" \
            + key + key + key + b"\x53\xae" \
            + possible + key + b"\xac\x63\x74" + key \
            + b"\xac\x69\x69\x67\x6a\x68",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + wrap(b"\x74" + key + b"\xac\x69\x69")
        + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(b"\x00" + possible + b"\x74\x52"
                    + key + key + b"\x52\xae\x69\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a depth-slot consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a depth element as a multisig
    # count (its value is the unknown base plus the
    # offset, not 0-or-1); a consumer result and the
    # multisig result both dropped before a known
    # true is verified; a digest of a depth element
    # as the signature with one verifier (unknown
    # bytes again; round 97 reads the two-verifier
    # form); one verifier where two are needed under
    # the 1-of-2 depth-key consumer; a strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            wrap(b"\x00" + possible + b"\x51" + key
                 + b"\x74\xae\x69\x69"),
            wrap(b"\x00" + possible
                 + b"\x51\x74\x51\xae\x75\x75\x51\x69"),
            wrap(b"\x74\xa8" + key + b"\xac\x69"),
            wrap(b"\x00" + possible + b"\x51\x74"
                 + key + b"\x52\xae\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63\x74" + key
            + b"\xac\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_depth_count_strict_der_rejects():
    # Round 93: a depth element as a multisig count
    # claimed nothing, although its value is the
    # unknown base (never negative) plus its offset,
    # so the offset alone can put it past the legal
    # range: a key count at offset >= 21 necessarily
    # exceeds the 20-key limit, and a signature count
    # at an offset past the known key count
    # necessarily exceeds it -- either fails execution
    # whatever the base. The consumer sits inside a
    # conditional testing a canonical unknown result,
    # where exact stack tracking is lost and the
    # false-result simulation (round 88's fork; the
    # other branch returns) is the only reading.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # Depth element as the key count at offset 21
        # (the result plus twenty pushes below it):
        # necessarily past the 20-key limit, plain and
        # VERIFY forms.
        wrap(b"\x00" * 20 + b"\x74\xae\x69\x69"),
        wrap(b"\x00" * 20 + b"\x74\xaf\x69"),
        # Depth element as the signature count past
        # the known key count: offset 2 under one key,
        # offset 3 under two keys, VERIFY form.
        wrap(b"\x00\x74" + key + b"\x51\xae\x69\x69"),
        wrap(b"\x00\x00\x74" + key + key
             + b"\x52\xae\x69\x69"),
        wrap(b"\x00\x74" + key + b"\x51\xaf\x69"),
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53" \
            + key + key + key + b"\x53\xae" \
            + possible + key + b"\xac\x63" \
            + b"\x00\x74" + key + b"\x51\xae\x69\x69" \
            + b"\x67\x6a\x68",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + wrap(b"\x00\x74" + key
                           + b"\x51\xae\x69\x69")
        + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(b"\x00\x74" + key + b"\x51\xae\x69\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a depth-count consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a depth key count at offset 20
    # and a depth signature count at an offset equal
    # to the key count (a legal value remains for
    # some base, and the consumer's result is dropped
    # -- round 118 materializes its dummy slot below
    # the simulated stack, so verifying that result
    # now rejects); a depth count at a small offset; a
    # strict-DER second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            wrap(b"\x00" * 19 + b"\x74\xae\x69\x69"),
            wrap(b"\x00\x74" + key + key
                 + b"\x52\xae\x75\x51\x69"),
            wrap(b"\x00" + possible + b"\x51" + key
                 + b"\x74\xae\x69\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63\x00\x74"
            + key + b"\x51\xae\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_depth_unary_strict_der_rejects():
    # Round 94: a unary numeric consumer of a depth
    # element claimed nothing, although the value is
    # the unknown base (never negative) plus its
    # offset, so most unary readings are exact:
    # OP_1ADD / OP_1SUB shift the offset (OP_1SUB only
    # at offset >= 1, where the result stays a depth
    # form), OP_ABS is the element itself, and
    # OP_NOT / OP_0NOTEQUAL are known at offset >= 1
    # (necessarily positive) and canonical unknown
    # at offset 0 (the base decides zero or positive).
    # OP_NEGATE stays unread. The consumer sits inside
    # a conditional testing a canonical unknown
    # result, where exact stack tracking is lost and
    # the false-result simulation (round 88's fork;
    # the other branch returns) is the only reading.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # OP_NOT of a depth at offset 1 is a known
        # false; OP_0NOTEQUAL of one is a known true
        # verified before the result.
        wrap(b"\x74\x91\x69\x69"),
        wrap(b"\x74\x92\x69\x69"),
        # OP_ABS leaves the depth element itself.
        wrap(b"\x74\x90\x91\x69"),
        # OP_1ADD shifts the offset: twenty increments
        # put a depth at offset 1 past the 20-key
        # limit as a multisig key count (round 93).
        wrap(b"\x74" + b"\x8b" * 20 + b"\xae\x69\x69"),
        # OP_1SUB shifts it back: offset 0 is
        # undecided, and a conditional on it returning
        # in both branches fails either way.
        wrap(b"\x74\x8c\x63\x6a\x67\x6a\x68"),
        wrap(b"\x74\x8b\x8c\x91\x69"),
        # OP_NOT of a depth at offset 0 is canonical
        # unknown: its verifier may pass, then a known
        # false verifier fails either way.
        wrap(b"\x75\x74\x91\x69\x00\x69"),
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac\x63\x74\x91\x69\x69"
        + b"\x67\x6a\x68",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + wrap(b"\x74\x91\x69\x69") + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(b"\x74\x91\x69\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a depth-unary consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: OP_NEGATE of a depth element at
    # offset 0 (zero or negative, as the base
    # decides) and OP_1SUB of one at offset 0;
    # nineteen increments leaving a key count at
    # offset 20, where a legal value remains for
    # some base; a strict-DER second slot under the
    # consumer; a necessarily unexecuted branch; and
    # the form before activation or unpinned.
    for script_sig in (
            wrap(b"\x75\x74\x8f\x69"),
            wrap(b"\x75\x74\x8c\x69"),
            wrap(b"\x74" + b"\x8b" * 19 + b"\xae\x69\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63\x74\x91\x69\x69"
            + b"\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_depth_binary_strict_der_rejects():
    # Round 95: a binary numeric consumer of a depth
    # element claimed nothing, although the value is
    # the unknown base (never negative, the same base
    # for every depth element) plus its offset, so
    # most binary readings are exact where the offset
    # decides: adding a constant or subtracting one
    # shifts the offset, subtracting one depth
    # element from another cancels the base, a
    # comparison against a constant or a canonical
    # unknown result is known past the offset and
    # canonical unknown otherwise, OP_BOOLAND /
    # OP_BOOLOR follow truthiness, and OP_MIN /
    # OP_MAX keep the operand the offset decides.
    # OP_ADD of two depth elements, a constant minus
    # a depth element, and a minimum or maximum the
    # offset does not decide stay unread. The
    # consumer sits inside a conditional testing a
    # canonical unknown result, where exact stack
    # tracking is lost and the false-result
    # simulation (round 88's fork; the other branch
    # returns) is the only reading. Reproduced
    # before the fix: every rejecting form below
    # verified as included at pinned mainnet height
    # 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # Depth (offset 1) plus 0 is the depth element
        # itself; OP_NOT of it is a known false.
        wrap(b"\x74\x00\x93\x91\x69"),
        # Depth minus depth cancels the shared base:
        # offset 1 minus offset 2 is -1, whose OP_NOT
        # is a known false.
        wrap(b"\x74\x74\x94\x91\x69"),
        # A depth at offset 1 is necessarily >= 1 and
        # necessarily != 0.
        wrap(b"\x74\x51\xa2\x69\x69"),
        wrap(b"\x74\x00\x9d"),
        # OP_MIN keeps the constant, OP_MAX keeps the
        # depth element, where the offset decides.
        wrap(b"\x74\x51\xa3\x69\x69"),
        wrap(b"\x74\x51\xa4\x91\x69"),
        # A necessarily positive depth element
        # OP_BOOLAND 0 is a known false.
        wrap(b"\x74\x00\x9a\x69"),
        # Adding 20 shifts the offset past the 20-key
        # limit as a multisig key count (round 93).
        wrap(b"\x74\x01\x14\x93\xae\x69\x69"),
        # Subtracting 1 shifts it to offset 0, whose
        # conditional returning in both branches
        # fails either way.
        wrap(b"\x74\x51\x94\x63\x6a\x67\x6a\x68"),
        # A canonical unknown result (0 or 1) is
        # necessarily < a depth at offset 2, so
        # canonical >= depth is a known false.
        wrap(possible + key + b"\xac\x74\xa2\x69"),
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac\x63\x74\x00\x9d"
        + b"\x67\x6a\x68",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + wrap(b"\x74\x00\x9d") + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(b"\x74\x00\x9d")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a depth-binary consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: doubling a depth element five
    # times (coefficient 32, past the two-byte
    # affine bound, round 100) and a constant minus
    # a depth element leaving a negated element at
    # offset 0 (zero or negative, as the base
    # decides); a minimum or maximum the offset
    # does not decide; a depth element
    # OP_NUMEQUALVERIFY 1, which some base satisfies;
    # a strict-DER second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            # Round 117 reads the affine verify, so
            # the boundary is survival: the result
            # dropped, a known true verified.
            wrap(b"\x74\x52\x94\x69\x75\x51\x69"),
            wrap(b"\x75\x51\x74\x94\x69"),
            wrap(b"\x74\x52\xa3\x75\x51\x69"),
            wrap(b"\x74\x52\xa4\x75\x51\x69"),
            wrap(b"\x74\x51\x9d"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63\x74\x00\x9d"
            + b"\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_depth_within_strict_der_rejects():
    # Round 96: OP_WITHIN with a depth element among
    # its operands claimed nothing, although the value
    # is the unknown base (never negative, the same
    # base for every depth element) plus its offset,
    # so each operand is affine in the base and
    # min <= x < max is decidable exactly: known
    # where no non-negative base satisfies it or its
    # negation, canonical unknown where some base
    # satisfies each. Correlated depth bounds decide
    # (x at offset 1 is never in [offset 2, offset 3),
    # always in [0, offset 3)); an operand of unknown
    # bytes still claims nothing, and an oversized
    # known operand fails its case whatever the
    # others are. The consumer sits inside a
    # conditional testing a canonical unknown result,
    # where exact stack tracking is lost and the
    # false-result simulation (round 88's fork; the
    # other branch returns) is the only reading.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # A depth at offset 1 is necessarily >= 1, so
        # never in [0, 1).
        wrap(b"\x74\x00\x51\xa5\x69"),
        # Correlated depth bounds: x at offset 1 is
        # below the minimum at offset 2, whatever the
        # shared base.
        wrap(b"\x74\x74\x74\xa5\x69"),
        # A depth at offset 1 is always in
        # [0, offset 3); verifying that true result
        # and then the false result fails either way.
        wrap(b"\x74\x00\x74\xa5\x69\x69"),
        # A canonical unknown maximum (0 or 1) never
        # exceeds a depth at offset 1.
        wrap(b"\x74\x00" + possible + key + b"\xac\xa5\x69"),
        # A canonical unknown x (0 or 1) is below a
        # depth minimum at offset 2.
        wrap(possible + key + b"\xac\x74\x74\xa5\x69"),
        # A constant x below a depth minimum.
        wrap(b"\x51\x74\x74\xa5\x69"),
        # An oversized known operand fails the case
        # whatever the depth operand is.
        wrap(b"\x74\x05\x01\x00\x00\x00\x00\x51\xa5"),
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac\x63\x74\x00\x51\xa5\x69"
        + b"\x67\x6a\x68",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + wrap(b"\x74\x00\x51\xa5\x69")
        + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(b"\x74\x00\x51\xa5\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a depth-WITHIN consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a WITHIN some base satisfies and
    # another does not (a depth at offset 1 in
    # [0, 2) exactly when the base is 0); an operand
    # of unknown bytes (an OP_IFDUP depth element;
    # the digest operand that stood here is read by
    # its exact length since round 104 and now
    # rejects); a strict-DER second slot under the
    # consumer; a necessarily unexecuted branch; and
    # the form before activation or unpinned.
    for script_sig in (
            wrap(b"\x74\x00\x52\xa5\x69"),
            wrap(b"\x75\x74\x73\x00\x51\xa5\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63\x74\x00\x51\xa5\x69"
            + b"\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_depth_hash_size_strict_der_rejects():
    # Round 97: a hash or OP_SIZE consumer of a
    # depth element claimed nothing, although both
    # readings are exact where they need to be.
    # The depth element's encoding is at most two
    # bytes (round 92), so a hash opcode on it
    # always runs and leaves unknown bytes, a
    # placeholder exactly as a canonical unknown
    # result's digest is (round 85): dropped, or
    # verified on assumed passing, before the
    # false result is verified, it fails the false
    # case either way. OP_SIZE of a depth element
    # is forked over the sizes its minimal
    # encoding can have -- the value is the
    # unknown base (never negative) plus the
    # offset, bounded by the 1,000-element stack
    # limit, so the size is 0, 1 or 2 at offset 0,
    # 1 or 2 at offset 1..127 and known 2 at
    # offset >= 128 -- claiming only when every
    # fork necessarily fails the false case; and
    # OP_SIZE of unknown bytes (a digest) pushes
    # unknown bytes the same way. The consumer
    # sits inside a conditional testing a
    # canonical unknown result, where exact stack
    # tracking is lost and the false-result
    # simulation (round 88's fork; the other
    # branch returns) is the only reading.
    # Reproduced before the fix: every rejecting
    # form below verified as included at pinned
    # mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # OP_NOT of the size of a depth at offset 1
        # (size 1 or 2) is a known false.
        wrap(b"\x74\x82\x91\x69"),
        # The size is never 3, at offset 1 or at
        # offset 0 (the result dropped first).
        wrap(b"\x74\x82\x53\x9d"),
        wrap(b"\x75\x74\x82\x53\x9d"),
        # The size of the size is 1; verifying it,
        # the size and the depth leaves the false
        # result to verify.
        wrap(b"\x74\x82\x82\x51\x9d\x69\x69\x69"),
        # The size bytes (b"\x01" or b"\x02") never
        # equal b"\x03", and negating the size
        # leaves a known non-zero.
        wrap(b"\x74\x82\x53\x88"),
        wrap(b"\x74\x82\x8f\x69\x69\x69"),
        # A digest of a depth element, dropped or
        # verified on assumed passing, before the
        # false result is verified; and the size
        # of that digest dropped the same way.
        wrap(b"\x74\xa8\x75\x69"),
        wrap(b"\x74\xa8\x69\x69"),
        wrap(b"\x74\xa8\x82\x75\x75\x69"),
        # Non-DER in slot 3 of 3, then the same consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac\x63\x74\x82\x91\x69"
        + b"\x67\x6a\x68",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + wrap(b"\x74\x82\x91\x69") + b"\x68\x51",
    ]
    # Every hash opcode reads the same way.
    rejecting += [
        wrap(b"\x74" + bytes([opcode]) + b"\x75\x69")
        for opcode in (0xA6, 0xA7, 0xA9, 0xAA)]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(b"\x74\x82\x91\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a depth hash/size "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a size some base makes 2 under
    # OP_NUMEQUALVERIFY, which may pass with
    # nothing after it failing the false case; a
    # digest of a depth element as a signature,
    # which may be strict DER and may verify;
    # OP_NEGATE of a depth element at offset 0; a
    # strict-DER
    # second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            wrap(b"\x74\x82\x52\x9d"),
            wrap(b"\x74\xa8" + key + b"\xac\x69"),
            wrap(b"\x75\x74\x8f\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63\x74\x82\x91\x69"
            + b"\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why



def test_anchor_checkmultisig_negdepth_strict_der_rejects():
    # Round 98: OP_NEGATE of a depth element claimed
    # nothing, although the negated element is exact
    # affine arithmetic in the same unknown base:
    # ("negdepth", offset) is the negated base minus
    # the offset, so every consumer of a depth
    # element reads it -- unary shifts, OP_ABS,
    # OP_NOT and OP_0NOTEQUAL, comparisons and
    # OP_WITHIN over affine operands, OP_ADD /
    # OP_SUB cancelling the base where the
    # coefficients cancel (a depth plus a negated
    # element is the known offset difference, a
    # constant minus a depth element is a negated
    # form), OP_MIN / OP_MAX keeping the operand
    # the sign decides, hash and OP_SIZE by the
    # same two-byte magnitude, a signature or key
    # slot as in round 92, and a necessarily
    # negative multisig count or OP_PICK / OP_ROLL
    # index failing execution outright. The
    # consumer sits inside a conditional testing a
    # canonical unknown result, where exact stack
    # tracking is lost and the false-result
    # simulation (round 88's fork; the other branch
    # returns) is the only reading. Reproduced
    # before the fix: every rejecting form below
    # verified as included at pinned mainnet height
    # 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # A negated element at offset 1 is known
        # non-zero: verifying it leaves the false
        # result to verify, and OP_NOT of it is a
        # known false.
        wrap(b"\x74\x8f\x69\x69"),
        wrap(b"\x74\x8f\x91\x69"),
        # OP_ABS returns the depth form, a second
        # OP_NEGATE the depth form, OP_0NOTEQUAL a
        # known true, OP_1SUB a negated element at
        # offset 2, and OP_1ADD of one at offset 2
        # a negated element at offset 1.
        wrap(b"\x74\x8f\x90\x69\x69"),
        wrap(b"\x74\x8f\x8f\x69\x69"),
        wrap(b"\x74\x8f\x92\x75\x69"),
        wrap(b"\x74\x8f\x8c\x69\x69"),
        wrap(b"\x51\x74\x8f\x8b\x69\x69\x69"),
        # A constant minus a depth element is a
        # negated form.
        wrap(b"\x51\x74\x94\x69\x69"),
        # The base cancels: a depth element plus a
        # negated one, and a negated element minus
        # a negated one, are known constants.
        wrap(b"\x74\x74\x8f\x93\x00\x9d"),
        wrap(b"\x74\x8f\x74\x93\x51\x9d\x69"),
        wrap(b"\x74\x8f\x74\x8f\x94\x52\x9d"),
        # Comparisons: a negated element is below
        # zero, never at or above it, below a depth
        # element, and never bytewise equal to one
        # at a positive offset.
        wrap(b"\x74\x8f\x00\x9f\x75\x69"),
        wrap(b"\x74\x8f\x00\xa2\x69"),
        wrap(b"\x74\x74\x8f\x9f\x69"),
        wrap(b"\x74\x74\x8f\x88"),
        # OP_BOOLAND follows the known truthiness.
        wrap(b"\x74\x8f\x51\x9a\x75\x69"),
        # OP_MIN / OP_MAX keep the operand the sign
        # decides, against a constant and against
        # a depth element.
        wrap(b"\x74\x8f\x00\xa3\x69\x69"),
        wrap(b"\x74\x8f\x00\xa4\x91\x69\x69"),
        wrap(b"\x74\x74\x8f\xa3\x69\x69"),
        # OP_WITHIN: a negated element is never in
        # [0, 1), and an interval between two
        # negated bounds in the wrong order is
        # empty for every base.
        wrap(b"\x74\x8f\x00\x51\xa5\x69"),
        wrap(b"\x00\x74\x8f\x74\x8f\xa5\x69"),
        # Hash and OP_SIZE read the same two-byte
        # magnitude.
        wrap(b"\x74\x8f\xa8\x75\x69"),
        wrap(b"\x74\x8f\x82\x91\x69"),
        # A necessarily negative key count, and a
        # necessarily negative signature count.
        wrap(b"\x74\x8f\xae\x69"),
        wrap(b"\x00\x74\x8f" + key + b"\x51\xae\x69"),
        # A necessarily negative OP_PICK / OP_ROLL
        # index.
        wrap(b"\x74\x8f\x79\x69"),
        wrap(b"\x74\x8f\x7a\x69"),
        # A negated element as a required
        # signature, as a key, and as a CHECKSIG
        # signature.
        wrap(b"\x00\x74\x8f\x51" + key + b"\x51\xae\x69"),
        wrap(b"\x00" + possible + b"\x51\x74\x8f\x51"
             b"\xae\x69"),
        wrap(b"\x74\x8f" + key + b"\xac\x69"),
        # A conditional testing a negated element
        # takes its branch, where the false result
        # is verified.
        wrap(b"\x74\x8f\x63\x69\x67\x6a\x68"),
        # Non-DER in slot 3 of 3, then the same
        # consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac\x63\x74\x8f\x69\x69"
        + b"\x67\x6a\x68",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + wrap(b"\x74\x8f\x69\x69") + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(b"\x74\x8f\x69\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a negated-depth "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a negated element at offset 0
    # verified, counted or incremented (zero or
    # negative, as the base decides); doubling a
    # form of either sign to coefficient 32 (past
    # the two-byte affine bound, round 100); a
    # digest of a
    # negated element as a signature, which may be
    # strict DER and may verify; a strict-DER
    # second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            wrap(b"\x75\x74\x8f\x69"),
            wrap(b"\x75\x74\x8f\xae\x69"),
            wrap(b"\x75\x74\x8f\x8b\x69"),
            # Round 117 reads the affine verify, so
            # the boundary is survival: the result
            # dropped, a known true verified.
            wrap(b"\x74\x52\x94\x69\x75\x51\x69"),
            wrap(b"\x74\x8f\xa8" + key + b"\xac\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63\x74\x8f\x69\x69"
            + b"\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_depth2_strict_der_rejects():
    # Round 99: adding two depth elements (or two
    # negated ones) claimed nothing, although twice
    # the base is exact affine arithmetic in the
    # same unknown base: ("depth2", offset) is twice
    # the base plus the offset and ("negdepth2",
    # offset) its negation, so every consumer reads
    # the doubled form -- unary shifts, OP_ABS,
    # OP_NOT and OP_0NOTEQUAL, comparisons,
    # OP_WITHIN and bytewise equality over affine
    # operands (a doubled form equals a single one
    # only at the one base the offsets name, if
    # any), OP_ADD / OP_SUB keeping a surviving
    # coefficient of +-2, +-1 or 0, OP_MIN / OP_MAX
    # keeping the operand one side always bounds,
    # hash and OP_SIZE by the same two-byte
    # magnitude, a signature or key slot as in
    # round 92, and a necessarily negative or
    # over-limit multisig count or OP_PICK /
    # OP_ROLL index failing execution outright.
    # The consumer sits inside a conditional
    # testing a canonical unknown result, where
    # exact stack tracking is lost and the
    # false-result simulation (round 88's fork; the
    # other branch returns) is the only reading.
    # Reproduced before the fix: every rejecting
    # form below verified as included at pinned
    # mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # A doubled form at a positive offset is
        # known non-zero, either sign, however it is
        # built: two of a kind added, or a depth
        # element minus a negated one and back.
        wrap(b"\x74\x74\x93\x69\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x69\x69"),
        wrap(b"\x74\x74\x8f\x94\x69\x69"),
        wrap(b"\x74\x8f\x74\x94\x69\x69"),
        # Arithmetic keeping a doubled form, dropping
        # to a single form, and cancelling to a
        # known constant.
        wrap(b"\x74\x74\x93\x51\x93\x69\x69"),
        wrap(b"\x74\x74\x93\x51\x94\x69\x69"),
        wrap(b"\x74\x74\x93\x74\x94\x69\x69"),
        wrap(b"\x74\x74\x93\x74\x74\x93\x94\x91\x69"),
        # Unary consumers of a doubled form.
        wrap(b"\x74\x74\x93\x91\x69"),
        wrap(b"\x74\x74\x93\x92\x75\x69"),
        wrap(b"\x74\x74\x93\x8f\x69\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x90\x69\x69"),
        wrap(b"\x74\x74\x93\x8c\x69\x69"),
        wrap(b"\x74\x74\x93\x8b\x69\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x8b\x69\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x8c\x69\x69"),
        # Comparisons against zero and against a
        # single form, bytewise equality no base
        # satisfies, and OP_BOOLAND / OP_BOOLOR.
        wrap(b"\x74\x74\x93\x00\xa0\x75\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x00\x9f\x75\x69"),
        wrap(b"\x74\x74\x93\x74\xa2\x75\x69"),
        wrap(b"\x74\x74\x74\x93\x9f\x75\x69"),
        wrap(b"\x74\x74\x93\x74\x88"),
        wrap(b"\x74\x74\x93\x74\x8f\x74\x8f\x93\x88"),
        wrap(b"\x74\x74\x93\x51\x9a\x75\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x00\x9b\x75\x69"),
        # OP_MIN / OP_MAX keep the operand one side
        # always bounds, against a single form, a
        # constant and a canonical unknown result.
        wrap(b"\x74\x74\x74\x93\xa3\x69\x69"),
        wrap(b"\x74\x74\x93\x74\xa4\x69\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x00\xa3\x69\x69"),
        wrap(b"\x74\x74\x93\x00\xa4\x69\x69"),
        wrap(b"\x74\x74\x93" + possible + key
             + b"\xac\xa3\x69\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93" + possible + key
             + b"\xac\xa4\x69\x69"),
        # OP_WITHIN: a doubled form is never in
        # [0, 1) either sign, and zero is never in
        # an interval between two doubled bounds.
        wrap(b"\x74\x74\x93\x00\x51\xa5\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x00\x51\xa5\x69"),
        wrap(b"\x00\x74\x74\x93\x74\x74\x93\xa5\x69"),
        # Hash and OP_SIZE read the same two-byte
        # magnitude.
        wrap(b"\x74\x74\x93\xa8\x75\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x82\x91\x69"),
        # Necessarily negative and over-limit
        # multisig counts, either count.
        wrap(b"\x74\x8f\x74\x8f\x93\xae\x69"),
        wrap(b"\x00\x74\x8f\x74\x8f\x93" + key
             + b"\x51\xae\x69"),
        wrap(b"\x51" * 20 + b"\x74\x74\x93\xae\x69"),
        wrap(b"\x00\x74\x74\x93" + key + b"\x51\xae\x69"),
        # A necessarily negative OP_PICK / OP_ROLL
        # index.
        wrap(b"\x74\x8f\x74\x8f\x93\x79\x69"),
        wrap(b"\x74\x8f\x74\x8f\x93\x7a\x69"),
        # A doubled form as a required signature,
        # as a key, and as a CHECKSIG signature.
        wrap(b"\x00\x74\x74\x93\x51" + key
             + b"\x51\xae\x69"),
        wrap(b"\x00" + possible + b"\x51\x74\x74\x93"
             b"\x51\xae\x69"),
        wrap(b"\x74\x74\x93" + key + b"\xac\x69"),
        # A conditional testing a doubled form takes
        # its branch, where the false result is
        # verified.
        wrap(b"\x74\x74\x93\x63\x69\x67\x6a\x68"),
        # Non-DER in slot 3 of 3, then the same
        # consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac\x63\x74\x74\x93\x69\x69"
        + b"\x67\x6a\x68",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + wrap(b"\x74\x74\x93\x69\x69")
        + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(b"\x74\x74\x93\x69\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a doubled-depth "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a doubled form at offset 0
    # verified, counted or decremented (zero or
    # of its sign, as the base decides); a
    # coefficient of 32 (doubling five times, past
    # the two-byte affine bound, round 100);
    # arithmetic
    # against a canonical unknown result; a digest
    # of a doubled form as a signature, which may
    # be strict DER and may verify; a minimum the
    # base decides and an equality some base
    # satisfies; a strict-DER second slot under
    # the consumer; a necessarily unexecuted
    # branch; and the form before activation or
    # unpinned.
    for script_sig in (
            wrap(b"\x75\x74\x76\x93\x69"),
            wrap(b"\x75\x74\x76\x93\x8f\xae\x69"),
            wrap(b"\x75\x74\x76\x93\x8c\x69"),
            # Round 117 reads the affine verify, so
            # the boundary is survival: the result
            # dropped, a known true verified.
            wrap(b"\x74\x52\x94\x69\x75\x51\x69"),
            wrap(b"\x74\x74\x93" + possible + key
                 + b"\xac\x93\x75\x51\x69"),
            wrap(b"\x74\x74\x93\xa8" + key + b"\xac\x69"),
            wrap(b"\x74\x74\x93\x51\x51\x51\x74"
                 b"\xa3\x75\x51\x69"),
            wrap(b"\x74\x74\x93\x51\x51\x55\x74\x88"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63\x74\x74\x93"
            b"\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_affine_depth_strict_der_rejects():
    # Round 100: a coefficient of +-3 or more claimed
    # nothing, although repeated OP_ADD / OP_SUB of
    # affine depth forms is exact affine arithmetic in
    # the same unknown base at every coefficient the
    # two-byte encoding admits: magnitude up to 31
    # (31 * 1,000 for the base plus a 1,000 offset is
    # 32,000, still two bytes; 32 could pass the
    # two-byte range), as ("depth<k>", offset) or its
    # negation. Every consumer reads it -- unary
    # flips, shifts and OP_ABS preserving the
    # coefficient, comparisons, OP_WITHIN and
    # bytewise equality over the coefficient,
    # OP_MIN / OP_MAX, hash and OP_SIZE by the same
    # two-byte magnitude, a signature or key slot,
    # and a necessarily negative or over-limit
    # multisig count or OP_PICK / OP_ROLL index.
    # The consumer sits inside a conditional testing
    # a canonical unknown result, where exact stack
    # tracking is lost and the false-result
    # simulation (round 88's fork; the other branch
    # returns) is the only reading. Reproduced
    # before the fix: the coefficient-3 and
    # coefficient-31 forms below verified as
    # included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # Coefficient 3 either sign, and coefficient 31
    # (doubling to 16, then 16 + (16 - depth)).
    d3 = b"\x74\x74\x93\x74\x93"
    neg_d3 = b"\x74\x8f\x74\x8f\x93\x74\x8f\x93"
    d31 = (b"\x74\x76\x93\x76\x93\x76\x93\x76\x93"
           b"\x76\x74\x94\x93")
    rejecting = [
        # An affine form at a positive offset is
        # known non-zero, either sign, at
        # coefficient 3 and at the 31 cap.
        wrap(d3 + b"\x69\x69"),
        wrap(neg_d3 + b"\x69\x69"),
        wrap(d31 + b"\x69\x69"),
        wrap(d31 + b"\x8f\x69\x69"),
        # Arithmetic keeping the coefficient,
        # dropping it, and cancelling to a known
        # constant.
        wrap(d3 + b"\x51\x93\x69\x69"),
        wrap(d3 + b"\x74\x94\x69\x69"),
        wrap(d3 + b"\x76\x94\x91\x69\x69"),
        wrap(d31 + b"\x74\x94\x69\x69"),
        # Unary consumers preserve the coefficient.
        wrap(d3 + b"\x91\x69"),
        wrap(d3 + b"\x92\x75\x69"),
        wrap(d3 + b"\x8f\x69\x69"),
        wrap(neg_d3 + b"\x90\x69\x69"),
        wrap(d3 + b"\x8c\x69\x69"),
        wrap(d3 + b"\x8b\x69\x69"),
        wrap(neg_d3 + b"\x8b\x69\x69"),
        wrap(neg_d3 + b"\x8c\x69\x69"),
        # Comparisons against zero and against a
        # single form, bytewise equality no base
        # satisfies, and OP_BOOLAND / OP_BOOLOR.
        wrap(d3 + b"\x00\xa0\x75\x69"),
        wrap(neg_d3 + b"\x00\x9f\x75\x69"),
        wrap(d3 + b"\x74\xa2\x75\x69"),
        wrap(d3 + b"\x74\x88"),
        wrap(d3 + b"\x51\x9a\x75\x69"),
        wrap(neg_d3 + b"\x00\x9b\x75\x69"),
        # OP_MIN / OP_MAX keep the operand one side
        # always bounds, against a single form, a
        # constant and a canonical unknown result.
        wrap(d3 + b"\x74\xa3\x69\x69"),
        wrap(d3 + b"\x74\xa4\x69\x69"),
        wrap(neg_d3 + b"\x00\xa3\x69\x69"),
        wrap(d3 + b"\x00\xa4\x69\x69"),
        wrap(d3 + possible + key + b"\xac\xa3\x69\x69"),
        wrap(neg_d3 + possible + key + b"\xac\xa4\x69\x69"),
        # OP_WITHIN: an affine form is never in
        # [0, 1) either sign, and zero is never in
        # an interval between two affine bounds.
        wrap(d3 + b"\x00\x51\xa5\x69"),
        wrap(neg_d3 + b"\x00\x51\xa5\x69"),
        wrap(b"\x00" + d3 + d3 + b"\xa5\x69"),
        # Hash and OP_SIZE read the same two-byte
        # magnitude; at offset >= 128 the size is
        # known to be 2.
        wrap(d3 + b"\xa8\x75\x69"),
        wrap(neg_d3 + b"\x82\x91\x69"),
        wrap(d31 + b"\x82\x91\x69"),
        wrap(d3 + b"\x60\x93" * 8 + b"\x82\x52\x88\x69\x69"),
        # Necessarily negative and over-limit
        # multisig counts, either count.
        wrap(neg_d3 + b"\xae\x69"),
        wrap(b"\x00" + neg_d3 + key + b"\x51\xae\x69"),
        wrap(d3 + b"\x60\x93\x60\x93\xae\x69"),
        wrap(b"\x00" + d3 + b"\x60\x93" + key
             + b"\x51\xae\x69"),
        # A necessarily negative OP_PICK / OP_ROLL
        # index.
        wrap(neg_d3 + b"\x79\x69"),
        wrap(neg_d3 + b"\x7a\x69"),
        # An affine form as a required signature,
        # as a key, and as a CHECKSIG signature.
        wrap(b"\x00" + d3 + b"\x51" + key + b"\x51\xae\x69"),
        wrap(b"\x00" + possible + b"\x51" + d3
             + b"\x51\xae\x69"),
        wrap(d3 + key + b"\xac\x69"),
        # A conditional testing an affine form
        # takes its branch, where the false result
        # is verified.
        wrap(d3 + b"\x63\x69\x67\x6a\x68"),
        # Non-DER in slot 3 of 3, then the same
        # consumer.
        b"\x00" + possible + possible + padded_r + b"\x53"
        + key + key + key + b"\x53\xae"
        + possible + key + b"\xac\x63" + d3 + b"\x69\x69"
        + b"\x67\x6a\x68",
        # Inside a branch that necessarily executes.
        b"\x51\x63" + wrap(d3 + b"\x69\x69") + b"\x68\x51",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(d3 + b"\x69\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an affine-depth "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a coefficient of 32 either sign
    # (doubling five times, past the two-byte
    # bound); an affine form at offset 0 verified,
    # counted or decremented (zero or of its sign,
    # as the base decides); arithmetic against a
    # canonical unknown result; a digest of an
    # affine form as a signature, which may be
    # strict DER and may verify; a minimum the base
    # decides and an equality some base satisfies;
    # a strict-DER second slot under the consumer;
    # a necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            # Round 117 reads the affine verify, so
            # the boundary is survival: the result
            # dropped, a known true verified.
            wrap(b"\x74\x52\x94\x69\x75\x51\x69"),
            wrap(b"\x75\x74\x76\x76\x93\x93\x69"),
            wrap(b"\x75\x74\x76\x76\x93\x93\x8f\xae\x69"),
            wrap(b"\x75\x74\x76\x76\x93\x93\x8c\x69"),
            wrap(d3 + possible + key + b"\xac\x93\x75\x51\x69"),
            wrap(d3 + b"\xa8" + key + b"\xac\x69"),
            wrap(d3 + b"\x01\x64\xa3\x75\x51\x69"),
            wrap(d3 + b"\x74\x5f\x93\x88"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + d3
            + b"\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_four_byte_affine_depth_strict_der_rejects():
    # Round 101: a coefficient of magnitude 32 or
    # more claimed nothing (round 100's two-byte
    # cap), although the affine arithmetic and every
    # consumer are coefficient-agnostic and the only
    # encoding fact they need is a bound: at most
    # four bytes is within the script-number limit
    # every numeric consumer imposes, is neither a
    # 33- nor a 65-byte key, and is never strict
    # DER. The cap is therefore where four bytes
    # end: 2,147,482 * 1,000 (the base bound) plus a
    # 1,000 offset is 2,147,483,000, inside the
    # four-byte range; one more could pass it.
    # OP_SIZE forks over the exact sizes the
    # coefficient and offset admit over a base of
    # 0..1,000 -- a coefficient of 64 at offset 1
    # sizes 1, 2 or 3, a coefficient of 65,536 at
    # offset 1 sizes 1, 3 or 4, never 2, which the
    # step jumps over. The consumer sits inside a
    # conditional testing a canonical unknown
    # result, where exact stack tracking is lost
    # and the false-result simulation (round 88's
    # fork; the other branch returns) is the only
    # reading. Reproduced before the fix: the
    # coefficient-32 forms below verified as
    # included at pinned mainnet height 900,030
    # (round 100's still-verify boundary).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # Doubling k times with the offset held at 1
    # (OP_DUP OP_ADD doubles both, OP_1 OP_SUB
    # restores the offset): coefficient 2**k at
    # offset 1, known non-zero either sign.
    def doubled(k):
        return b"\x74" + b"\x76\x93\x51\x94" * k

    d32 = doubled(5)
    d64 = doubled(6)
    d_big = doubled(21)  # 2,097,152, within the cap
    rejecting = [
        wrap(d32 + b"\x69\x69"),
        wrap(d32 + b"\x8f\x69\x69"),
        wrap(d_big + b"\x69\x69"),
        wrap(d_big + b"\x8f\x69\x69"),
        # Arithmetic keeping and cancelling the
        # coefficient, and a comparison.
        wrap(d32 + b"\x51\x93\x69\x69"),
        wrap(d32 + b"\x76\x94\x91\x69\x69"),
        wrap(d32 + b"\x00\xa0\x75\x69"),
        # OP_SIZE exact forks: never 0 at offset 1,
        # and a coefficient of 65,536 never sizes 2.
        wrap(d64 + b"\x82\x00\x88"),
        wrap(doubled(16) + b"\x82\x52\x88"),
        # Hash, a necessarily negative multisig
        # count, signature and key slots, and a
        # conditional testing the form.
        wrap(d32 + b"\xa8\x75\x69"),
        wrap(d32 + b"\x8f\xae\x69"),
        wrap(b"\x00" + d32 + b"\x51" + key + b"\x51\xae\x69"),
        wrap(b"\x00" + possible + b"\x51" + d32
             + b"\x51\xae\x69"),
        wrap(d32 + b"\x63\x69\x67\x6a\x68"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(d32 + b"\x69\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a four-byte affine-"
            "depth consumer carries a non-DER signature "
            "in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a depth element minus more
    # than its offset (round 102: the constant
    # opposes the coefficient); an affine form at
    # offset 0 verified; a size some base makes 2;
    # a strict-DER second slot under the consumer;
    # a necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            wrap(b"\x74\x52\x94\x69\x75\x51\x69"),
            wrap(d32 + b"\x51\x94\x69"),
            wrap(d64 + b"\x82\x52\x88"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + d32
            + b"\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_unbounded_affine_depth_strict_der_rejects():
    # Round 102: round 101 capped the affine
    # coefficient where the encoding stays within
    # four bytes for every base, and the offset at
    # 1,000, although no consumer needs the encoding
    # bounded for every base. A form exists in a
    # surviving execution only if every numeric
    # opcode that built it ran, and a numeric opcode
    # runs only on operands of at most four bytes,
    # leaving a result of at most five: a surviving
    # form is neither a 33- nor a 65-byte key and
    # never strict DER (at least nine bytes with its
    # sighash byte), a hash of it always runs, and a
    # base that would pass four bytes at a building
    # or consuming numeric opcode fails execution at
    # that opcode -- the failure the reading claims
    # either way. Value, truthiness, comparisons and
    # exact encoding sizes (OP_SIZE now sizes past
    # four bytes) are read off the form at any
    # coefficient and offset. The consumer sits
    # inside a conditional testing a canonical
    # unknown result, where exact stack tracking is
    # lost and the false-result simulation is the
    # only reading. Reproduced before the fix: the
    # coefficient-2**22 and offset-1,001 forms below
    # verified as included at pinned mainnet height
    # 900,030 (round 101's still-verify boundary).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # Doubling k times with the offset held at 1:
    # coefficient 2**k at offset 1. k = 22 is past
    # round 101's cap (2,147,482).
    def doubled(k):
        return b"\x74" + b"\x76\x93\x51\x94" * k

    # OP_DEPTH (offset 1) plus 1,000: coefficient 1
    # at offset 1,001, past the offset cap.
    off = b"\x74\x02\xe8\x03\x93"
    d22 = doubled(22)
    rejecting = [
        wrap(d22 + b"\x69\x69"),
        wrap(d22 + b"\x8f\x69\x69"),
        wrap(doubled(23) + b"\x69\x69"),
        wrap(off + b"\x69\x69"),
        wrap(off + b"\x8f\x69\x69"),
        # Shifts past the old offset cap, and
        # arithmetic keeping and cancelling the
        # coefficient or offset.
        wrap(off + b"\x8b\x69\x69"),
        wrap(off + b"\x8c\x69\x69"),
        wrap(off + b"\x02\xe8\x03\x93\x69\x69"),
        wrap(d22 + b"\x51\x93\x69\x69"),
        wrap(d22 + b"\x76\x94\x91\x69\x69"),
        wrap(off + b"\x76\x94\x91\x69\x69"),
        # A comparison, and OP_SIZE exact forks: a
        # coefficient of 2**22 at offset 1 sizes 1,
        # 3, 4 or 5, never 2; offset 1,001 sizes 2.
        wrap(d22 + b"\x00\xa0\x75\x69"),
        wrap(d22 + b"\x82\x52\x88"),
        wrap(off + b"\x82\x51\x88"),
        wrap(off + b"\x82\x53\x88"),
        # Hash, necessarily negative and over-limit
        # multisig counts, signature and key slots,
        # and a conditional testing the form.
        wrap(d22 + b"\xa8\x75\x69"),
        wrap(off + b"\xa8\x75\x69"),
        wrap(d22 + b"\x8f\xae\x69"),
        wrap(off + b"\xae\x69"),
        wrap(b"\x00" + off + b"\x51" + key + b"\x51\xae\x69"),
        wrap(b"\x00" + possible + b"\x51" + d22
             + b"\x51\xae\x69"),
        wrap(d22 + b"\x63\x69\x67\x6a\x68"),
        wrap(off + b"\x63\x69\x67\x6a\x68"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(d22 + b"\x69\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an unbounded affine-"
            "depth consumer carries a non-DER signature "
            "in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a constant opposing the
    # coefficient (a depth element minus more than
    # its offset, or a shift crossing zero); an
    # affine form at offset 0 verified; arithmetic
    # against a canonical unknown result; a digest
    # of an affine form as a signature, which may
    # be strict DER and may verify; a minimum the
    # base decides; a size some base makes 2; a
    # strict-DER second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    d32 = doubled(5)
    for script_sig in (
            wrap(b"\x74\x52\x94\x69\x75\x51\x69"),
            wrap(d32 + b"\x51\x94\x8c\x69"),
            wrap(d32 + b"\x51\x94\x69"),
            wrap(d32 + possible + key + b"\xac\x93\x75\x51\x69"),
            wrap(d32 + b"\xa8" + key + b"\xac\x69"),
            wrap(d32 + b"\x01\x64\xa3\x75\x51\x69"),
            wrap(doubled(6) + b"\x82\x52\x88"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + d32
            + b"\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_opposing_constant_affine_depth_strict_der_rejects():
    # Round 103: round 102 read every coefficient and
    # offset, but only while the constant's sign
    # matched the coefficient's -- a depth element
    # minus more than its offset, or a shift crossing
    # zero, claimed nothing, because the representation
    # carried the offset's sign with the coefficient's.
    # The offset is now signed along the coefficient's
    # direction, so the opposing constant is the same
    # form at a negative offset: ("depth", -3) is the
    # base minus 3, ("negdepth", -3) is 3 minus the
    # base. Every consumer that read the value through
    # the affine form or a one-sided bound reads it
    # unchanged; truthiness is known exactly when the
    # form never hits zero over a non-negative base
    # (32*base-1 never does, base-1 does at base 1),
    # which also decides non-emptiness in a signature
    # slot, and only OP_ABS of a sign-crossing form
    # stays unread. The consumer sits inside a
    # conditional testing a canonical unknown result,
    # where exact stack tracking is lost and the
    # false-result simulation is the only reading.
    # Reproduced before the fix: the 32*base-1 and
    # base-1 forms below verified as included at
    # pinned mainnet height 900,030 (round 102's
    # still-verify boundary).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # Coefficient 32 at offset 1, minus 2: 32*base-1,
    # never zero. A depth element at offset 1 minus
    # 2: base-1, zero at base 1.
    d32 = b"\x74" + b"\x76\x93\x51\x94" * 5
    opp = d32 + b"\x52\x94"
    base_minus_1 = b"\x74\x52\x94"
    rejecting = [
        wrap(opp + b"\x69\x69"),
        wrap(opp + b"\x8f\x69\x69"),
        # A shift crossing zero: 32*base, then OP_1SUB.
        wrap(d32 + b"\x51\x94\x8c\x69\x69"),
        # Truthiness consumers of the never-zero form.
        wrap(opp + b"\x91\x75\x69"),
        wrap(opp + b"\x92\x69\x69"),
        wrap(opp + b"\x51\x9a\x69\x69"),
        # Arithmetic keeping and cancelling, a
        # comparison and a minimum the bound decides,
        # OP_WITHIN over correlated bounds, and
        # bytewise equality with itself.
        wrap(opp + b"\x52\x93\x69\x69"),
        wrap(opp + b"\x76\x94\x91\x69\x69"),
        wrap(base_minus_1 + b"\x4f\xa2\x75\x69"),
        wrap(base_minus_1 + b"\x4f\xa3\x69\x69"),
        wrap(base_minus_1 + b"\x76\x52\x93\x4f\x7c\xa5\x69\x69"),
        wrap(opp + b"\x76\x88\x69"),
        # OP_SIZE never 0, hash, a conditional and
        # OP_IFDUP testing the form, signature and key
        # slots, and the form as a CHECKSIG signature.
        wrap(opp + b"\x82\x00\x88"),
        wrap(opp + b"\xa8\x75\x69"),
        wrap(opp + b"\x63\x69\x67\x6a\x68"),
        wrap(opp + b"\x73\x75\x69\x69"),
        wrap(b"\x00" + opp + b"\x51" + key + b"\x51\xae\x69"),
        wrap(b"\x00" + possible + b"\x51" + opp
             + b"\x51\xae\x69"),
        wrap(opp + key + b"\xac\x69"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = wrap(opp + b"\x69\x69")
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an opposing-constant "
            "affine-depth consumer carries a non-DER "
            "signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a form that can be zero verified
    # (base-1 at base 1); OP_ABS of a possibly-zero
    # sign-crossing form then OP_1SUB dropped (round
    # 110 reads the crossing result, so the boundary
    # is the drop); a minimum
    # the base decides; a crossing multisig count
    # whose operands reach below the simulated stack
    # (round 113 reads the no-legal-value count, so
    # the boundary is the crossing one), and the form
    # as an index rolled and dropped before a known
    # true (round 112 reads the index, so the
    # boundary is survival); arithmetic against a
    # canonical unknown result; a strict-DER second
    # slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            wrap(base_minus_1 + b"\x69\x75\x51\x69"),
            wrap(base_minus_1 + b"\x90\x8c\x75\x51\x69"),
            wrap(base_minus_1 + b"\x01\x64\xa3\x75\x51\x69"),
            wrap(base_minus_1 + b"\xae\x69"),
            wrap(opp + b"\x7a\x75\x51\x69"),
            wrap(opp + possible + key + b"\xac\x93\x75\x51\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + opp
            + b"\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_digest_length_strict_der_rejects():
    # Round 104: a digest of an unknown element -- an
    # affine depth form, a canonical unknown result,
    # unknown bytes -- was the plain None placeholder,
    # unknown bytes of unknown length, although its
    # length is exact: 20 bytes for OP_RIPEMD160 /
    # OP_SHA1 / OP_HASH160, 32 for OP_SHA256 /
    # OP_HASH256. The length alone decides consumers
    # the placeholder left unread: OP_SIZE is known,
    # a numeric opcode, OP_WITHIN operand, OP_PICK
    # index or multisig count on it fails past the
    # four-byte script-number limit, equality
    # against another length is a known false, and
    # as a public key it is neither key form and can
    # never verify. Its bytes stay unknown:
    # truthiness is undecided (an all-zero digest is
    # false), equality against its own length is
    # undecided, and as a signature 20 or 32 bytes
    # can be strict DER. The consumer sits inside a
    # conditional testing a canonical unknown result,
    # where exact stack tracking is lost and the
    # false-result simulation is the only reading.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030 (round 103's honest limit, the
    # exact length of an affine form's digest).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # A depth element hashed: 32-byte and 20-byte
    # digests of an unknown affine form.
    d32 = b"\x74\xa8"  # OP_DEPTH OP_SHA256
    d20 = b"\x74\xa9"  # OP_DEPTH OP_HASH160
    rejecting = [
        # Numeric consumers past the four-byte limit.
        wrap(d32 + b"\x8b\x75\x69"),
        wrap(d32 + b"\x51\x93\x75\x69"),
        wrap(d32 + b"\x51\x52\xa5\x75\x69"),
        # OP_SIZE is the exact length, either digest,
        # and a hash of a digest sizes by its own
        # opcode.
        wrap(d32 + b"\x82\x01\x20\x87\x51\x93\x69\x75\x69"),
        wrap(d20 + b"\x82\x01\x14\x87\x51\x93\x69\x75\x69"),
        wrap(d32 + b"\xa9\x82\x01\x14\x87\x51\x93\x69\x75\x69"),
        # Equality against another length is a known
        # false: a 31-byte constant, the other digest.
        wrap(d32 + b"\x1f" + bytes(31) + b"\x87\x51\x93\x69\x69"),
        wrap(d20 + d32 + b"\x87\x51\x93\x69\x69"),
        # A digest index and digest multisig counts
        # fail past the script-number limit.
        wrap(d32 + b"\x7a\x75\x69"),
        wrap(d32 + b"\xae\x69"),
        wrap(b"\x00" + d32 + key + b"\x51\xae\x69"),
        # A digest key can never verify, in a check
        # and in a multisig key slot.
        wrap(possible + d32 + b"\xac\x51\x93\x69\x69"),
        wrap(b"\x00" + possible + b"\x51" + d32
             + b"\x51\xae\x51\x93\x69\x69"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a digest-length "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: equality against the digest's own
    # length (a 32-byte constant, another 32-byte
    # digest) is undecided; a digest signature can
    # be strict DER, in a check and in a multisig
    # slot; a strict-DER second slot under the
    # consumer; a necessarily unexecuted branch; and
    # the form before activation or unpinned.
    for script_sig in (
            wrap(d32 + b"\x20" + bytes(32)
                 + b"\x87\x51\x93\x75\x51\x69"),
            wrap(d32 + d32 + b"\x87\x51\x93\x75\x51\x69"),
            wrap(d32 + key + b"\xac\x51\x93\x75\x51\x69"),
            wrap(b"\x00" + d32 + b"\x51" + key
                 + b"\x51\xae\x51\x93\x75\x51\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + d32
            + b"\x8b\x75\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_abs_sign_crossing_strict_der_rejects():
    # Round 105: OP_ABS of a sign-crossing affine form
    # (32*base-1, base-1) was round 103's unread case --
    # the absolute value folds at zero, so it is not
    # affine. What survives is still exact: the operand
    # ran only at four bytes or fewer (a wider base
    # fails at OP_ABS itself), so the result is a
    # non-negative script number encoding in at most
    # five bytes -- neither key form, never strict DER
    # -- zero exactly where the form was, hence known
    # non-zero exactly when the form never hits zero.
    # Two sentinels carry that, and every consumer reads
    # them: truthiness, conditional and OP_IFDUP,
    # OP_NOT / OP_0NOTEQUAL, OP_1ADD and a second
    # OP_ABS, comparisons and boolean forms off the
    # bounds, OP_MIN / OP_MAX (against a constant the
    # sign decides), OP_SIZE forking over 0..5 or 1..5,
    # equality against a longer constant, a hash of one
    # sizing by its own opcode, and a signature slot
    # (empty checks false, non-empty non-DER is refused
    # by the encoding check). OP_1SUB, OP_NEGATE,
    # OP_ADD / OP_SUB, OP_WITHIN, a count or an index
    # on one stay unread. The consumer sits inside a
    # conditional testing a canonical unknown result,
    # where exact stack tracking is lost and the
    # false-result simulation is the only reading.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030 (round 103's honest limit).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # |32*base-1| is known non-zero; |base-1| can be
    # zero at base 1.
    opp = b"\x74" + b"\x76\x93\x51\x94" * 5 + b"\x52\x94"
    nz = opp + b"\x90"
    mz = b"\x74\x52\x94\x90"
    rejecting = [
        wrap(nz + b"\x69\x69"),
        wrap(mz + b"\x69\x69"),
        # A signature slot: empty checks false,
        # non-empty non-DER is refused.
        wrap(nz + key + b"\xac\x69"),
        wrap(mz + key + b"\xac\x51\x93\x69\x69"),
        wrap(nz + b"\x8b" + key + b"\xac\x69"),
        wrap(nz + b"\x90" + key + b"\xac\x69"),
        # Bounds and truthiness consumers.
        wrap(nz + b"\x00\x9c\x69\x69"),
        wrap(nz + b"\x00\x9f\x69\x69"),
        wrap(nz + b"\x00\xa0\x69\x69"),
        wrap(nz + b"\x00\x9a\x69\x69"),
        wrap(nz + b"\x91\x75\x69"),
        wrap(nz + b"\x00\xa3\x69\x69"),
        wrap(mz + b"\x01\x64\xa3\x69\x69"),
        wrap(mz + b"\x00\xa4" + key + b"\xac\x51\x93\x69\x69"),
        # OP_SIZE forks over at most five bytes,
        # equality against a longer constant is a
        # known false, a hash sizes by its opcode.
        wrap(mz + b"\x82\x56\x88\x69"),
        wrap(nz + b"\x82\x00\x88\x69"),
        wrap(mz + b"\x06" + bytes(6) + b"\x88\x69"),
        wrap(mz + b"\xa8\x75\x69"),
        # Conditional and OP_IFDUP testing one.
        wrap(nz + b"\x63\x69\x67\x6a\x68"),
        wrap(nz + b"\x73\x75\x69\x69"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an OP_ABS sign-crossing "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: the crossing results dropped
    # (round 110 reads OP_1SUB of the possibly-zero
    # form, OP_1ADD of its negation, OP_SUB crossing
    # below zero and the same before OP_WITHIN, so
    # the boundary is the drop), a count on one stays
    # unread and an index on one is rolled and
    # dropped before a known true (round 112);
    # OP_MAX against zero and
    # OP_MIN against
    # a negative constant keep the sentinel's own
    # possible zero / the constant itself; a
    # strict-DER second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            wrap(mz + b"\x8c\x75\x51\x69"),
            wrap(mz + b"\x8f\x8b\x75\x51\x69"),
            wrap(mz + b"\x51\x94\x75\x51\x69"),
            wrap(mz + b"\x8c\x00\x51\xa5\x75\x51\x69"),
            wrap(nz + b"\xae\x69"),
            wrap(nz + b"\x7a\x75\x51\x69"),
            wrap(mz + b"\x00\xa4\x00\x9c\x69"),
            wrap(nz + b"\x4f\xa3\x00\x9f\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + nz
            + b"\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_abs_arithmetic_strict_der_rejects():
    # Round 106: sign-preserving arithmetic on a
    # round-105 OP_ABS sentinel was unread -- OP_1SUB,
    # OP_ADD and OP_SUB claimed nothing even where the
    # result cannot cross below zero. Such a result is
    # the same kind of sentinel again: non-negative, at
    # most five encoding bytes (each operand ran at
    # four bytes or fewer, or the arithmetic itself
    # fails), never strict DER, known non-zero exactly
    # when its lower bound is positive. That covers
    # OP_1SUB of the known-non-zero form (possibly
    # zero), a sum with another sentinel, a canonical
    # result or a constant not below the lower bound,
    # and a difference subtracting a canonical result
    # or a constant at or below the lower bound. A
    # result that can cross below zero, OP_NEGATE,
    # OP_WITHIN, a count and an index stay unread. The
    # consumer sits inside a conditional testing a
    # canonical unknown result, where exact stack
    # tracking is lost and the false-result simulation
    # is the only reading. Reproduced before the fix:
    # every rejecting form below verified as included
    # at pinned mainnet height 900,030 (round 105's
    # honest limit).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # |32*base-1| is known non-zero; |base-1| can be
    # zero at base 1. A canonical unknown result is a
    # check on a possible signature.
    opp = b"\x74" + b"\x76\x93\x51\x94" * 5 + b"\x52\x94"
    nz = opp + b"\x90"
    mz = b"\x74\x52\x94\x90"
    canon_el = possible + key + b"\xac"
    rejecting = [
        # OP_1SUB of the known-non-zero form.
        wrap(nz + b"\x8c\x69\x69"),
        # Sums: a constant at or above the lower
        # bound, another sentinel (duplicated), and a
        # canonical result.
        wrap(mz + b"\x51\x93\x69\x69"),
        wrap(nz + b"\x51\x93\x69\x69"),
        wrap(mz + b"\x00\x93\x69\x69"),
        wrap(nz + b"\x4f\x93\x69\x69"),
        wrap(nz + b"\x76\x93\x69\x69"),
        wrap(mz + b"\x76\x93\x69\x69"),
        wrap(mz + canon_el + b"\x93\x69\x69"),
        # Differences: a constant at or below the
        # lower bound, and a canonical result.
        wrap(nz + b"\x4f\x94\x69\x69"),
        wrap(mz + b"\x00\x94\x69\x69"),
        wrap(nz + b"\x51\x94\x69\x69"),
        wrap(nz + canon_el + b"\x94\x69\x69"),
        # The arithmetic result as a signature slot:
        # empty checks false, non-empty non-DER is
        # refused by the encoding check.
        wrap(mz + b"\x51\x93" + key + b"\xac\x69"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an OP_ABS arithmetic "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: arithmetic that can cross below
    # zero dropped (round 110 reads the crossing
    # result -- OP_1SUB of the possibly-zero form, a
    # sum below the lower bound, a difference past it
    # or against another sentinel or a canonical
    # result, OP_1ADD of the negated possibly-zero
    # form, also before OP_WITHIN -- so the boundary
    # is the drop), a count, and an index rolled and
    # dropped before a known true (round 112); a
    # strict-DER second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            wrap(mz + b"\x8c\x75\x51\x69"),
            wrap(nz + b"\x01\x82\x93\x75\x51\x69"),
            wrap(mz + b"\x51\x94\x75\x51\x69"),
            wrap(nz + b"\x76\x94\x75\x51\x69"),
            wrap(mz + canon_el + b"\x94\x75\x51\x69"),
            wrap(mz + b"\x8f\x8b\x75\x51\x69"),
            wrap(mz + b"\x8f\x8b\x00\x51\xa5\x75\x51\x69"),
            wrap(nz + b"\xae\x69"),
            wrap(nz + b"\x7a\x75\x51\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + nz
            + b"\x8c\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_negated_abs_strict_der_rejects():
    # Round 107: OP_NEGATE of a round-105 OP_ABS
    # sentinel was unread, although the result is the
    # mirror sentinel: non-positive, at most five
    # encoding bytes (the operand ran at four bytes or
    # fewer, or OP_NEGATE itself fails), neither key
    # form, never strict DER, known non-zero exactly
    # when the sentinel was. Every consumer reads the
    # mirror by the same properties with the sign
    # flipped: truthiness, conditional and OP_IFDUP,
    # OP_NOT / OP_0NOTEQUAL, OP_1SUB (more negative),
    # OP_1ADD of the known-non-zero form (possibly
    # zero), a second OP_NEGATE and OP_ABS back to the
    # positive sentinel, comparisons and boolean forms
    # off the bounds, OP_MIN / OP_MAX, sign-preserving
    # arithmetic (a sum of two negated forms, a
    # constant not past the bound, a difference
    # subtracting a canonical result or such a
    # constant, and a positive form or a constant
    # minus a negated one), OP_SIZE forking over
    # 0..5 or 1..5, equality against a longer
    # constant, a hash sizing by its own opcode, a
    # signature slot, and -- where the sign alone
    # decides -- a known-non-zero negated form as a
    # multisig count or an OP_ROLL index, which is
    # necessarily negative and fails. Arithmetic
    # crossing back above zero, OP_WITHIN, a
    # possibly-zero count or index stay unread. The
    # consumer sits inside a conditional testing a
    # canonical unknown result, where exact stack
    # tracking is lost and the false-result simulation
    # is the only reading. Reproduced before the fix:
    # every rejecting form below verified as included
    # at pinned mainnet height 900,030 (rounds 105-106
    # honest limit).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # |32*base-1| is known non-zero; |base-1| can be
    # zero at base 1; negating either is the mirror.
    opp = b"\x74" + b"\x76\x93\x51\x94" * 5 + b"\x52\x94"
    nz = opp + b"\x90"
    mz = b"\x74\x52\x94\x90"
    neg_nz = nz + b"\x8f"
    neg_mz = mz + b"\x8f"
    canon_el = possible + key + b"\xac"
    rejecting = [
        wrap(neg_nz + b"\x69\x69"),
        wrap(neg_mz + b"\x69\x69"),
        # A signature slot: empty checks false,
        # non-empty non-DER is refused.
        wrap(neg_nz + key + b"\xac\x69"),
        wrap(neg_mz + key + b"\xac\x51\x93\x69\x69"),
        # Back to the positive sentinel, and the
        # sign-preserving shifts.
        wrap(neg_nz + b"\x8f\x69\x69"),
        wrap(neg_nz + b"\x90\x69\x69"),
        wrap(neg_mz + b"\x8c\x69\x69"),
        wrap(neg_nz + b"\x8b\x69\x69"),
        # Bounds and truthiness consumers.
        wrap(neg_nz + b"\x00\x9c\x69\x69"),
        wrap(neg_nz + b"\x00\x9f\x69\x69"),
        wrap(neg_nz + b"\x00\xa2\x69\x69"),
        wrap(neg_nz + b"\x51\x9a\x69\x69"),
        wrap(neg_nz + b"\x91\x75\x69"),
        wrap(neg_mz + b"\x4f\xa3\x69\x69"),
        wrap(neg_mz + b"\x4f\xa4\x69\x69"),
        wrap(neg_nz + b"\x51\xa3\x69\x69"),
        # Sign-preserving arithmetic, both directions.
        wrap(neg_mz + b"\x76\x93\x69\x69"),
        wrap(neg_mz + b"\x4f\x93\x69\x69"),
        wrap(neg_nz + b"\x51\x93\x69\x69"),
        wrap(neg_nz + canon_el + b"\x94\x69\x69"),
        wrap(b"\x00" + neg_nz + b"\x94\x69\x69"),
        wrap(nz + b"\x76\x8f\x94\x69\x69"),
        wrap(neg_mz + b"\x76\x90\x94\x69\x69"),
        # OP_SIZE forks over at most five bytes,
        # equality against a longer constant is a
        # known false, a hash sizes by its opcode.
        wrap(neg_mz + b"\x82\x56\x88\x69"),
        wrap(neg_nz + b"\x82\x00\x88\x69"),
        wrap(neg_mz + b"\x06" + bytes(6) + b"\x88\x69"),
        wrap(neg_mz + b"\xa8\x75\x69"),
        # Conditional and OP_IFDUP testing one.
        wrap(neg_nz + b"\x63\x69\x67\x6a\x68"),
        wrap(neg_nz + b"\x73\x75\x69\x69"),
        # Necessarily negative as a count or an index.
        wrap(neg_nz + b"\xae\x69"),
        wrap(neg_nz + b"\x7a\x75\x69"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a negated OP_ABS "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: arithmetic crossing back above
    # zero dropped (round 110 reads the crossing
    # result -- OP_1ADD of the possibly-zero negated
    # form, a positive plus a negated sum, a negated
    # form minus itself, a canonical result added to
    # the possibly-zero negated form, also before
    # OP_WITHIN -- so the boundary is the drop), a
    # possibly-zero count and index; a
    # strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            wrap(neg_mz + b"\x8b\x75\x51\x69"),
            wrap(nz + b"\x76\x8f\x93\x75\x51\x69"),
            wrap(neg_nz + b"\x76\x94\x75\x51\x69"),
            wrap(neg_mz + canon_el + b"\x93\x75\x51\x69"),
            wrap(neg_mz + b"\x8b\x00\x51\xa5\x75\x51\x69"),
            wrap(neg_mz + b"\xae\x69"),
            wrap(neg_mz + b"\x7a\x75\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + neg_nz
            + b"\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_sentinel_within_strict_der_rejects():
    # Round 108: OP_WITHIN with a sentinel among its
    # operands (rounds 105-107) was unread, although a
    # sentinel is a variable on one side of zero -- at
    # least 1 or 0, at most -1 or 0 -- independent of
    # the unknown base and of any other sentinel, so
    # min <= x < max, or its negation, is possible
    # exactly when those inequalities, the sentinel
    # bounds and the affine forms of any depth
    # operands admit integers; a sentinel encoding
    # past four bytes fails at OP_WITHIN itself. The
    # result is therefore known true, known false or
    # canonical unknown, in any operand position
    # (sentinel as x, as min or as max, two sentinels,
    # a duplicated sentinel read as two variables,
    # which only widens the outcomes), alongside
    # constants, a canonical unknown result and affine
    # depth forms. The consumer sits inside a
    # conditional testing a canonical unknown result,
    # where exact stack tracking is lost and the
    # false-result simulation is the only reading.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030 (rounds 105-107 honest limit).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # |32*base-1| is known non-zero; |base-1| can be
    # zero at base 1; negating either is the mirror.
    opp = b"\x74" + b"\x76\x93\x51\x94" * 5 + b"\x52\x94"
    nz = opp + b"\x90"
    mz = b"\x74\x52\x94\x90"
    neg_nz = nz + b"\x8f"
    neg_mz = mz + b"\x8f"
    canon_el = possible + key + b"\xac"
    rejecting = [
        # A sentinel as x against constants: known
        # false where the bound excludes the interval,
        # canonical unknown where it does not decide.
        wrap(nz + b"\x00\x51\xa5\x69\x69"),
        wrap(mz + b"\x4f\x00\xa5\x69\x69"),
        wrap(neg_nz + b"\x00\x51\xa5\x69\x69"),
        wrap(neg_mz + b"\x51\x52\xa5\x69\x69"),
        wrap(mz + b"\x00\x51\xa5\x69\x69"),
        # A sentinel as max (rotated there) and as
        # min (rotated twice): 0 in [0, nz) is known
        # true, 0 in [nz, 2) known false.
        wrap(nz + b"\x00\x00\x7b\xa5\x69\x69"),
        wrap(nz + b"\x52\x00\x7b\x7b\xa5\x69\x69"),
        # Two sentinels: 0 in [neg_nz, nz) is known
        # true; a duplicated sentinel as x and max,
        # read as two variables, is canonical unknown.
        wrap(nz + b"\x76\x8f\x00\x7c\x7b\xa5\x69\x69"),
        wrap(nz + b"\x76\x00\x7b\xa5\x69\x69"),
        # A canonical unknown min, and affine depth
        # forms as max and as x.
        wrap(neg_nz + canon_el + b"\x52\xa5\x69\x69"),
        wrap(mz + b"\x00\x74\xa5\x69\x69"),
        wrap(neg_nz + b"\x74\x00\x7b\xa5\x69\x69"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a sentinel OP_WITHIN "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a known-true, a known-false and an
    # undecided OP_WITHIN each followed by a branch
    # the false case survives (so the outcome reading
    # itself, not just its presence, is what is
    # checked); arithmetic crossing zero before
    # OP_WITHIN dropped (round 110 reads it, so the
    # boundary is the drop); a strict-DER second
    # slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            wrap(nz + b"\x76\x8f\x00\x7c\x7b\xa5"
                 b"\x63\x75\x51\x67\x6a\x68"),
            wrap(nz + b"\x00\x51\xa5\x63\x6a\x68\x75\x51"),
            wrap(mz + b"\x00\x51\xa5"
                 b"\x63\x75\x51\x67\x6a\x68"),
            wrap(mz + b"\x8c\x00\x51\xa5\x75\x51\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + nz
            + b"\x00\x51\xa5\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_outer_conditional_strict_der_rejects():
    # Round 109: a conditional opened before the form
    # was unread -- the false-result simulation claimed
    # nothing at an OP_ELSE / OP_ENDIF with no level
    # opened after the plain CHECKMULTISIG, although
    # the form sits in a branch that necessarily
    # executed, so that OP_ELSE necessarily does not
    # execute its branch and that OP_ENDIF necessarily
    # resumes execution, however many outer levels
    # close or flip in turn (a repeated OP_ELSE flips
    # the outer level back, as the interpreter's
    # vfExec toggles; nested conditionals and data
    # pushes in the dead branch are stepped over). A
    # consumer after the outer conditional therefore
    # reads the false result exactly as one in the
    # same branch. Reproduced before the fix: every
    # rejecting form below verified as included at
    # pinned mainnet height 900,030 (the honest limit
    # named since round 81).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon_el = possible + key + b"\xac"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    rejecting = [
        # OP_ENDIF closing the outer conditional, then
        # the consumer; OP_ELSE branch returning, then
        # the consumer after OP_ENDIF.
        b"\x51\x63" + base + b"\x68\x69",
        b"\x51\x63" + base + b"\x67\x6a\x68\x69",
        # OP_NOTIF outer form; the dead branch carries
        # a data push holding OP_ELSE / OP_ENDIF /
        # OP_RETURN bytes and a nested conditional
        # returning in both branches, none executed.
        b"\x00\x64" + base
        + b"\x67\x03\x67\x68\x6a\x51\x63\x6a\x67\x6a\x68\x68\x69",
        # Two outer levels closing in turn, and each
        # flipping to a returning OP_ELSE branch.
        b"\x51\x63\x51\x63" + base + b"\x68\x68\x69",
        b"\x51\x63\x51\x63" + base + b"\x67\x6a\x68\x67\x6a\x68\x69",
        # A repeated OP_ELSE flips the outer level
        # back to executing, so the OP_VERIFY inside
        # the second OP_ELSE branch runs.
        b"\x51\x63" + base + b"\x67\x6a\x67\x69\x68",
        # A numeric consumer after the outer OP_ENDIF.
        b"\x51\x63" + base + b"\x68\x51\x9d",
        # A conditional opened and closed after the
        # form, then the outer OP_ELSE.
        b"\x51\x63" + base + b"\x51\x63\x61\x68\x67\x6a\x68\x69",
        # A forked unknown conditional (round 88)
        # closed before the outer OP_ELSE, in every
        # fork.
        b"\x51\x63" + base + canon_el
        + b"\x63\x61\x67\x61\x68\x67\x6a\x68\x69",
        # The result parked on the alt stack across
        # the outer OP_ELSE branch.
        b"\x51\x63" + base + b"\x6b\x67\x6a\x68\x6c\x69",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[1]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an outer-conditional "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a consumer only in the dead
    # OP_ELSE branch, the false result dropped after
    # the outer OP_ENDIF, a consumer the false case
    # survives (OP_NOT OP_VERIFY) after it, a form in
    # a necessarily unexecuted branch, a strict-DER
    # second slot under the consumer, and the form
    # before activation or unpinned.
    for script_sig in (
            b"\x51\x63" + base + b"\x67\x69\x68\x75\x51",
            b"\x51\x63" + base + b"\x68\x75\x51",
            b"\x51\x63" + base + b"\x68\x91\x69",
            b"\x00\x63" + base + b"\x67\x51\x68\x69",
            b"\x51\x63\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x68\x69"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_bounded_crossing_strict_der_rejects():
    # Round 110: arithmetic crossing zero on an OP_ABS
    # sentinel (rounds 105-107) was unread -- OP_1SUB of
    # the possibly-zero form, a sum below its lower
    # bound, a difference against another sentinel or a
    # canonical result, OP_1ADD of the negated form --
    # although a sentinel is only a value between two
    # bounds and every consumer already read it through
    # them. The four sentinels are now one bounded
    # element carrying (lo, hi), either side possibly
    # open: shifting, negating, OP_ABS, adding or
    # subtracting a constant, a canonical result, an
    # affine form or another bounded element, and
    # OP_MIN / OP_MAX stay bounded with exact bounds,
    # crossing zero or not, still at most five encoding
    # bytes in a surviving execution -- neither key
    # form, never strict DER, known non-zero exactly
    # when the bounds exclude zero. Comparisons,
    # OP_WITHIN (the bounded variable now carries both
    # bounds), disjoint-range equality, a count or an
    # index whose bounds lie wholly outside the legal
    # values, and a signature slot all read it. The
    # consumer sits inside a conditional testing a
    # canonical unknown result, where exact stack
    # tracking is lost and the false-result simulation
    # is the only reading. Reproduced before the fix:
    # every rejecting form below verified as included
    # at pinned mainnet height 900,030 (rounds 105-109
    # honest limit).
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # |32*base-1| is known non-zero; |base-1| can be
    # zero at base 1; negating either is the mirror.
    opp = b"\x74" + b"\x76\x93\x51\x94" * 5 + b"\x52\x94"
    nz = opp + b"\x90"
    mz = b"\x74\x52\x94\x90"
    neg_nz = nz + b"\x8f"
    neg_mz = mz + b"\x8f"
    canon_el = possible + key + b"\xac"
    rejecting = [
        # Crossing shifts and arithmetic, verified
        # before the false result: the bounded result
        # is a placeholder verifier assumed passing, or
        # known non-zero, either way the false result
        # is reached.
        wrap(mz + b"\x8c\x69\x69"),
        wrap(neg_mz + b"\x8b\x69\x69"),
        wrap(mz + b"\x51\x94\x69\x69"),
        wrap(nz + b"\x01\x82\x93\x69\x69"),
        wrap(nz + b"\x76\x94\x69\x69"),
        wrap(nz + b"\x76\x8f\x93\x69\x69"),
        wrap(mz + canon_el + b"\x94\x69\x69"),
        wrap(neg_mz + canon_el + b"\x93\x69\x69"),
        wrap(mz + b"\x74\x93\x69\x69"),
        # Bounds deciding a comparison, OP_WITHIN and
        # OP_MIN / OP_MAX outright: mz-1 is at least
        # -1, so it is never below -2, never in
        # [-2, -1), and its maximum with 0 is never
        # -1; neg_mz+1 is at most 1, its minimum with
        # 0 never 1; |mz-1| is never -1. The OP_WITHIN
        # over [0, 1) stays canonical unknown.
        wrap(mz + b"\x8c\x01\x82\x9f\x69"),
        wrap(mz + b"\x8c\x01\x82\x4f\xa5\x69"),
        wrap(mz + b"\x8c\x00\x51\xa5\x69\x69"),
        wrap(mz + b"\x8c\x00\xa4\x4f\x9c\x69"),
        wrap(neg_mz + b"\x8b\x00\xa3\x51\x9c\x69"),
        wrap(mz + b"\x8c\x90\x4f\x9c\x69"),
        # Disjoint-range equality: mz-1 never encodes
        # -2, and nz+1 (at least 2) never encodes a
        # canonical result.
        wrap(mz + b"\x8c\x01\x82\x88\x69"),
        wrap(nz + b"\x8b" + canon_el + b"\x88\x69"),
        # A count or an index whose bounds lie wholly
        # outside the legal values: nz+20 as a key
        # count, under one key as a signature count,
        # 0-nz as a count or an OP_ROLL index, and
        # nz+1000 as an index past the stack limit.
        wrap(nz + b"\x01\x14\x93\xae\x69"),
        wrap(nz + b"\x01\x14\x93" + key + b"\x51\xae\x69"),
        wrap(b"\x00" + nz + b"\x94\xae\x69"),
        wrap(b"\x00" + nz + b"\x94\x7a\x75\x69"),
        wrap(nz + b"\x02\xe8\x03\x93\x7a\x75\x69"),
        # A signature slot: nz+1 is known non-zero
        # non-DER, mz-1 empty or non-DER either way.
        wrap(nz + b"\x8b" + key + b"\xad"),
        wrap(mz + b"\x8c" + key + b"\xac\x69"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a bounded-crossing "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: the crossing result dropped or
    # survived in a branch, a count and an index
    # whose bounds cross the legal values, equality
    # and a comparison the bounds do not decide (left
    # unverified), a strict-DER second slot under the
    # consumer, a necessarily unexecuted branch, and
    # the form before activation or unpinned.
    for script_sig in (
            wrap(mz + b"\x8c\x75\x51\x69"),
            wrap(mz + b"\x8c\x63\x75\x51\x67\x6a\x68"),
            wrap(mz + b"\x8c\xae\x69"),
            wrap(mz + b"\x8c\x7a\x75\x69"),
            wrap(mz + b"\x8c\x4f\x88"),
            wrap(mz + b"\x8c\x4f\x9f\x75\x51\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + mz
            + b"\x8c\x69\x69\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_crossing_count_strict_der_rejects():
    # Round 111: a multisig consumer whose count
    # crosses the legal values was unread -- a bounded
    # count (round 110), an affine depth count (rounds
    # 93/98) or a count of unknown bytes (round 86) --
    # although the consumer survives only at a legal
    # count: 0..20 keys, 0..keys signatures, anything
    # else (or an encoding past four bytes) failing at
    # the consumer itself. So the false case forks over
    # every legal value the count element can hold --
    # the bounds intersected with the legal range, the
    # values some non-negative base names for an affine
    # form, every legal value for unknown bytes --
    # resolving the key count first and then the
    # signature count its layout locates, under the
    # round-88 budget charged in bits (a 21-value key
    # count spends five of the six). Only the false
    # case forks: round 83's claim never needed the
    # true case, so it is left dead in each fork, a
    # consumer unread only in the true case no longer
    # blocks a failing false case, and the round-88
    # conditional fork likewise forks only the false
    # case, which is what leaves budget for a wide
    # count under an unknown conditional. The consumer
    # sits inside a conditional testing a canonical
    # unknown result, where exact stack tracking is
    # lost and the false-result simulation is the only
    # reading. Reproduced before the fix: every
    # rejecting form below verified as included at
    # pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # |base-1| is a bounded element (0, open); the
    # count is built while the simulated stack holds
    # only the result, parked on the alt stack while
    # its operands are pushed, then retrieved on top.
    # The zero operands make every legal layout a
    # 0-of-k consumer (or an empty required signature)
    # whose result, dropped or verified, leaves a zero
    # or the false result for the following OP_VERIFY.
    mz = b"\x74\x52\x94\x90"
    opp = b"\x74" + b"\x76\x93\x51\x94" * 5 + b"\x52\x94"
    nz = opp + b"\x90"  # |32*base-1|, known non-zero
    zeros23 = b"\x00" * 23
    rejecting = [
        # Bounded key counts crossing the legal range:
        # mz-1 (21 legal values), min(mz, 1), and the
        # known-non-zero nz (1..20).
        wrap(mz + b"\x8c\x6b" + zeros23 + b"\x6c\xae\x75\x69"),
        wrap(mz + b"\x51\xa3\x6b\x00\x00\x00\x00\x6c\xae\x75\x69"),
        wrap(nz + b"\x6b" + zeros23 + b"\x6c\xae\x75\x69"),
        # Bounded signature count under two keys, plain
        # and VERIFY forms: 0 signatures leaves a true
        # the first OP_VERIFY spends before the false
        # result, 1 or 2 require an empty signature.
        wrap(mz + b"\x8c\x6b\x00\x00\x00\x6c"
             + key + key + b"\x52\xae\x69\x69"),
        wrap(mz + b"\x8c\x6b\x00\x00\x00\x6c"
             + key + key + b"\x52\xaf\x69"),
        # Affine counts: base-1 as key and signature
        # count, and its negation 1-base as a signature
        # count (legal only at base 0 or 1).
        wrap(b"\x74\x52\x94\x6b" + zeros23 + b"\x6c\xae\x75\x69"),
        wrap(b"\x74\x52\x94\x6b\x00\x00\x00\x6c"
             + key + key + b"\x52\xae\x69\x69"),
        wrap(b"\x74\x52\x94\x8f\x6b\x00\x00\x00\x6c"
             + key + key + b"\x52\xae\x69\x69"),
        # Both counts bounded, forked in turn.
        wrap(mz + b"\x51\xa3\x6b" + mz
             + b"\x51\xa3\x6b\x00\x00\x00\x6c\x00\x6c\xae\x69\x69"),
        # A count whose bounds differ between the cases
        # (mz plus the result itself): only the false
        # case forks, the true case left dead.
        wrap(mz + b"\x51\x79\x93\x6b" + zeros23
             + b"\x6c\xae\x75\x69"),
        # A count unread only in the true case (a
        # conditional on the result builds a bounded
        # count there, a known 0 in the false case) no
        # longer blocks the failing false case.
        wrap(b"\x00" * 22
             + b"\x01\x16\x79\x63\x74\x01\x18\x94\x90"
             b"\x67\x00\x68\xae\x75\x69"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a crossing-count "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: the crossing count dropped, a
    # consumer result the false case survives in a
    # branch, a stack too short for the larger legal
    # counts (their operands would reach below the
    # simulated stack), an index whose bounds cross
    # the legal values (it can reach below the
    # simulated stack, so it stays unread), a
    # strict-DER second slot under the consumer, a
    # necessarily unexecuted branch, and the form
    # before activation or unpinned.
    for script_sig in (
            wrap(mz + b"\x8c\x75\x51\x69"),
            wrap(mz + b"\x8c\x6b" + zeros23
                 + b"\x6c\xae\x75\x63\x6a\x67\x51\x68"),
            wrap(mz + b"\x8c\x6b\x00\x00\x6c\xae\x75\x69"),
            wrap(mz + b"\x8c\x7a\x75\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + mz
            + b"\x8c\x6b" + zeros23 + b"\x6c\xae\x75\x69"
            b"\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_crossing_index_strict_der_rejects():
    # Round 112: an OP_PICK / OP_ROLL index the
    # simulation could not read exactly -- a bounded
    # index crossing the legal values (round 110), an
    # affine depth index (rounds 93/98), a canonical
    # unknown result, or unknown bytes -- was unread
    # because it can reach below the simulated stack.
    # But the opcode itself decides the range: a
    # negative index, an encoding past four bytes, or
    # an index past the elements there are (at most
    # 998 below the index under the 1,000-element
    # stack limit) fails at the opcode itself, so the
    # surviving readings are enumerable -- every value
    # landing in the simulated stack, plus one
    # representative reading landing below it, where
    # the element picked or rolled up is unknown
    # bytes. The false case forks over them under the
    # round-88 budget charged in bits, only the false
    # case forking (round 111); a roll landing below
    # moves one element out of the unknown base, so
    # affine forms already on either stack are
    # rewritten against the base one smaller. The
    # consumer sits inside a conditional testing a
    # canonical unknown result, where exact stack
    # tracking is lost and the false-result simulation
    # is the only reading. Reproduced before the fix:
    # every rejecting form below verified as included
    # at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # |base-1| is a bounded element (0, open); the
    # index is built while the simulated stack holds
    # only the result, parked on the alt stack while
    # the zeros it may pick are pushed, then retrieved
    # on top. Every reading picks or rolls a zero, the
    # false result, or an unknown element from below
    # -- the first OP_VERIFY refuses the known ones,
    # the second the zero under an unknown element
    # assumed to pass -- and a negative reading fails
    # at the index opcode itself.
    mz = b"\x74\x52\x94\x90"
    rejecting = [
        # Bounded index crossing zero, pick and roll,
        # and a bounded 0..1 index that cannot reach
        # below the simulated stack at all.
        wrap(mz + b"\x8c\x6b\x00\x00\x6c\x79\x69\x69"),
        wrap(mz + b"\x8c\x6b\x00\x00\x6c\x7a\x69\x69"),
        wrap(mz + b"\x51\xa3\x6b\x00\x6c\x79\x69"),
        # A canonical unknown result as the index,
        # pick and roll: 0 or 1, both naming a zero.
        wrap(b"\x00\x00" + possible + key
             + b"\xac\x79\x69\x69"),
        wrap(b"\x00\x00" + possible + key
             + b"\xac\x7a\x69\x69"),
        # Affine indexes: -base (survives only at 0,
        # naming a zero; negative otherwise) and
        # base-1 (crossing, reaching below).
        wrap(b"\x00\x00\x74\x53\x94\x8f\x79\x69"),
        wrap(b"\x00\x00\x74\x54\x94\x79\x69\x69"),
        # Unknown bytes as the index: OP_IFDUP of the
        # depth base duplicates it only where it is
        # positive, leaving unknown bytes on top; the
        # readings name it, a zero, the false result,
        # or an element below.
        wrap(b"\x00\x00\x74\x53\x94\x73\x79\x69\x69\x69"),
        # The bounded crossing index under a second
        # unknown conditional, whose other branch
        # verifies a zero.
        wrap(possible + key + b"\xac\x63" + mz
             + b"\x8c\x6b\x00\x00\x6c\x79\x69\x69"
             b"\x67\x00\x69\x68"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a crossing-index "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: the round-111 boundary (a crossing
    # roll whose zero reading drops the result and
    # verifies what lay below), a pick the false case
    # survives, the crossing index dropped, a wide
    # index under an unknown conditional whose
    # readings exhaust the fork budget, a strict-DER
    # second slot under the consumer, a necessarily
    # unexecuted branch, and the form before
    # activation or unpinned.
    for script_sig in (
            wrap(mz + b"\x8c\x7a\x75\x69"),
            wrap(b"\x51" + mz + b"\x8c\x79\x69"),
            wrap(mz + b"\x8c\x75\x51\x69"),
            wrap(possible + key + b"\xac\x63" + mz
                 + b"\x8c\x6b" + b"\x00" * 40
                 + b"\x6c\x79\x69\x69\x67\x00\x69\x68"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + mz
            + b"\x8c\x6b\x00\x00\x6c\x79\x69\x69"
            b"\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_no_legal_count_strict_der_rejects():
    # Round 113: a multisig count with no legal value
    # at all was the honest limit round 112 named. An
    # affine depth form can step over the whole legal
    # range -- 32*base-1 is -1, 31, 63, ... and never
    # a key count 0..20 -- so _count_options returned
    # an empty list, and the consumer fork treated it
    # as no fork rather than as failure at the consumer
    # itself, although every surviving reading of the
    # count (a legal value, at most four encoding
    # bytes) is one the element cannot hold: any other
    # value, or a wider encoding, fails execution at
    # the consumer, which is the failure the reading
    # claims either way. The empty list now claims
    # that failure directly, for the key count and for
    # the signature count its layout locates, at no
    # fork-budget cost, exactly as round 112's index
    # with no surviving reading already did. The
    # consumer sits inside a conditional testing a
    # canonical unknown result, where exact stack
    # tracking is lost and the false-result simulation
    # is the only reading. Reproduced before the fix:
    # every rejecting form below verified as included
    # at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = base + possible + key + b"\xac"

    def wrap(inner):
        return canon + b"\x63" + inner + b"\x67\x6a\x68"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        return tx[:41] + bytes([len(script_sig)]) \
            + script_sig + tx[42:]

    # opp is 32*base-1, built while the simulated
    # stack holds only the result and parked on the
    # alt stack while its operands are pushed. Its
    # readings step over 0..20 entirely; opp-1 steps
    # over it shifted, and -opp+20 is 21-32*base,
    # stepping over it from above. step4 is
    # 4*base-1: a legal key count
    # (3, 7, 11, 15, 19) but no legal signature count
    # under two keys, and step2 is 2*base-1, no legal
    # signature count under zero keys.
    opp = b"\x74" + b"\x76\x93\x51\x94" * 5 + b"\x52\x94"
    step4 = b"\x74" + b"\x76\x93\x51\x94" * 2 + b"\x52\x94"
    step2 = b"\x74\x76\x93\x51\x94\x52\x94"
    mz = b"\x74\x52\x94\x90"
    zeros23 = b"\x00" * 23
    rejecting = [
        # No legal key count, plain and VERIFY forms,
        # and the shifted and negated steppings.
        wrap(opp + b"\x6b" + zeros23 + b"\x6c\xae\x75\x69"),
        wrap(opp + b"\x6b" + zeros23 + b"\x6c\xaf\x69"),
        wrap(opp + b"\x8c\x6b" + zeros23 + b"\x6c\xae\x75\x69"),
        wrap(opp + b"\x8f\x01\x14\x93\x6b" + zeros23
             + b"\x6c\xae\x75\x69"),
        # No legal signature count under two keys,
        # plain and VERIFY forms: the wider stepping
        # and the 4*base-1 that is a legal key count.
        wrap(opp + b"\x6b\x00\x00\x00\x6c"
             + key + key + b"\x52\xae\x69\x69"),
        wrap(opp + b"\x6b\x00\x00\x00\x6c"
             + key + key + b"\x52\xaf\x69"),
        wrap(step4 + b"\x6b\x00\x00\x00\x6c"
             + key + key + b"\x52\xae\x69\x69"),
        # No legal signature count under zero keys.
        wrap(step2 + b"\x6b\x00\x6c\x00\xae\x75\x69"),
        # A crossing key count forked first (0 or 1):
        # at 1 the layout locates the stepping
        # signature count, at 0 it locates the key
        # element, past the four-byte limit either way.
        wrap(mz + b"\x51\xa3\x6b" + opp
             + b"\x6b\x00\x6c" + key + b"\x6c\xae\x75\x69"),
        # The no-legal key count under a second unknown
        # conditional, whose other branch verifies a
        # zero: the empty reading spends no fork budget.
        wrap(possible + key + b"\xac\x63" + opp
             + b"\x6b" + zeros23 + b"\x6c\xae\x75\x69"
             b"\x67\x00\x69\x68"),
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a no-legal-count "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: the stepping count dropped, the
    # 4*base-1 form as a key count whose consumer
    # result the false case survives in a branch, a
    # stack too short to locate the signature count
    # (its element would lie below the simulated
    # stack), a strict-DER second slot under the
    # consumer, a necessarily unexecuted branch, and
    # the form before activation or unpinned.
    for script_sig in (
            wrap(opp + b"\x75\x51\x69"),
            wrap(step4 + b"\x6b" + zeros23
                 + b"\x6c\xae\x75\x63\x6a\x67\x51\x68"),
            wrap(opp + b"\x6b\x00\x6c\x52\xae\x75\x69"),
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + possible + key + b"\xac\x63" + opp
            + b"\x6b" + zeros23 + b"\x6c\xae\x75\x69"
            b"\x67\x6a\x68",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_false_case_only_fork_strict_der_rejects():
    # Round 114: round 111 made the conditional, count
    # and index forks fork only the false case, but the
    # three older fork sites -- OP_IFDUP (round 89),
    # OP_SIZE of an affine or bounded element (rounds
    # 97/105) and a canonical multisig count (round 91)
    # -- still forked both canonical cases, charging
    # the round-88 budget once per undecided case and
    # multiplying the assignments by the true case's
    # readings. The claim never needed the true case
    # (round 83), so a fourth such fork in a row was
    # unread purely for budget spent on it: six budget
    # units, two charged per fork, the fourth fork
    # refused. Each site now forks only the false case
    # at a charge of one, and an element undecided only
    # in the true case leaves it dead while the false
    # case is followed deterministically -- so even
    # after six false-case forks exhaust the budget, a
    # true-case-only undecided element no longer
    # blocks. Reproduced before the fix: every
    # rejecting form below verified as included at
    # pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        # The repeated units pass 255 bytes, so the
        # scriptSig length is a varint here.
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    # Each unit leaves the multisig result on the stack
    # and spends one false-case fork: a canonical
    # result IFDUPed and dropped, a depth element sized
    # and dropped with its size, a bounded element
    # sized the same way, and a canonical key count
    # (0 fails the consumer, 1 leaves a true result to
    # drop), plain and VERIFY forms, and a canonical
    # signature count under one key.
    ifdup = canon + b"\x73\x75"
    size = b"\x74\x82\x75\x75"
    bounded_size = b"\x74\x52\x94\x90\x82\x75\x75"
    count = canon + b"\x6b\x00\x00" + key + b"\x6c\xae\x75"
    count_verify = canon + b"\x6b\x00" + possible \
        + b"\x51" + key + b"\x6c\xaf"
    sig_count = canon + b"\x6b\x00" + possible + b"\x6c" \
        + key + b"\x51\xae\x75"
    both_counts = canon + b"\x6b\x00" + possible + b"\x6c" \
        + key + canon + b"\xae\x75"
    rejecting = [
        # Four and six OP_IFDUP forks in a row, the
        # last one's readings verified before a zero.
        base + ifdup * 3 + canon + b"\x73\x69\x69\x00\x69",
        base + ifdup * 5 + canon + b"\x73\x69\x69\x00\x69",
        # Four and six OP_SIZE forks, affine and
        # bounded, then the false result verified.
        base + size * 4 + b"\x69",
        base + size * 6 + b"\x69",
        base + bounded_size * 4 + b"\x69",
        # Four and six canonical key counts, plain
        # and VERIFY consumers, a canonical signature
        # count, and both counts canonical twice (two
        # false-case forks per consumer).
        base + count * 4 + b"\x69",
        base + count * 6 + b"\x69",
        base + count_verify * 4 + b"\x69",
        base + sig_count * 4 + b"\x69",
        base + both_counts * 2 + b"\x69",
        # The three sites mixed: four forks across
        # OP_IFDUP, OP_SIZE and the canonical count.
        base + ifdup + size + count
        + canon + b"\x73\x69\x69\x00\x69",
        # Budget exhausted by six OP_SIZE forks, then
        # an element undecided only in the true case
        # (a canonical result or a depth element in
        # the branch only the true result takes): the
        # false case is deterministic and fails.
        base + size * 6 + b"\x76\x63" + canon
        + b"\x67\x51\x68\x73\x69\x69\x00\x69",
        base + size * 6 + b"\x76\x63\x74\x67\x68\x82\x75\x00\x69",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under repeated false-case-only "
            "forks carries a non-DER signature in a "
            "later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a seventh fork the false case
    # survives (round 122 reads it past the budget by
    # restart, so the surviving variant verifies a
    # known true after it; the size and count seventh
    # forks forget the result the same way);
    # a fork sequence the false case survives (a known
    # true verified after it); a strict-DER second
    # slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            base + ifdup * 6 + canon + b"\x73\x69\x69\x51\x69",
            base + size * 7 + b"\x69",
            base + count * 7 + b"\x69",
            base + ifdup * 3 + canon + b"\x73\x69\x51\x69",
            base + size * 4 + b"\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + ifdup * 3 + canon + b"\x73\x69\x69\x00\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_bounded_arithmetic_strict_der_rejects():
    # Round 115: arithmetic whose result leaves {0, 1}
    # was unread -- a canonical unknown result shifted
    # or negated (OP_1ADD, OP_1SUB, OP_NEGATE), two
    # canonical results or a canonical result and a
    # constant added or subtracted past {0, 1}, an
    # affine form added to or subtracted from a
    # canonical unknown result, and an OP_MIN / OP_MAX
    # the offset does not decide -- although every such
    # result is a value between exact bounds, the
    # round-110 bounded element whose consumers already
    # read it. Each now leaves that bounded element:
    # finite bounds where both operands are finite, one
    # side open where an affine form is. Reproduced
    # before the fix: every rejecting form below
    # verified as included at pinned mainnet height
    # 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    rejecting = [
        # A canonical unknown result shifted or negated
        # past {0, 1}, then the false result verified
        # (the 1..2 form verified first, or compared
        # past 0, or read as a signature slot or by
        # disjoint-range equality).
        base + canon + b"\x8b\x69\x69",
        base + canon + b"\x8c\x75\x69",
        base + canon + b"\x8f\x75\x69",
        base + canon + b"\x8b\x50\xa0\x69\x69",
        base + canon + b"\x8b" + key + b"\xad",
        base + canon + b"\x8b\x55\x88",
        # Two canonical results, or a canonical result
        # and a constant, added or subtracted past
        # {0, 1}.
        base + canon + canon + b"\x93\x75\x69",
        base + canon + b"\x52\x93\x69\x69",
        base + canon + b"\x51\x94\x75\x69",
        # An affine form and a canonical unknown result
        # added or subtracted, either order.
        base + b"\x74" + canon + b"\x93\x69\x69",
        base + b"\x74" + canon + b"\x94\x75\x69",
        base + canon + b"\x74\x94\x75\x69",
        # An OP_MIN / OP_MAX the offset does not decide:
        # a depth element against a constant, a
        # canonical result against a depth element at
        # offset 0 or crossing zero, and two affine
        # forms crossing each other.
        base + b"\x74\x55\xa4\x69\x69",
        base + b"\x74\x55\xa3\x69\x69",
        base + b"\x6b\x74" + canon + b"\xa3\x75\x6c\x69",
        base + b"\x74\x55\x94" + canon + b"\xa4\x75\x69",
        base + b"\x74\x76\x93\x74\x55\x93\xa4\x69\x69",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under bounded arithmetic "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a bounded sequence the false case
    # survives (a known true verified after it); a
    # strict-DER second slot under the consumer; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            base + canon + b"\x8b\x75\x51\x69",
            base + b"\x74\x55\xa4\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + canon + b"\x8b\x69\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_unknown_bytes_numeric_strict_der_rejects():
    # Round 116: an element of unknown bytes as a
    # numeric operand was unread -- a unary, binary or
    # OP_WITHIN operand picked up from below the
    # simulated stack (a canonical index reaching below
    # it), or the OP_SIZE of one -- although the opcode
    # itself bounds it: past four encoding bytes
    # execution fails at that opcode, the failure the
    # reading claims either way, and at four bytes or
    # fewer its signed-magnitude value lies between
    # -(2**31 - 1) and 2**31 - 1, the round-110 bounded
    # element every numeric consumer already reads. Each
    # such operand is now read as that bounded element,
    # the bounds only widening the values it can hold.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"
    # A canonical index picks the result itself or
    # reaches below the simulated stack, where the
    # element picked up has unknown bytes.
    pick = canon + b"\x79"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    rejecting = [
        # A unary consumer of the unknown element, then
        # the false result verified (the OP_ABS form
        # shifted to known non-zero and read as a
        # signature slot).
        base + pick + b"\x8b\x75\x69",
        base + pick + b"\x8c\x75\x69",
        base + pick + b"\x8f\x75\x69",
        base + pick + b"\x91\x75\x69",
        base + pick + b"\x90\x8b" + key + b"\xad",
        # A binary consumer against a constant, a
        # canonical unknown result, an affine depth form
        # (a bounded index reaching below it) or itself
        # duplicated; OP_MIN, OP_BOOLAND against zero and
        # a comparison the same way.
        base + pick + b"\x51\x93\x75\x69",
        base + pick + b"\x51\x94\x75\x69",
        base + pick + canon + b"\x93\x75\x69",
        base + b"\x74" + canon + b"\x8b\x79\x93\x75\x69",
        base + pick + b"\x76\x94\x75\x69",
        base + pick + b"\x51\xa3\x75\x69",
        base + pick + b"\x00\x9a\x69\x69",
        base + pick + b"\x00\xa0\x75\x69",
        # OP_WITHIN with the unknown element as x, and
        # as all three operands duplicated.
        base + pick + b"\x00\x51\xa5\x75\x69",
        base + pick + b"\x76\x76\xa5\x75\x69",
        # The OP_SIZE of the unknown element, itself
        # unknown bytes, read numerically.
        base + pick + b"\x82\x8b\x75\x75\x69",
    ]
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an unknown-bytes numeric "
            "consumer carries a non-DER signature in a "
            "later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a numeric sequence on the unknown
    # element the false case survives (a known true
    # verified after it); a strict-DER second slot under
    # the consumer; a necessarily unexecuted branch; and
    # the form before activation or unpinned.
    for script_sig in (
            base + pick + b"\x8b\x75\x51\x69",
            base + pick + b"\x51\xa3\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + pick + b"\x8b\x75\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_affine_verify_equality_strict_der_rejects():
    # Round 117: an OP_VERIFY, OP_EQUAL or
    # OP_EQUALVERIFY on an affine depth form was unread
    # -- OP_VERIFY where the form can be zero, equality
    # against a constant some base makes equal and
    # another does not -- although the either-way
    # argument already reads every other undecided
    # verifier that way (round 84): the verifier either
    # fails there, the failure the reading claims, or
    # passes and the following code is followed, and
    # OP_EQUAL leaves a canonical unknown result. A
    # constant no base makes byte-equal is decided the
    # other way: the affine element's encoding is
    # minimal, so a non-minimal constant (negative
    # zero, a padded 1), a value the form's equation
    # never names (a doubled form against an odd
    # constant, a negated form against a positive one,
    # a depth against -1), or a longer constant is a
    # known false equality, so OP_EQUALVERIFY on it
    # fails necessarily and OP_EQUAL leaves a known
    # false. Reproduced before the fix: every rejecting
    # form below verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    # The unknown base itself: OP_DEPTH over the result
    # is base + 1, shifted back to the base, which is
    # zero exactly when nothing lay below the form.
    aff = b"\x74\x8c"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    rejecting = [
        # OP_VERIFY on a form that can be zero, then the
        # false result verified: the first verify fails
        # at the base that zeroes the form and the
        # second fails either way. (The forms are
        # non-zero on this concrete stack, so the
        # known-stack reading does not decide them; the
        # strict-DER reading, whose base is unknown,
        # does.)
        base + aff + b"\x8c\x69\x69",
        base + aff + b"\x8c\x8c\x69\x69",
        base + aff + b"\x8c\x8f\x69\x69",
        base + aff + b"\x8c\x76\x69\x69\x69",
        # Equality against a constant some base makes
        # equal: OP_EQUALVERIFY assumed passing before
        # the result is verified, OP_EQUAL leaving a
        # canonical unknown result dropped or verified
        # before it.
        base + b"\x74\x51\x88\x69",
        base + aff + b"\x00\x88\x69",
        base + b"\x01\x81" + aff + b"\x8c\x88\x69",
        base + aff + b"\x00\x87\x75\x69",
        base + aff + b"\x00\x87\x69\x69",
        base + aff + b"\x76\x93\x00\x88\x69",
        base + aff + b"\x8c\x01\x81\x87\x75\x69",
    ]
    # A constant no base makes byte-equal is a known
    # false equality in the unknown-base reading
    # itself: OP_EQUALVERIFY on it fails necessarily
    # and OP_EQUAL leaves a known false. (On a concrete
    # stack the known-stack reading rejects these too,
    # so pin the reading directly.)
    from merkle_demo import _false_result_fails
    for suffix in (aff + b"\x01\x80\x88",
                   aff + b"\x02\x01\x00\x88",
                   b"\x74\x01\x81\x88",
                   aff + b"\x01\x80\x87\x69",
                   aff + b"\x76\x93\x51\x88",
                   aff + b"\x8f\x51\x88",
                   aff + b"\x06\x01\x02\x03\x04\x05\x06\x88"):
        assert _false_result_fails(suffix, 0), suffix.hex()
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an affine verify/equality "
            "consumer carries a non-DER signature in a "
            "later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: an affine verify or equality the
    # false case survives (a known true verified after
    # the result is dropped; a known-false equality
    # dropped the same way); a strict-DER second slot
    # under the consumer; a necessarily unexecuted
    # branch; and the form before activation or
    # unpinned.
    for script_sig in (
            base + aff + b"\x8c\x69\x75\x51\x69",
            base + aff + b"\x00\x87\x75\x75\x51\x69",
            base + aff + b"\x01\x80\x87\x75\x75\x51\x69",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae"
            + aff + b"\x8c\x69\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_below_stack_strict_der_rejects():
    # Round 118: a consumer reaching below the
    # simulated stack claimed nothing -- a stack move,
    # verifier, conditional test, equality, numeric,
    # OP_WITHIN or hash operand, signature check, or
    # multisig slot below the form, or an
    # OP_FROMALTSTACK into the alt stack below the
    # simulation -- although the elements there are
    # unknown bytes: either they are not there and the
    # opcode underflows, the failure the reading claims
    # either way, or it runs on those unknown bytes,
    # materialized as placeholders at the bottom of the
    # simulated stack. Materializing k main-stack
    # elements shrinks the unknown base by k, so affine
    # depth forms already on either stack are rewritten
    # against the smaller base; a known OP_PICK /
    # OP_ROLL index reaching below materializes the
    # elements it names, and an index past the 998 that
    # can lie below it fails at the opcode itself. A
    # multisig count itself below the simulated stack
    # stayed unread until round 119. Reproduced
    # before the fix: every
    # rejecting form below verified as included at
    # pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    # One element below the form, so concrete execution
    # survives the suffix and only the unknown-base
    # reading decides it.
    below = b"\x51" + base
    save = b"\x76\x6b"       # DUP TOALTSTACK
    restore = b"\x6c\x69"    # FROMALTSTACK VERIFY

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    rejecting = [
        below + b"\x7c\x75\x69",        # SWAP DROP VERIFY
        below + b"\x6e\x77\x77\x69",    # 2DUP NIP NIP VERIFY
        # The result saved to the alt stack while the
        # consumer below runs, then verified.
        below + save + b"\x75\x69" + restore,   # VERIFY below
        b"\x51\x6b" + base + b"\x6c\x75\x69",   # FROMALTSTACK
        below + save + b"\x75\x63\x51\x67\x51\x68\x75"
        + restore,                              # OP_IF below
        below + save + b"\x87\x75" + restore,   # EQUAL below
        below + save + b"\x93\x75" + restore,   # OP_ADD below
        below + save + b"\x52\xa5\x75" + restore,
        # OP_WITHIN with x below
        below + save + b"\x75\x8b\x75" + restore,
        # OP_1ADD below
        below + save + b"\x75\xa8\x75" + restore,
        # OP_SHA256 below
        # OP_CHECKSIG with the signature below (a
        # possible signature concretely, so the
        # known-stack reading does not decide it).
        possible + base + save + b"\xac\x75" + restore,
        # OP_CHECKMULTISIG with its dummy slot below.
        below + save + b"\x00\xae\x75" + restore,
        below + b"\x51\x79\x75\x69",    # OP_1 PICK below
        below + b"\x51\x7a\x75\x69",    # OP_1 ROLL below
        below + save + b"\x75\x73\x75\x6c\x69",
        # OP_IFDUP below
        below + save + b"\x75\x82\x75" + restore,
        # OP_SIZE below
        below + save + b"\x75\x6b\x6c\x75" + restore,
        # OP_TOALTSTACK below
    ]
    # Materializing rewrites an affine form against the
    # smaller base: base - 1, materialized past one
    # element by OP_ROT, is at least 0 in the
    # materialized reading (the underflow reading fails
    # at OP_ROT), so equality against -1 is a known
    # false; equality against 0 stays undecided and the
    # false case survives it. A known index past the
    # 998 elements that can lie below it fails at
    # OP_PICK itself. (On a concrete stack the
    # known-stack reading rejects these too, so pin the
    # reading directly.)
    from merkle_demo import _false_result_fails
    affine = save + b"\x74\x8c\x8c\x7b\x75"
    assert _false_result_fails(
        affine + b"\x4f\x88\x6c\x75\x51\x69", 0)
    assert not _false_result_fails(
        affine + b"\x00\x88\x75\x6c\x75\x51\x69", 0)
    assert _false_result_fails(b"\x02\xe7\x03\x79\x75\x69", 0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a below-stack consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a below-stack consumer the false
    # case survives (SWAP VERIFY verifies the element
    # below and leaves the result unverified); a
    # multisig count itself below the simulated stack
    # whose consumer result and the saved result are
    # both dropped (round 119 reads the count, so
    # this is the surviving variant); a strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            below + b"\x7c\x69",
            b"\x00" + possible + b"\x51" + key + b"\x51"
            + base + save + b"\x75\xae\x75\x6c\x75\x51\x69",
            b"\x51\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae\x7c\x75\x69",
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_count_below_stack_strict_der_rejects():
    # Round 119: a multisig count itself below the
    # simulated stack stayed unread (round 118's
    # honest limit). A signature count below, under a
    # known key count, is located exactly by the
    # layout, so it materializes like round 118's
    # slots and forks over its legal values as round
    # 111 already forks a simulated unknown count. A
    # key count below -- the simulated main stack
    # empty at the consumer -- is read by abstraction
    # instead of forking both counts (231 layouts,
    # past the fork budget): the consumer either
    # fails there, the failure the reading claims
    # either way, or pops its 3..43 elements from
    # below the simulation and leaves a canonical
    # unknown result (plain form) or nothing (VERIFY
    # form, followed on assumed passing), so the
    # simulated main stack restarts from that over
    # the shrunk unknown base; an affine form on the
    # alt stack widens to the bounded element the
    # at-least-three-element shrink leaves.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    save = b"\x76\x6b"       # DUP TOALTSTACK
    restore = b"\x6c\x69"    # FROMALTSTACK VERIFY
    # Consumer layouts below the form, so concrete
    # execution survives the suffix and only the
    # unknown-base reading decides it: a full 1-of-1
    # layout (key count below), and layouts missing
    # only the key count the suffix pushes (signature
    # count below).
    full = b"\x00" + possible + b"\x51" + key + b"\x51"
    sig1 = b"\x00" + possible + b"\x51" + key
    sig0 = b"\x00\x00"
    sig2 = (b"\x00" + possible + possible + b"\x52"
            + key + key)

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    rejecting = [
        full + base + save + b"\x75\xae\x75" + restore,
        full + base + save + b"\x75\xaf" + restore,
        full + base + save + b"\x75\xae\x69" + restore,
        full + base + save + b"\x75\xae\x75\xae\x75"
        + restore,
        sig1 + base + save + b"\x75\x51\xae\x75" + restore,
        sig0 + base + save + b"\x75\x00\xae\x75" + restore,
        sig2 + base + save + b"\x75\x52\xae\x75" + restore,
        sig1 + base + save + b"\x75\x51\xaf" + restore,
    ]
    # The alt-stack affine widening and the fork
    # budget are pinned directly on the simulation:
    # a depth element (base + 1) saved to the alt
    # stack before a key-count-below consumer is at
    # least 4 in the surviving reading (the consumer
    # popped at least three elements of the base), so
    # numeric equality against 3 fails either way
    # while equality against 4 stays undecided and
    # the false case survives it; a signature count
    # below a key count of 20 forks 21 values (five
    # budget bits), and at four the consumer is read
    # by abstraction instead (round 121).
    from merkle_demo import _false_result_fails
    assert _false_result_fails(
        b"\x74\x6b\x75\xae\x75\x6c\x53\x9d", 0)
    assert not _false_result_fails(
        b"\x74\x6b\x75\xae\x75\x6c\x54\x9d\x51\x69", 0)
    assert _false_result_fails(
        save + b"\x75\x01\x14\xae\x75" + restore, 0)
    assert _false_result_fails(
        save + b"\x75\x01\x14\xae\x75" + restore, 0,
        _forks=4)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a count-below consumer "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a count-below consumer the false
    # case survives (its result and the saved result
    # both dropped, key count and signature count
    # alike); a strict-DER second slot under the
    # consumer; a necessarily unexecuted branch; and
    # the form before activation or unpinned.
    for script_sig in (
            full + base + save
            + b"\x75\xae\x75\x6c\x75\x51\x69",
            sig1 + base + save
            + b"\x75\x51\xae\x75\x6c\x75\x51\x69",
            full + b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae" + save
            + b"\x75\xae\x75" + restore,
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_unknown_key_count_strict_der_rejects():
    # Round 120: a key count simulated as unknown
    # bytes, a bounded element or an affine form,
    # with its layout below the simulation, forked
    # both counts (round 111) and exhausted the
    # fork budget at large key counts -- five bits
    # for the keys, then up to five more for the
    # signature count its layout locates -- round
    # 119's stated honest limit, although round
    # 119's abstraction reads the same consumer
    # without forking either count. Where the two
    # forks together would pass the budget, the
    # consumer is now read that way instead: it
    # either fails there, the failure the reading
    # claims either way, or pops its keys +
    # signatures + 3 elements and leaves a
    # canonical unknown result (plain form) or
    # nothing (VERIFY form, followed on assumed
    # passing), so the simulated main stack
    # restarts from that over the shrunk unknown
    # base, the simulated elements it may or may
    # not have popped forgotten into that base; an
    # affine form on the alt stack widens to the
    # bounded element the at-least shrink the
    # smallest legal key count leaves. Where the
    # forks fit the budget they still run, keeping
    # their narrower reading. Reproduced before
    # the fix: every rejecting form below verified
    # as included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    save = b"\x76\x6b"       # DUP TOALTSTACK
    restore = b"\x6c\x69"    # FROMALTSTACK VERIFY
    # Consumer layouts below the form, so concrete
    # execution survives the suffix and only the
    # unknown-base reading decides it. Each suffix
    # builds its key count a different unread way
    # over a concrete 0-of-1 layout: OP_SWAP brings
    # it up from below as unknown bytes (the top
    # two prefix elements swap into key-then-count
    # order), OP_1ADD on an element below leaves
    # the bounded script-number range, OP_DEPTH
    # minus two is an affine form naming the
    # concrete depth three as one key, and a
    # simulated key swapped with an element below
    # leaves the count unknown over a simulated
    # key slot.
    swap_layout = b"\x00\x00\x51" + key
    bounded_layout = b"\x00\x00" + key + b"\x00"
    affine_layout = b"\x00\x00" + key
    simulated_key = b"\x00\x00\x51"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    rejecting = [
        swap_layout + base + save + b"\x75\x7c\xae\x75"
        + restore,
        swap_layout + base + save + b"\x75\x7c\xaf"
        + restore,
        swap_layout + base + save + b"\x75\x7c\xae\x69"
        + restore,
        swap_layout + swap_layout + base + save
        + b"\x75\x7c\xae\x75\x7c\xae\x75" + restore,
        bounded_layout + base + save + b"\x75\x8b\xae\x75"
        + restore,
        bounded_layout + base + save + b"\x75\x8b\xaf"
        + restore,
        affine_layout + base + save
        + b"\x75\x74\x52\x94\xae\x75" + restore,
        simulated_key + base + save + b"\x75" + key
        + b"\x7c\xae\x75" + restore,
    ]
    # The alt-stack affine widening and the saved
    # budget are pinned directly on the simulation:
    # a depth element (base + 1) saved to the alt
    # stack before an unknown-key-count consumer is
    # at least 4 in the surviving reading (the
    # OP_SWAP materialized two elements of the
    # base, and the consumer popped at least one
    # more), so numeric equality against 3 fails
    # either way while equality against 4 stays
    # undecided and the false case survives it; and
    # the abstraction spends no fork budget at all.
    from merkle_demo import _false_result_fails
    assert _false_result_fails(
        b"\x74\x6b\x75\x7c\xae\x75\x6c\x53\x9d", 0)
    assert not _false_result_fails(
        b"\x74\x6b\x75\x7c\xae\x75\x6c\x54\x9d\x51\x69", 0)
    assert _false_result_fails(
        save + b"\x75\x7c\xae\x75" + restore, 0, _forks=0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an unknown-key-count "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: an unknown-key-count consumer
    # the false case survives (its result and the
    # saved result both dropped); a strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            swap_layout + base + save
            + b"\x75\x7c\xae\x75\x6c\x75\x51\x69",
            swap_layout + b"\x00" + possible + possible
            + b"\x52" + key + key + b"\x52\xae" + save
            + b"\x75\x7c\xae\x75" + restore,
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_count_fork_budget_strict_der_rejects():
    # Round 121: a signature count below the
    # simulated stack (or simulated as unknown
    # bytes, a bounded element or an affine form)
    # under a known large key count forks up to 21
    # legal values at five budget bits, so earlier
    # forks leaving fewer claimed nothing -- round
    # 120's stated honest limit -- and a canonical
    # count with no budget left claimed nothing,
    # although rounds 119-120's abstraction reads
    # either consumer without forking: it either
    # fails there, the failure the reading claims
    # either way, or pops at least the smallest
    # legal count's layout (keys + 3, or keys +
    # signatures + 3 at the smallest legal
    # signature count) and leaves a canonical
    # unknown result (plain form) or nothing
    # (VERIFY form, followed on assumed passing),
    # so the simulated main stack restarts from
    # that over the shrunk unknown base, an alt
    # affine form widening by that at-least shrink.
    # Where a fork fits the remaining budget it
    # still runs, keeping its narrower reading.
    # Reproduced before the fix: every rejecting
    # form below verified as included at pinned
    # mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    save = b"\x76\x6b"       # DUP TOALTSTACK
    restore = b"\x6c\x69"    # FROMALTSTACK VERIFY
    # A budget spender the false case survives in
    # every fork: a canonical unknown result tested
    # by a conditional whose branches both leave a
    # dropped true. Two spenders leave four of the
    # six budget bits, fewer than a 21-value
    # signature-count fork; six leave none for a
    # canonical count.
    spender = possible + key + b"\xac\x63\x51\x67\x51\x68\x75"
    # Consumer layouts below the form, so concrete
    # execution survives the suffix and only the
    # unknown-base reading decides it: a full
    # 0-of-20 layout missing only the key count
    # the suffix pushes (signature count below),
    # and layouts whose signature count the suffix
    # builds as unknown bytes (OP_SWAP), a bounded
    # element (OP_1ADD), an affine form (OP_DEPTH
    # OP_1SUB) or a canonical unknown result
    # (OP_CHECKSIG).
    sig_below = b"\x00\x00" + key * 20
    unknown_sig = b"\x00\x00"
    bounded_sig = b"\x00\x4f"
    dummy_only = b"\x00"
    keys20 = key * 20 + b"\x01\x14"

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    rejecting = [
        sig_below + base + save + b"\x75" + spender * 2
        + b"\x01\x14\xae\x75" + restore,
        sig_below + base + save + b"\x75" + spender * 2
        + b"\x01\x14\xaf" + restore,
        sig_below + base + save + b"\x75" + spender * 2
        + b"\x01\x14\xae\x69" + restore,
        unknown_sig + base + save + b"\x75" + spender * 2
        + b"\x7c" + keys20 + b"\xae\x75" + restore,
        bounded_sig + base + save + b"\x75" + spender * 2
        + b"\x8b" + keys20 + b"\xae\x75" + restore,
        dummy_only + base + save + b"\x75" + spender * 2
        + b"\x74\x8c" + keys20 + b"\xae\x75" + restore,
        dummy_only + base + save + b"\x75" + spender * 6
        + possible + key + b"\xac" + key + b"\x51\xae\x75"
        + restore,
        dummy_only + base + save + b"\x75" + spender * 6
        + possible + key + b"\xac" + key + b"\x51\xaf"
        + restore,
    ]
    # The alt-stack affine widening and the saved
    # budget are pinned directly on the simulation:
    # a depth element (base + 1) saved to the alt
    # stack before a signature-count-below consumer
    # under 20 keys is at least 23 in the surviving
    # reading (the consumer popped at least 22
    # elements of the base), so numeric equality
    # against 22 fails either way while equality
    # against 23 stays undecided and the false case
    # survives it; and the abstraction spends no
    # fork budget at all, for the signature-count
    # fork and the canonical fork alike.
    from merkle_demo import _false_result_fails
    assert _false_result_fails(
        b"\x74\x6b\x75\x01\x14\xae\x75\x6c\x01\x16\x9d", 0,
        _forks=4)
    assert not _false_result_fails(
        b"\x74\x6b\x75\x01\x14\xae\x75\x6c\x01\x17\x9d"
        b"\x51\x69", 0, _forks=4)
    assert _false_result_fails(
        save + b"\x75\x01\x14\xae\x75" + restore, 0,
        _forks=0)
    assert _false_result_fails(
        save + b"\x75" + possible + key + b"\xac" + key
        + b"\x51\xae\x75" + restore, 0, _forks=0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a count-fork-budget "
            "consumer carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a count-fork-budget consumer
    # the false case survives (its result and the
    # saved result both dropped); a strict-DER
    # second slot under the consumer; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            sig_below + base + save + b"\x75" + spender * 2
            + b"\x01\x14\xae\x75\x6c\x75\x51\x69",
            sig_below + b"\x00" + possible + possible
            + b"\x52" + key + key + b"\x52\xae" + save
            + b"\x75" + spender * 2 + b"\x01\x14\xae\x75"
            + restore,
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_fork_budget_restart_strict_der_rejects():
    # Round 122: the remaining non-conditional fork
    # sites still claimed nothing past the budget --
    # OP_IFDUP on an element of undecided truthiness
    # (round 89), OP_SIZE of an affine or bounded
    # element (rounds 97/105), and an OP_PICK /
    # OP_ROLL index fork (round 112) -- round 121's
    # stated honest limit, although each either fails
    # there (an underflow the materialized elements
    # stand for, an illegal index), the failure the
    # reading claims either way, or leaves a top
    # element a restart keeps: the OP_IFDUP element
    # itself, duplicated or not, an affine form
    # widened to its bounded value bounds; the
    # non-negative OP_SIZE result as a bounded
    # element; the picked or rolled element as
    # unknown bytes. The simulated stack below that
    # top is forgotten into the unknown base and an
    # alt affine form widens at no guaranteed
    # shrink, exactly the rounds 119-121 restart.
    # Where a fork fits the remaining budget it
    # still runs, keeping its narrower reading; an
    # undecided conditional past the budget still
    # claims nothing. Reproduced before the fix:
    # every rejecting form below verified as
    # included at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"
    save = b"\x76\x6b"       # DUP TOALTSTACK
    restore = b"\x6c\x69"    # FROMALTSTACK VERIFY
    # A budget spender the false case survives in
    # every fork: a canonical unknown result tested
    # by a conditional whose branches both leave a
    # dropped true. Six spenders leave no budget
    # for the fork site under test.
    spender = possible + key + b"\xac\x63\x51\x67\x51\x68\x75"
    prefix = base + save + b"\x75" + spender * 6
    targets = [
        canon + b"\x73\x75",            # IFDUP canonical
        canon + b"\xa8\x73\x75",        # IFDUP digest
        b"\x74\x73\x75",                # IFDUP affine
        b"\x74\x90\x73\x75",            # IFDUP bounded
        b"\x74\x82\x75\x75",            # SIZE affine
        b"\x74\x90\x82\x75\x75",        # SIZE bounded
        b"\x51" + canon + b"\x79\x75",  # PICK canonical
        b"\x51" + canon + b"\x7a\x75",  # ROLL canonical
        b"\x51\x52" + canon + b"\x8b\x79\x75",
        canon + b"\x7c\x82\x79\x75",    # PICK unknown
        canon + b"\x7c\x82\x7a\x75",    # ROLL unknown
        b"\x51\x52\x74\x8c\x8c\x79\x75",  # PICK affine
    ]
    rejecting = [prefix + target + restore
                 for target in targets]

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])  # re-chain
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    # The alt-stack widening and the saved budget
    # are pinned directly on the simulation: a depth
    # element (base + 1) saved to the alt stack
    # before an OP_IFDUP past the budget widens to
    # at least 1, so numeric equality against 0
    # fails either way while equality against 1
    # stays undecided and the false case survives
    # it; and each restart claims with no fork
    # budget at all.
    from merkle_demo import _false_result_fails
    assert _false_result_fails(
        b"\x74\x6b\x75" + canon + b"\x73\x75\x6c\x50\x9d",
        0, _forks=0)
    assert not _false_result_fails(
        b"\x74\x6b\x75" + canon + b"\x73\x75\x6c\x51\x9d"
        b"\x51\x69", 0, _forks=0)
    for target in targets:
        assert _false_result_fails(
            save + b"\x75" + target + restore, 0,
            _forks=0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a fork-budget restart "
            "carries a non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a fork-budget restart the false
    # case survives (its result and the saved result
    # both dropped); an undecided conditional past
    # the budget, the remaining honest limit; a
    # strict-DER second slot under the restart; a
    # necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            prefix + targets[0] + b"\x6c\x75\x51\x69",
            prefix + canon + b"\x63\x51\x67\x51\x68\x75"
            + restore,
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae" + save + b"\x75"
            + spender * 6 + targets[0] + restore,
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_conditional_budget_strict_der_rejects():
    # Round 123: an undecided conditional past the
    # fork budget still claimed nothing, round 122's
    # stated honest limit, although a branch's only
    # effects are on the main and alt stacks: the
    # conditional either fails inside a branch, the
    # failure the reading claims either way, or
    # reaches its matching OP_ENDIF with some two
    # stacks, and forgetting both simulated stacks
    # into their unknown bases widens every execution
    # that reaches the code after it. That code is
    # now followed on the widening; a conditional
    # with no matching OP_ENDIF, or a truncated push
    # inside it, still claims nothing here.
    # Reproduced before the fix: every rejecting form
    # below verified as included at pinned mainnet
    # height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"
    save = b"\x76\x6b"       # DUP TOALTSTACK
    restore = b"\x6c\x69"    # FROMALTSTACK VERIFY
    # A budget spender the false case survives in
    # every fork: a canonical unknown result tested
    # by a conditional whose branches both leave a
    # dropped true. Six spenders leave no budget
    # for the conditional under test.
    spender = possible + key + b"\xac\x63\x51\x67\x51\x68\x75"
    prefix = base + save + b"\x75" + spender * 6
    targets = [
        canon + b"\x63\x51\x67\x51\x68\x00\x69",
        canon + b"\x64\x51\x68\x51\x52\x9d",  # NOTIF
        b"\x74\x63\x51\x67\x51\x68\x00\x69",  # affine
        b"\x74\x90\x63\x51\x67\x51\x68\x00\x69",  # bounded
        canon + b"\xa8\x63\x51\x67\x51\x68\x00\x69",  # digest
        canon + b"\x7c\x82\x63\x51\x67\x51\x68\x00\x69",
        # A pushed OP_ENDIF byte closes nothing, and a
        # nested conditional is counted, not followed.
        canon + b"\x63\x01\x68\x63\x51\x68\x67\x51\x68\x00\x69",
        # A branch touching the alt stack is forgotten
        # with both stacks.
        canon + b"\x63\x51\x6b\x67\x51\x6c\x75\x68\x00\x69",
    ]
    rejecting = [prefix + target for target in targets]

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    # The widening is pinned directly on the
    # simulation: each abstraction claims with no
    # fork budget at all; a depth element saved to
    # the alt stack before the conditional is
    # forgotten with it, so numeric equality against
    # 0 after the OP_ENDIF stays undecided and the
    # false case survives it; and a conditional with
    # no matching OP_ENDIF, or a truncated push
    # inside it, claims nothing here.
    from merkle_demo import _false_result_fails
    for target in targets:
        assert _false_result_fails(
            save + b"\x75" + target, 0, _forks=0)
    assert not _false_result_fails(
        b"\x74\x6b\x75" + canon
        + b"\x63\x51\x67\x51\x68\x6c\x00\x9d\x51\x69",
        0, _forks=0)
    assert not _false_result_fails(
        canon + b"\x63\x51", 0, _forks=0)
    assert not _false_result_fails(
        canon + b"\x63\x05\x01\x02", 0, _forks=0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a conditional-budget "
            "abstraction carries a non-DER signature in "
            "a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a conditional abstraction the
    # false case survives (a known true verified
    # after it, or the saved result restored -- the
    # alt stack is forgotten, so the restore reads
    # unknown bytes and is assumed to pass); a
    # strict-DER second slot under the abstraction;
    # a necessarily unexecuted branch; and the form
    # before activation or unpinned.
    for script_sig in (
            prefix + canon + b"\x63\x51\x67\x51\x68\x51\x69",
            prefix + canon + b"\x63\x51\x67\x51\x68\x75"
            + restore,
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae" + save + b"\x75"
            + spender * 6 + targets[0],
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_undefined_opcode_strict_der_rejects():
    # Round 124: an undefined opcode (0xBA and up,
    # round 52) inside a branch only the false result
    # opens fell through the false-result simulation
    # unread -- rounds 52/55 judge one only where
    # execution is known from the bytes alone, and
    # round 81's executed-failure reading covered
    # OP_RETURN and the reserved forms, not these.
    # Executed, an undefined opcode is a bad opcode
    # in a scriptSig or a nested witnessScript
    # (neither is a tapscript, so the OP_CHECKSIGADD
    # / OP_SUCCESS readings never apply), so the
    # false case fails either way exactly as under
    # OP_NOTIF OP_RETURN. Reproduced before the fix:
    # every rejecting form below verified as included
    # at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"
    targets = [
        b"\x64\xba\x68\x51",          # NOTIF BA ENDIF 1
        b"\x63\x51\x67\xbb\x68",      # IF 1 ELSE BB ENDIF
        b"\x64\x51\x63\xff\x68\x68",  # nested taken branch
        b"\x76\x64\xfe\x68\x75\x51",  # DUP NOTIF FE DROP
        b"\x64\xbc\x67\x51\x68",      # NOTIF BC ELSE 1
        # A known-true branch around the false test.
        b"\x51\x63\x64\xbd\x68\x68\x51",
        # The result saved, an undecided conditional
        # forked, the saved result then tested.
        b"\x76\x6b\x75" + canon
        + b"\x63\x51\x67\x51\x68\x75\x6c\x64\xbe\x68\x51",
        # The result carried over the alt stack.
        b"\x6b\x51\x6c\x64\xbf\x68\x51",
    ]
    rejecting = [base + target for target in targets]

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    # The whole undefined range is pinned directly on
    # the simulation: every byte from 0xBA up fails
    # the false case under OP_NOTIF, and none claims
    # under OP_IF, where only the true case opens it.
    from merkle_demo import _false_result_fails
    for opcode in range(0xBA, 0x100):
        assert _false_result_fails(
            bytes([0x64, opcode, 0x68, 0x51]), 0)
        assert not _false_result_fails(
            bytes([0x63, opcode, 0x68, 0x51]), 0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under an undefined opcode in "
            "the false branch carries a non-DER "
            "signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: an undefined opcode only the true
    # case opens; one dead in both cases; one an
    # OP_ELSE flips dead in the false case; a
    # strict-DER second slot; a necessarily
    # unexecuted branch; and the form before
    # activation or unpinned.
    for script_sig in (
            base + b"\x63\xba\x68\x51",
            base + b"\x00\x63\xba\x68\x75\x51",
            base + b"\x64\x51\x67\xba\x68\x51",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae" + targets[0],
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_both_branches_fail_strict_der_rejects():
    # Round 125: round 123's conditional abstraction
    # steps over the branches of an undecided
    # conditional past the fork budget and widens
    # every execution that reaches the matching
    # OP_ENDIF -- but when no execution reaches it,
    # the widening claimed nothing it should. A
    # conditional whose taken and not-taken segments
    # (a repeated OP_ELSE toggles the level) each
    # carry an executed-failure or undefined opcode
    # at the conditional's own level fails whichever
    # way the tested element falls, because every
    # opcode before it in its segment either fails
    # first or lets execution reach it, and no opcode
    # skips the next. Reproduced before the fix:
    # every rejecting form below verified as included
    # at pinned mainnet height 900,030, although the
    # same conditional within the fork budget already
    # claimed.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"
    save = b"\x76\x6b"       # DUP TOALTSTACK
    # Six budget spenders the false case survives in
    # every fork (round 123), leaving no budget for
    # the conditional under test.
    spender = possible + key + b"\xac\x63\x51\x67\x51\x68\x75"
    prefix = base + save + b"\x75" + spender * 6
    targets = [
        canon + b"\x63\x6a\x67\xba\x68\x51",
        canon + b"\x64\xba\x67\x6a\x68\x51",  # NOTIF
        # A repeated OP_ELSE: the taken segments are
        # the first and third, the not-taken the
        # second, and each parity fails.
        canon + b"\x63\x51\x67\xba\x67\x6a\x68\x51",
        # A failure after a closed nested conditional
        # is at this conditional's own level again.
        canon + b"\x63\x51\x63\x51\x68\x6a\x67\xba\x68\x51",
        b"\x74\x63\x6a\x67\xba\x68\x51",      # affine
        b"\x74\x90\x63\x6a\x67\xba\x68\x51",  # bounded
        canon + b"\xa8\x63\x6a\x67\xba\x68\x51",  # digest
        canon + b"\x63\x50\x67\x89\x68\x51",  # reserved
    ]
    rejecting = [prefix + target for target in targets]

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    # The reading is pinned directly on the
    # simulation: each target claims with no fork
    # budget at all, while a surviving segment, no
    # OP_ELSE, a pushed failure byte, and a failure
    # only inside a nested undecided conditional
    # claim nothing there.
    from merkle_demo import _false_result_fails
    for target in targets:
        assert _false_result_fails(
            save + b"\x75" + target, 0, _forks=0)
    for surviving in (
            canon + b"\x63\x51\x67\xba\x68\x51",
            canon + b"\x63\x6a\x68\x51",
            canon + b"\x63\x01\x6a\x75\x67\xba\x68\x51",
            canon + b"\x63" + canon
            + b"\x63\x6a\x67\x51\x68\x67\xba\x68\x51",
            canon + b"\x63\x6a\x67\x51\x67\x51\x68\x51"):
        assert not _false_result_fails(
            save + b"\x75" + surviving, 0, _forks=0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a both-branches-fail "
            "conditional carries a non-DER signature "
            "in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a segment that survives, no
    # OP_ELSE, a pushed failure byte, a failure only
    # inside a nested undecided conditional, a
    # strict-DER second slot, a necessarily
    # unexecuted branch, and the form before
    # activation or unpinned.
    for script_sig in (
            prefix + canon + b"\x63\x51\x67\xba\x68\x51",
            prefix + canon + b"\x63\x6a\x68\x51",
            prefix + canon + b"\x63\x01\x6a\x75\x67\xba\x68\x51",
            prefix + canon + b"\x63" + canon
            + b"\x63\x6a\x67\x51\x68\x67\xba\x68\x51",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae" + save + b"\x75"
            + spender * 6 + targets[0],
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_branch_stack_failure_strict_der_rejects():
    # Round 126: round 125 read an executed-failure or
    # undefined opcode in each segment parity of an
    # undecided conditional past the fork budget, but a
    # segment that necessarily fails for a stack reason
    # -- OP_0 OP_VERIFY in both branches -- still
    # claimed nothing there, round 125's stated honest
    # limit, although the conditional fails whichever
    # way the tested element falls exactly as under
    # OP_RETURN in both branches. The abstraction scan
    # now follows, per segment parity, the known
    # constants a segment itself pushes over an unknown
    # base, carried across that parity's
    # repeated-OP_ELSE segments. Reproduced before the
    # fix: every rejecting form below verified as
    # included at pinned mainnet height 900,030,
    # although the same conditional within the fork
    # budget already claimed.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"
    save = b"\x76\x6b"       # DUP TOALTSTACK
    # Six budget spenders the false case survives in
    # every fork (round 123), leaving no budget for
    # the conditional under test.
    spender = possible + key + b"\xac\x63\x51\x67\x51\x68\x75"
    prefix = base + save + b"\x75" + spender * 6
    wrong_digest = hashlib.sha256(b"\x02").digest()
    targets = [
        canon + b"\x63\x00\x69\x67\x00\x69\x68\x51",
        # NOTIF; a numeric verifier and a pushed
        # negative zero verified.
        canon + b"\x64\x51\x52\x9d\x67\x01\x80\x69\x68\x51",
        # A repeated OP_ELSE: the taken parity keeps
        # its stack across the not-taken segment, so
        # the 1 pushed in the first segment is what
        # the third segment's OP_2 fails against.
        canon + b"\x63\x51\x67\x00\x69\x67\x52\x9d\x68\x51",
        # A known false after a closed nested
        # conditional; a known negative OP_PICK index.
        canon + b"\x63\x51\x63\x51\x68\x00\x69"
        + b"\x67\x4f\x79\x68\x51",
        # An oversized known numeric operand; a
        # known-false OP_CHECKSIGVERIFY.
        b"\x74\x63\x05\x01\x02\x03\x04\x05\x8b"
        + b"\x67\x00\x00\xad\x68\x51",
        # A comparison verified false; a digest
        # equality that cannot hold.
        b"\x74\x90\x63\x52\x51\x9f\x69\x67\x51\xa8\x20"
        + wrong_digest + b"\x88\x68\x51",
        # Boolean consumers on known constants.
        canon + b"\xa8\x63\x51\x00\x9a\x69"
        + b"\x67\x00\x00\x9b\x69\x68\x51",
        # OP_WITHIN outside its range; a known
        # negative OP_ROLL index.
        canon + b"\x63\x53\x51\x52\xa5\x69\x67\x4f\x7a\x68\x51",
    ]
    rejecting = [prefix + target for target in targets]

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    # The reading is pinned directly on the
    # simulation: each target claims with no fork
    # budget at all, while a surviving segment, no
    # OP_ELSE, a pushed failure sequence, a failure
    # only inside a nested undecided conditional, a
    # verifier on an unknown depth element, and a
    # repeated-OP_ELSE form whose not-taken segment
    # survives claim nothing there.
    from merkle_demo import _false_result_fails
    for target in targets:
        assert _false_result_fails(
            save + b"\x75" + target, 0, _forks=0)
    for surviving in (
            canon + b"\x63\x51\x69\x67\x00\x69\x68\x51",
            canon + b"\x63\x00\x69\x68\x51",
            canon + b"\x63\x02\x00\x69\x75\x67\x00\x69\x68\x51",
            canon + b"\x63" + canon
            + b"\x63\x00\x69\x67\x51\x68\x67\x00\x69\x68\x51",
            canon + b"\x63\x74\x69\x67\x00\x69\x68\x51",
            canon + b"\x63\x00\x69\x67\x51\x67\x51\x69\x68\x51",
            canon + b"\x63\x51\x69\x67\x51\x69\x68\x51"):
        assert not _false_result_fails(
            save + b"\x75" + surviving, 0, _forks=0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a both-branches "
            "stack-failure conditional carries a "
            "non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a segment that survives, no
    # OP_ELSE, a pushed failure sequence, a failure
    # only inside a nested undecided conditional, a
    # strict-DER second slot, a necessarily
    # unexecuted branch, and the form before
    # activation or unpinned.
    for script_sig in (
            prefix + canon + b"\x63\x51\x69\x67\x00\x69\x68\x51",
            prefix + canon + b"\x63\x00\x69\x68\x51",
            prefix + canon
            + b"\x63\x02\x00\x69\x75\x67\x00\x69\x68\x51",
            prefix + canon + b"\x63" + canon
            + b"\x63\x00\x69\x67\x51\x68\x67\x00\x69\x68\x51",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae" + save + b"\x75"
            + spender * 6 + targets[0],
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_branch_altstack_failure_strict_der_rejects():
    # Round 127: round 126's parity scan followed the
    # known constants a segment pushes on the main
    # stack, but OP_TOALTSTACK dropped the known top
    # and OP_FROMALTSTACK returned an unknown element,
    # so a segment parking a known false and verifying
    # it on return -- OP_0 OP_TOALTSTACK
    # OP_FROMALTSTACK OP_VERIFY in both branches --
    # still claimed nothing past the fork budget,
    # although the conditional fails whichever way the
    # tested element falls and the same conditional
    # within the budget already claimed. Each parity
    # now carries a local altstack over its unknown
    # base, kept across its repeated-OP_ELSE segments
    # like the main local stack; an element pulled
    # from the unknown alt base, or parked before a
    # nested conditional resets both suffixes, stays
    # unknown. Reproduced before the fix: every
    # rejecting form below verified as included at
    # pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"
    save = b"\x76\x6b"       # DUP TOALTSTACK
    # Six budget spenders the false case survives in
    # every fork (round 123), leaving no budget for
    # the conditional under test.
    spender = possible + key + b"\xac\x63\x51\x67\x51\x68\x75"
    prefix = base + save + b"\x75" + spender * 6
    alt_fail = b"\x00\x6b\x6c\x69"  # 0 TOALT FROMALT VERIFY
    targets = [
        canon + b"\x63" + alt_fail + b"\x67" + alt_fail
        + b"\x68\x51",
        # NOTIF form.
        canon + b"\x64" + alt_fail + b"\x67" + alt_fail
        + b"\x68\x51",
        # A repeated OP_ELSE: the taken parity parks
        # the 0 in its first segment and verifies it
        # on return in its third, across the
        # not-taken segment.
        canon + b"\x63\x00\x6b\x67" + alt_fail
        + b"\x67\x6c\x69\x68\x51",
        # Two parked elements return in LIFO order:
        # the 1 verifies, then the 0 does not.
        canon + b"\x63\x00\x51\x6b\x6b\x6c\x6c\x69\x69"
        + b"\x67" + alt_fail + b"\x68\x51",
        # A parked 1 against a pushed 2.
        canon + b"\x63\x51\x6b\x52\x6c\x9d\x67" + alt_fail
        + b"\x68\x51",
        # An intervening passing verifier.
        canon + b"\x63\x00\x6b\x51\x69\x6c\x69\x67"
        + alt_fail + b"\x68\x51",
        # Affine tested element.
        b"\x74\x63" + alt_fail + b"\x67" + alt_fail
        + b"\x68\x51",
        # Digest tested element; the parked 0 returns
        # after the 1 above it is dropped.
        canon + b"\xa8\x63" + alt_fail
        + b"\x67\x51\x00\x6b\x75\x6c\x69\x68\x51",
    ]
    rejecting = [prefix + target for target in targets]

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    # The reading is pinned directly on the
    # simulation: each target claims with no fork
    # budget at all, while a parked known true, an
    # element returned from the unknown alt base, a
    # parked element never returned, a parked element
    # a nested conditional resets away, a failure
    # only inside a nested undecided conditional, and
    # a repeated-OP_ELSE form whose not-taken segment
    # survives claim nothing there.
    from merkle_demo import _false_result_fails
    for target in targets:
        assert _false_result_fails(
            save + b"\x75" + target, 0, _forks=0)
    for surviving in (
            canon + b"\x63\x51\x6b\x6c\x69\x67" + alt_fail
            + b"\x68\x51",
            canon + b"\x63\x6c\x69\x67\x6c\x69\x68\x51",
            canon + b"\x63\x00\x6b\x67" + alt_fail
            + b"\x68\x51",
            canon + b"\x63\x00\x6b\x51\x63\x51\x68\x6c\x69"
            + b"\x67" + alt_fail + b"\x68\x51",
            canon + b"\x63" + canon + b"\x63" + alt_fail
            + b"\x67\x51\x68\x67" + alt_fail + b"\x68\x51",
            canon + b"\x63" + alt_fail
            + b"\x67\x51\x67\x51\x69\x68\x51",
            canon + b"\x63\x51\x6b\x6c\x69"
            + b"\x67\x51\x6b\x6c\x69\x68\x51"):
        assert not _false_result_fails(
            save + b"\x75" + surviving, 0, _forks=0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a both-branches "
            "altstack-failure conditional carries a "
            "non-DER signature in a later slot")
    # The same form inside a nested P2WSH
    # witnessScript rejects on the witness path too
    # (round 72).
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    # Still verify: a parked known true, an element
    # returned from the unknown alt base, a parked
    # element a nested conditional resets away, a
    # failure only inside a nested undecided
    # conditional, a strict-DER second slot, a
    # necessarily unexecuted branch, and the form
    # before activation or unpinned.
    for script_sig in (
            prefix + canon + b"\x63\x51\x6b\x6c\x69\x67"
            + alt_fail + b"\x68\x51",
            prefix + canon + b"\x63\x6c\x69\x67\x6c\x69"
            + b"\x68\x51",
            prefix + canon + b"\x63\x00\x6b\x51\x63\x51\x68"
            + b"\x6c\x69\x67" + alt_fail + b"\x68\x51",
            prefix + canon + b"\x63" + canon + b"\x63"
            + alt_fail + b"\x67\x51\x68\x67" + alt_fail
            + b"\x68\x51",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae" + save + b"\x75"
            + spender * 6 + targets[0],
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why


def test_anchor_checkmultisig_branch_multi_stack_move_failure_strict_der_rejects():
    # Round 128: round 127's parity scan reset both
    # known suffixes at the unmodelled multi-element
    # stack moves, so a segment that surfaces a known
    # false through one -- OP_0 OP_1 OP_2DUP OP_VERIFY
    # OP_VERIFY and its OP_3DUP / OP_2OVER / OP_2ROT /
    # OP_2SWAP forms in both branches -- still claimed
    # nothing past the fork budget, although the moves
    # are plain permutations/copies and the conditional
    # fails whichever way the tested element falls.
    # Each move is now read on the parity's local
    # stack, elements pulled from the unknown base
    # staying unknown. Reproduced before the fix:
    # every rejecting form below verified as included
    # at pinned mainnet height 900,030.
    from merkle_demo import (anchor_root, embed_anchor,
                             build_op_return_anchor_transaction,
                             header_at,
                             parse_bitcoin_transaction,
                             restamp_block, simulated_chain,
                             tx_merkle_branch, tx_merkle_root,
                             verify_anchor_inclusion)
    root = secrets.token_bytes(32)
    prev = secrets.token_bytes(32)
    coinbase = secrets.token_bytes(32)
    height = 900_030
    key = b"\x21\x02" + _GENERATOR_X  # compressed, on-curve
    possible = b"\x09\x30\x06\x02\x01\x01\x02\x01\x01\x01"
    padded_r = b"\x0a\x30\x07\x02\x02\x00\x01\x02\x01\x01\x01"
    base = (b"\x00" + possible + padded_r + b"\x52"
            + key + key + b"\x52\xae")
    canon = possible + key + b"\xac"
    save = b"\x76\x6b"       # DUP TOALTSTACK
    spender = possible + key + b"\xac\x63\x51\x67\x51\x68\x75"
    prefix = base + save + b"\x75" + spender * 6
    bodies = [
        b"\x00\x51\x6e\x69\x69",              # 2DUP
        b"\x00\x51\x52\x6f\x69\x69\x69",      # 3DUP
        b"\x00\x51\x52\x53\x70\x69\x69",      # 2OVER
        b"\x00\x51\x52\x53\x72\x69\x69",      # 2SWAP
        b"\x00\x51\x52\x53\x54\x55\x71\x69\x69",  # 2ROT
    ]
    targets = [
        canon + b"\x63" + body + b"\x67" + body + b"\x68\x51"
        for body in bodies
    ] + [
        # NOTIF form.
        canon + b"\x64" + bodies[0] + b"\x67" + bodies[0]
        + b"\x68\x51",
        # Repeated OP_ELSE: the taken parity pushes
        # 0 1 in its first segment and duplicates and
        # verifies them in its third.
        canon + b"\x63\x00\x51\x67" + bodies[0]
        + b"\x67\x6e\x69\x69\x68\x51",
        # Affine tested element.
        b"\x74\x63" + bodies[3] + b"\x67" + bodies[3]
        + b"\x68\x51",
        # Digest tested element.
        canon + b"\xa8\x63" + bodies[2] + b"\x67"
        + bodies[2] + b"\x68\x51",
    ]
    rejecting = [prefix + target for target in targets]

    def verdict(tx, at=height, chain_name="bitcoin",
                expected="bitcoin"):
        chain = simulated_chain(at - 26, 1_700_000_000, 40)
        txid = parse_bitcoin_transaction(tx)["txid"]
        header = header_at(chain, at)
        header["merkle_root"] = tx_merkle_root([coinbase, txid])
        restamp_block(chain, at, header["time"])
        anchor = anchor_root(root, block_time=header["time"],
                             block_height=at, chain=chain_name)
        anchor["inclusion"] = {
            "tx": tx.hex(), "txid": txid.hex(), "index": 1,
            "branch": [{"sibling": step["sibling"].hex(),
                        "is_left": step["is_left"]}
                       for step in tx_merkle_branch(
                           [coinbase, txid], 1)]}
        return verify_anchor_inclusion(
            anchor, chain, require_real_tx=True,
            expected_chain=expected)

    def with_scriptsig(script_sig):
        tx = build_op_return_anchor_transaction(
            root, prev, change_value=1000, change_script=b"\x51")
        length = bytes([len(script_sig)]) \
            if len(script_sig) < 0xFD else \
            b"\xfd" + len(script_sig).to_bytes(2, "little")
        return tx[:41] + length + script_sig + tx[42:]

    from merkle_demo import _false_result_fails
    for target in targets:
        assert _false_result_fails(
            save + b"\x75" + target, 0, _forks=0)
    for surviving_body in (
            b"\x51\x52\x6e\x69\x69",   # known trues duplicated
            b"\x6e\x69\x69",           # unknown base duplicated
            b"\x00\x51\x6e\x69",       # false never verified
            b"\x51\x52\x53\x54\x72\x69\x69"):  # 2SWAP of trues
        surviving = (canon + b"\x63" + surviving_body
                     + b"\x67" + surviving_body + b"\x68\x51")
        assert not _false_result_fails(
            save + b"\x75" + surviving, 0, _forks=0)
    for script_sig in rejecting:
        ok, why = verdict(with_scriptsig(script_sig))
        assert not ok and "scriptSig" in why \
            and "strict DER" in why, why
    consumed = rejecting[0]
    ok, why = verdict(with_scriptsig(consumed), at=100_026,
                      chain_name="signet", expected="signet")
    assert not ok and "strict DER" in why, why
    try:
        embed_anchor(
            simulated_chain(height - 26, 1_700_000_000, 40),
            height, root, tx_bytes=with_scriptsig(consumed))
    except ValueError:
        pass
    else:
        raise AssertionError(
            "embed_anchor built an anchor whose plain "
            "CHECKMULTISIG under a both-branches "
            "multi-stack-move-failure conditional carries "
            "a non-DER signature in a later slot")
    def varint(n):
        return bytes([n]) if n < 0xFD else \
            b"\xfd" + n.to_bytes(2, "little")

    script = consumed + b"\x51"
    program = b"\x00\x20" + hashlib.sha256(script).digest()
    script_sig = bytes([len(program)]) + program
    raw = (2).to_bytes(4, "little") + b"\x00\x01\x01" \
        + bytes([7]) * 32 + (0).to_bytes(4, "little") \
        + varint(len(script_sig)) + script_sig \
        + (0xFFFFFFFD).to_bytes(4, "little") \
        + b"\x02" + (0).to_bytes(8, "little") \
        + b"\x22\x6a\x20" + root \
        + (1000).to_bytes(8, "little") + b"\x01\x51" \
        + b"\x01" + varint(len(script)) + script \
        + (0).to_bytes(4, "little")
    ok, why = verdict(raw)
    assert not ok and "witnessScript" in why \
        and "strict DER" in why, why
    for script_sig in (
            prefix + canon + b"\x63\x51\x52\x6e\x69\x69"
            + b"\x67\x51\x52\x6e\x69\x69\x68\x51",
            prefix + canon + b"\x63\x6e\x69\x69"
            + b"\x67\x6e\x69\x69\x68\x51",
            prefix + canon + b"\x63\x00\x51\x52\x53\x72\x69"
            + b"\x67" + bodies[3] + b"\x68\x51",
            b"\x00" + possible + possible + b"\x52"
            + key + key + b"\x52\xae" + save + b"\x75"
            + spender * 6 + targets[0],
            b"\x00\x63" + consumed + b"\x68\x51"):
        ok, why = verdict(with_scriptsig(script_sig))
        assert ok, why
    ok, why = verdict(with_scriptsig(consumed), at=363_724)
    assert ok, why
    ok, why = verdict(with_scriptsig(consumed), expected=None)
    assert ok, why
