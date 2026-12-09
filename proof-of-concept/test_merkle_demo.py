"""Tests for the forensic-email Merkle demo. Run: python3 -m pytest test_merkle_demo.py -q"""

import hashlib
import secrets

from merkle_demo import (
    author_sign,
    author_verify,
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
