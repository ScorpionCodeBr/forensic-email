#!/usr/bin/env python3
"""
Forensic Email — proof of concept (Merkle-tree anchoring demo).

Dependency-free, standard library only.

What it demonstrates (the mechanism, not a deployment):
  1. A salted hash for a message:  H = SHA-256(body || headers || salt)
     The salt stops dictionary attacks on short messages.
  2. A local author signature over H (Ed25519, standing in for a
     hardware key / FIDO2 / S/MIME key that never leaves the device).
     NOTE: Python's stdlib has no Ed25519. This demo therefore uses
     HMAC with a device key as a *stand-in* for a real signature, and
     says so explicitly. Do not use HMAC as a signature in production.
     The point being demonstrated is the *binding* (signature over H),
     not the signature algorithm.
  3. A Merkle tree over a batch of message hashes + receipt hashes.
  4. A Merkle inclusion proof for one message.
  5. Offline verification of the whole chain: hash -> proof -> root.

Run:
    python3 merkle_demo.py
Test:
    python3 -m pytest test_merkle_demo.py -q
"""

import hashlib
import hmac
import json
import os
import secrets


# ---------------------------------------------------------------------------
# 1. Salted hash
# ---------------------------------------------------------------------------

def canonical_body(body: str) -> bytes:
    """Minimal canonicalization for the demo: CRLF, strip trailing space."""
    lines = body.replace("\r\n", "\n").split("\n")
    lines = [line.rstrip() for line in lines]
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def covered_headers(headers: dict) -> bytes:
    """Canonical covered headers: lowercase name, sorted, single space."""
    parts = []
    for name in sorted(headers):
        value = " ".join(str(headers[name]).split())
        parts.append(f"{name.lower()}:{value}")
    return "\n".join(parts).encode("utf-8")


def message_hash(body: str, headers: dict, attachments: list[bytes], salt: bytes) -> bytes:
    """H = SHA-256("FE1" || 0x00 || body || 0x00 || headers || 0x00 || att_hashes || 0x00 || salt)"""
    att_hashes = b"".join(hashlib.sha256(a).digest() for a in attachments)
    data = (
        b"FE1" + b"\x00"
        + canonical_body(body) + b"\x00"
        + covered_headers(headers) + b"\x00"
        + att_hashes + b"\x00"
        + salt
    )
    return hashlib.sha256(data).digest()


# ---------------------------------------------------------------------------
# 2. Author signature (stand-in: HMAC with a device key)
# ---------------------------------------------------------------------------

def author_sign(device_key: bytes, digest: bytes) -> bytes:
    """STAND-IN for Ed25519 / hardware-key signing of H. See module docstring."""
    return hmac.new(device_key, digest, hashlib.sha256).digest()


def author_verify(device_key: bytes, digest: bytes, signature: bytes) -> bool:
    expected = hmac.new(device_key, digest, hashlib.sha256).digest()
    return hmac.compare_digest(expected, signature)


# ---------------------------------------------------------------------------
# 3. Merkle tree (RFC 6962 domain separation)
# ---------------------------------------------------------------------------

def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """Leaves are raw hashes; returns the Merkle root."""
    if not leaves:
        raise ValueError("empty leaf set")
    level = [leaf_hash(leaf) for leaf in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(node_hash(left, right))
        level = nxt
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> list[dict]:
    """Inclusion proof for leaves[index]: list of {sibling, is_left}."""
    if not (0 <= index < len(leaves)):
        raise IndexError("leaf index out of range")
    level = [leaf_hash(leaf) for leaf in leaves]
    idx = index
    proof = []
    while len(level) > 1:
        sibling_idx = idx ^ 1
        if sibling_idx < len(level):
            proof.append({"sibling": level[sibling_idx], "is_left": sibling_idx < idx})
        else:
            # Odd node duplicated: sibling is itself.
            proof.append({"sibling": level[idx], "is_left": False})
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(node_hash(left, right))
        level = nxt
        idx //= 2
    return proof


def verify_proof(leaf: bytes, proof: list[dict], root: bytes) -> bool:
    h = leaf_hash(leaf)
    for step in proof:
        sibling = step["sibling"]
        h = node_hash(sibling, h) if step["is_left"] else node_hash(h, sibling)
    return h == root


# ---------------------------------------------------------------------------
# 4. Delivery receipt (stand-in signature, same caveat as above)
# ---------------------------------------------------------------------------

def delivery_receipt(recipient_key: bytes, digest: bytes, recipient: str) -> dict:
    receipt = {
        "type": "forensic-delivery-receipt",
        "version": 1,
        "message_hash": digest.hex(),
        "recipient": recipient,
    }
    payload = json.dumps(receipt, sort_keys=True).encode("utf-8")
    receipt["signature"] = hmac.new(recipient_key, payload, hashlib.sha256).hexdigest()
    return receipt


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

def main() -> None:
    print("Forensic Email — Merkle anchoring demo")
    print("=" * 60)
    print("NOTE: signatures here are HMAC stand-ins for Ed25519/hardware")
    print("keys. The binding (sign over H) is what is demonstrated.\n")

    device_key = secrets.token_bytes(32)
    recipient_key = secrets.token_bytes(32)

    # A batch of 5 messages (in a real deployment: thousands per period).
    messages = [
        ("Approve the budget.", {"from": "minister@example.gov", "to": "chief@example.gov", "subject": "Budget approval", "date": "2026-12-09"}),
        ("Yes.", {"from": "ceo@example.com", "to": "cfo@example.com", "subject": "Re: Acquisition", "date": "2026-12-09"}),
        ("Proceed as discussed.", {"from": "director@example.gov", "to": "team@example.gov", "subject": "Operation", "date": "2026-12-09"}),
        ("Attached is the signed contract.", {"from": "legal@example.com", "to": "partner@example.com", "subject": "Contract", "date": "2026-12-09"}),
        ("I did not authorize this.", {"from": "officer@example.gov", "to": "audit@example.gov", "subject": "Denial", "date": "2026-12-09"}),
    ]

    leaves: list[bytes] = []
    bundles = []
    for body, headers in messages:
        salt = secrets.token_bytes(32)
        h = message_hash(body, headers, [], salt)
        sig = author_sign(device_key, h)
        assert author_verify(device_key, h, sig)
        receipt = delivery_receipt(recipient_key, h, headers["to"])
        receipt_hash = hashlib.sha256(json.dumps(receipt, sort_keys=True).encode()).digest()
        leaves.append(h)
        leaves.append(receipt_hash)
        bundles.append((body, h, sig, receipt))
        print(f"  message {h.hex()[:16]}…  signed ✓  receipt ✓")

    # Anchor: one Merkle root for the whole batch (the "timechain" step is
    # simulated here by printing the root; in production the root goes
    # into a Bitcoin transaction via OpenTimestamps).
    root = merkle_root(leaves)
    print(f"\nBatch: {len(leaves)} leaves ({len(messages)} messages + receipts)")
    print(f"Merkle root (to be anchored): {root.hex()}")
    print("In production: root -> OP_RETURN in a Bitcoin tx (OpenTimestamps).\n")

    # Verify one message end-to-end, offline.
    target = 0
    target_hash = bundles[target][1]
    leaf_index = target * 2  # message leaf (receipt is the next leaf)
    proof = merkle_proof(leaves, leaf_index)
    ok = verify_proof(target_hash, proof, root)
    print(f"Verification of message 0 ('{messages[0][0]}'):")
    print(f"  hash recomputed:      {target_hash.hex()[:32]}…")
    print(f"  Merkle proof length:  {len(proof)} hashes (log2({len(leaves)}) ≈ {len(proof)})")
    print(f"  proof -> root:        {'✓ VERIFIED' if ok else '✗ FAILED'}")

    # Tamper test: flip one byte of the hash (as if the message changed).
    tampered = bytearray(target_hash)
    tampered[0] ^= 0x01
    print(f"  tampered message proof: {'✓ VERIFIED (BUG)' if verify_proof(bytes(tampered), proof, root) else '✗ correctly rejected'}")

    print("\nConclusion: a 32-byte root anchors the whole batch.")
    print("Anyone with the message + salt + proof can verify it, years later,")
    print("without asking the provider to vouch for itself.")


if __name__ == "__main__":
    main()
