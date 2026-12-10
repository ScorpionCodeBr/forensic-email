#!/usr/bin/env python3
"""
Forensic Email — proof of concept (Hash-Time Binding layer demo).

Dependency-free, standard library only.

What it demonstrates (the mechanism, not a deployment):
  1. A salted hash for a message:  H = SHA-256(body || headers || salt)
     The salt stops dictionary attacks on short messages.
  2. A local author signature over H (Ed25519, standing in for a
     hardware key / S/MIME key that never leaves the device).
     NOTE: Python's stdlib has no Ed25519. This demo therefore uses
     HMAC with a device key as a *stand-in* for a real signature, and
     says so explicitly. Do not use HMAC as a signature in production.
     The point being demonstrated is the *binding* (signature over H),
     not the signature algorithm.
  3. A Merkle tree over a batch of signature-bound message leaves
     plus receipt hashes. A message leaf is SHA-256(H || sig): the
     anchor then proves the *signature* existed no later than the
     anchor time, not just the hash — a key obtained later cannot
     produce a verifying bundle for a hash anchored before the
     signature existed (adversarial review C1, research round 3).
  4. A Merkle inclusion proof for one message.
  5. Offline verification of the whole chain: hash -> proof -> root.
  6. A simulated timechain anchor: the root is recorded with a block
     time, and a claimed send time is checked against it. The anchor
     proves the hash existed NO LATER THAN the block time; a claimed
     send time after the anchor is refuted, a claim before it is
     consistent. It does not prove the exact minute of sending.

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


def bind_signature(digest: bytes, signature: bytes) -> bytes:
    """Signature-bound leaf: SHA-256(H || sig).

    The anchored leaf commits to the signature bytes, so the anchor
    proves the signature existed no later than the anchor time. An
    adversary who anchors a fabricated hash now and obtains the
    author's key later can sign the hash — but the new signature
    yields a different leaf, and that leaf is not in the anchored
    tree. (Research round 3; adversarial review C1.)
    """
    return hashlib.sha256(digest + signature).digest()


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
# 5. Timechain anchor (simulated)
# ---------------------------------------------------------------------------
# In production the Merkle root is embedded in a Bitcoin transaction
# (OP_RETURN, via OpenTimestamps) and the anchor time is the block time
# of that transaction. Here we record the same fields without
# broadcasting, so the time logic can be demonstrated and tested.

def anchor_root(root: bytes, block_time: int, block_height: int = 0,
                confirmations: int = 1, chain: str = "bitcoin",
                external: bool = True) -> dict:
    """Record a (simulated) timechain anchor for a Merkle root.

    The anchor MUST be on an external public blockchain (external=True):
    a chain operated by the mail provider itself does not count, even
    with a valid Merkle proof — it would be the server witnessing
    itself under another name (see ARCHITECTURE.md §5.4).
    """
    return {
        "root": root.hex(),
        "block_time": block_time,
        "block_height": block_height,
        "confirmations": confirmations,
        "chain": chain,
        "external": external,
    }


def verify_time_claim(claimed_send_time: int, anchor: dict) -> bool:
    """True iff the claimed send time is not later than the anchor time.

    A message cannot have been sent after the public record already
    contains its hash: a claim S > A is refuted. A claim S <= A is
    consistent with the anchor (the message existed no later than A).
    """
    return claimed_send_time <= anchor["block_time"]


def verify_anchored_message(leaf: bytes, proof: list[dict], anchor: dict) -> bool:
    """Full chain: hash -> Merkle proof -> root, and root == anchored root.

    An anchor on a non-external (provider-operated) chain fails
    verification even if the Merkle proof is valid.
    """
    if not anchor.get("external", False):
        return False
    root = bytes.fromhex(anchor["root"])
    return verify_proof(leaf, proof, root)


# ---------------------------------------------------------------------------
# 6. Anchor cost and send-time window (research round 5)
# ---------------------------------------------------------------------------
# The anchor is cheap at typical fees and ruinously expensive in a fee
# spike, and the send-time window is hours in fair weather and unbounded
# under congestion if the anchorer defers rather than pays. These two
# helpers make both facts computable instead of asserted
# (IMPLEMENTATION.md §4.1; ARCHITECTURE.md §5.7).

def anchor_cost_usd(fee_rate_sat_vb: float, tx_size_vb: int = 140,
                    btc_price_usd: float = 50_000.0) -> float:
    """Cost in USD of one anchor transaction at a given fee rate.

    A reference anchor is a ~140 vB native-SegWit transaction (one
    input, two outputs, one OP_RETURN carrying the 32-byte root).
    At 2 sat/vB and BTC ≈ US$ 50,000 that is ≈ US$ 0.14; at the
    20 April 2024 peak (1,805 sat/vB median) it is ≈ US$ 126.
    """
    sats = fee_rate_sat_vb * tx_size_vb
    return sats * 1e-8 * btc_price_usd


def send_time_window_seconds(period_seconds: int = 600, confirmations: int = 6,
                             block_time_slop_seconds: int = 7200,
                             congestion_delay_seconds: int = 0) -> int:
    """Width in seconds of the provable send-time window.

    The window is the anchor period T, plus the confirmation delay
    (about 10 minutes per confirmation), plus block-time slop (a
    Bitcoin block timestamp is miner-chosen: valid if greater than
    the median of the previous 11 blocks and less than network time
    + 2 hours, so up to 7,200 s of slop), plus any congestion delay
    while the anchorer waits for fees to fall. With T = 600 s and
    6 confirmations the fair-weather window is 600 + 3,600 + 7,200
    = 11,400 s (3 h 10 min) — hours, not "tens of minutes".
    Congestion delay is unbounded unless the anchorer's fee policy
    caps it (IMPLEMENTATION.md §4.1); a 12-day deferral — as
    happened to one public OpenTimestamps user in August 2026, whose
    batch was anchored 12 days late after a broken stamp step —
    makes the window 12 days wide.
    """
    confirmation_delay = confirmations * 600
    return (period_seconds + confirmation_delay
            + block_time_slop_seconds + congestion_delay_seconds)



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
        # The message leaf is the SIGNATURE-BOUND leaf, not the raw
        # hash: the anchor must bind the signature's time as well as
        # the content's (research round 3; adversarial review C1).
        bound_leaf = bind_signature(h, sig)
        leaves.append(bound_leaf)
        leaves.append(receipt_hash)
        bundles.append((body, h, sig, receipt, bound_leaf))
        print(f"  message {h.hex()[:16]}…  signed ✓  receipt ✓")

    # Anchor: one Merkle root for the whole batch (the "timechain" step is
    # simulated here by printing the root; in production the root goes
    # into a Bitcoin transaction via OpenTimestamps).
    root = merkle_root(leaves)
    print(f"\nBatch: {len(leaves)} leaves ({len(messages)} signature-bound message leaves + receipts)")
    print(f"Merkle root (to be anchored): {root.hex()}")
    print("In production: root -> OP_RETURN in a Bitcoin tx (OpenTimestamps).\n")

    # Verify one message end-to-end, offline.
    target = 0
    target_leaf = bundles[target][4]
    leaf_index = target * 2  # message leaf (receipt is the next leaf)
    proof = merkle_proof(leaves, leaf_index)
    ok = verify_proof(target_leaf, proof, root)
    print(f"Verification of message 0 ('{messages[0][0]}'):")
    print(f"  hash recomputed:      {bundles[target][1].hex()[:32]}…")
    print(f"  signature-bound leaf: {target_leaf.hex()[:32]}…")
    print(f"  Merkle proof length:  {len(proof)} hashes (log2({len(leaves)}) ≈ {len(proof)})")
    print(f"  proof -> root:        {'✓ VERIFIED' if ok else '✗ FAILED'}")

    # Tamper test: flip one byte of the leaf (as if the message or its
    # signature changed).
    tampered = bytearray(target_leaf)
    tampered[0] ^= 0x01
    print(f"  tampered message proof: {'✓ VERIFIED (BUG)' if verify_proof(bytes(tampered), proof, root) else '✗ correctly rejected'}")

    # Later-signing test (adversarial review C1): an attacker who
    # obtains a key later signs the same hash — the new signature
    # yields a different bound leaf, which is not in the anchored tree.
    attacker_key = secrets.token_bytes(32)
    late_sig = author_sign(attacker_key, bundles[target][1])
    late_leaf = bind_signature(bundles[target][1], late_sig)
    print(f"  later signature proof: {'✓ VERIFIED (BUG)' if verify_proof(late_leaf, proof, root) else '✗ correctly rejected — a signature made after anchoring binds to no anchored leaf'}")

    # Anchor the root with a block time 10 minutes after the claimed
    # send time (the reference anchor period T = 10 minutes).
    from datetime import datetime, timezone
    claimed_send = int(datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc).timestamp())
    anchor = anchor_root(root, block_time=claimed_send + 600, block_height=900000)
    print(f"\nTime anchor (external public blockchain: {anchor['chain']}, simulated block time, 10 min after claimed send):")
    print(f"  claimed send time:  {datetime.fromtimestamp(claimed_send, timezone.utc).isoformat()}")
    print(f"  anchor block time:  {datetime.fromtimestamp(anchor['block_time'], timezone.utc).isoformat()}")
    print(f"  claim S <= A:       {'✓ consistent' if verify_time_claim(claimed_send, anchor) else '✗ refuted'}")
    print(f"  anchored message:   {'✓ VERIFIED' if verify_anchored_message(target_leaf, proof, anchor) else '✗ FAILED'}")
    late_claim = claimed_send + 3600  # claimed 1 hour after the anchor
    print(f"  late claim (S > A): {'✓ VERIFIED (BUG)' if verify_time_claim(late_claim, anchor) else '✗ correctly refuted — the hash already existed publicly'}")
    print(f"  tampered + anchored:{'✓ VERIFIED (BUG)' if verify_anchored_message(bytes(tampered), proof, anchor) else '✗ correctly rejected'}")
    internal_anchor = anchor_root(root, block_time=claimed_send + 600, chain="provider-chain", external=False)
    print(f"  provider-chain anchor: {'✓ VERIFIED (BUG)' if verify_anchored_message(target_leaf, proof, internal_anchor) else '✗ correctly rejected — a provider-run chain is the server witnessing itself'}")

    print("\nConclusion: a 32-byte root anchors the whole batch.")
    print("Anyone with the message + salt + signature + proof can verify it, years later,")
    print("without asking the provider to vouch for itself.")
    print("The hash proves the content was not altered; the anchor proves")
    print("it existed no later than the block time — within a stated window,")
    print("not to the exact second. And because the anchored leaf binds the")
    print("signature, the anchor proves the signature existed by then too:")
    print("a key obtained later cannot backdate a signature into this batch.")

    # Anchor cost and send-time window (research round 5): the anchor is
    # cheap at typical fees, ruinous in a spike — and the window is hours
    # in fair weather, unbounded under congestion if the anchorer defers.
    print("\nAnchor economics and window (research round 5):")
    typical = anchor_cost_usd(2)
    spike = anchor_cost_usd(1805)
    print(f"  one anchor at 2 sat/vB (Dec 2026 typical):  ${typical:.2f}")
    print(f"  one anchor at 1,805 sat/vB (20 Apr 2024 peak): ${spike:.2f}")
    print(f"  144 anchors/day at typical fees:            ${144 * typical:.2f}/day")
    print(f"  144 anchors/day at the peak rate:           ${144 * spike:,.2f}/day")
    window = send_time_window_seconds()
    print(f"  fair-weather window (T=10 min, 6 conf):     {window // 3600} h {(window % 3600) // 60} min")
    late_window = send_time_window_seconds(congestion_delay_seconds=12 * 86400)
    print(f"  window after a 12-day congestion deferral:  {late_window // 86400} days")


if __name__ == "__main__":
    main()
