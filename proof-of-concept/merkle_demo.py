#!/usr/bin/env python3
"""
Forensic Email — proof of concept (Hash-Time Binding layer demo).

Dependency-free, standard library only.

What it demonstrates (the mechanism, not a deployment):
  1. A salted hash for a message:  H = SHA-256(body || headers || salt)
     The salt stops precomputation and dictionary attacks by anyone
     who does NOT hold the salt. It does not stop a salt-holder:
     the salt travels in a header and in every bundle, so a holder
     who also knows the covered headers can dictionary-attack a
     short body at raw SHA-256 speed (round 14, review item C3).
  2. A local author signature over H: real Ed25519 (RFC 8032),
     implemented below in pure Python because the stdlib has none
     (round 25). Until round 24 this was an HMAC *stand-in*, and
     the difference is not cosmetic: HMAC is symmetric, so anyone
     able to verify (holding the device key) could also forge —
     a bundle verified with a shared key proves nothing about who
     signed. With Ed25519 the verifier holds only the public key.
     The pure-Python implementation is NOT constant-time and must
     not guard a production secret against a timing adversary; a
     deployment uses a hardware key / audited library. The legacy
     HMAC helpers remain, labelled, for the old measurements. The
     delivery receipt (§4) is real Ed25519 since round 26, for the
     same reason: a symmetric receipt lets whoever can verify it
     forge delivery that never happened.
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
  7. The CronoHash issuance form (HASH_TIME_BINDING.md §8): the
     freshness block hash B_F is committed into the hash at issuance,
     so the signed form cannot predate block h_F; the anchor must
     follow within the published maximum gap G_max (reference: 6
     blocks); verification reports the issuance window [F, A], where
     F is the median-time-past at h_F. A backdated claim (e.g. "from
     2010", anchored in 2026) fails issuance verification even though
     it passes the basic S <= A test. The chain here is simulated
     (a list of headers with chained hashes, each committing to a
     transaction Merkle root like a real 80-byte header); a
     production verifier reads real headers from its own node or an
     SPV header chain. Round 19: the anchor itself must carry a
     transaction inclusion proof (anchor tx + Merkle branch to the
     header's Merkle root) — before that, the anchor record's root
     and height were trusted bundle assertions, and inventing both
     backdated a fabrication without limit, no miner needed.
     Round 23: that anchor transaction can now be a real raw
     Bitcoin transaction, parsed strictly (legacy and SegWit,
     txid over the stripped serialization), and the root counts
     only in exactly one canonical OP_RETURN output — R elsewhere
     in the bytes is a decoy. `require_real_anchor_tx=True` is the
     production setting; the simulated stand-in then rejects.

Run:
    python3 merkle_demo.py
Test:
    python3 run_tests.py
    (pytest is not installed in this environment; run_tests.py is the
    standard-library runner — see its docstring.)
"""

import functools
import hashlib
import hmac
import json
import os
import secrets


# ---------------------------------------------------------------------------
# 1. Salted hash
# ---------------------------------------------------------------------------

def canonical_body(body: str) -> bytes:
    """Frozen canonical body (FE3, round 133): CRLF line endings,
    trailing space/tab stripped per line, exactly one trailing CRLF,
    empty body stays empty.

    Lone CR is a line ending too (round 33): before, "a\\rb" and
    "a\\r\\nb" canonicalized differently although mail transports
    treat both as two lines.  Round 133 freezes the rest, because
    the pre-freeze form contradicted ARCHITECTURE.md section 2.1
    ("a single trailing CRLF is enforced") and erased content:
    "a", "a\\n" and "a\\n\\n" hashed three ways although transports
    add and drop trailing newlines freely, so one presented message
    had several hashes and a presenter could shop between them;
    and str.rstrip() with no argument strips Unicode whitespace,
    so a line ending in a non-breaking or em space hashed as if
    that character were absent.  Only space and tab -- the folding
    whitespace mail itself defines -- strip now.
    """
    lines = body.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    lines = [line.rstrip(" \t") for line in lines]
    while lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return b""
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def covered_headers(headers: dict) -> bytes:
    """Canonical covered headers: lowercase name, sorted, single space.

    Round 33: the encoding must be injective over header sets, and
    the original was not. Names were lowercased and joined with
    ":" / "\\n" without validation, so one forged field whose name
    embeds whole lines -- {"from:a@example.org\\nsubject:approved\\nto":
    "b@example.org"} -- canonicalized byte-identically to the three
    real fields From/Subject/To: an author signature over the first
    verified as covering the second, headers the author never
    covered as such. Sorting was also case-sensitive ({"B","a"} and
    {"b","A"} hashed differently for the same set) and case-variant
    duplicates ({"From": x, "from": y}) emitted two `from:` lines
    whose meaning no reader could settle. Now: a name must be an
    RFC 5322 field name (printable ASCII except ":"), duplicates
    under case-insensitive comparison raise, sorting is by the
    lowercased name, values must be strings free of control
    characters other than tab (folding whitespace still collapses
    to one space), and each name/value is length-prefixed in the
    canonical bytes, so no value can forge a following field even
    if a future caller relaxes the character rules. Raises
    ValueError on any of these; the bundle verifier turns that
    into a malformed-bundle rejection.
    """
    if not isinstance(headers, dict):
        raise ValueError("covered headers are not an object")
    seen = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not name or any(
                not (33 <= ord(ch) <= 57 or 59 <= ord(ch) <= 126)
                for ch in name):
            raise ValueError(
                f"covered header name {name!r} is not an RFC 5322 "
                "field name (printable ASCII except ':')")
        if not isinstance(value, str) or any(
                (ord(ch) < 32 and ch != "\t") or ord(ch) == 127
                for ch in value):
            raise ValueError(
                f"covered header {name!r} value is not a string "
                "free of control characters")
        lowered = name.lower()
        if lowered in seen:
            raise ValueError(
                f"covered header {lowered!r} appears more than "
                "once under case-insensitive comparison")
        # FE3 (round 133): collapse only space/tab, the folding
        # whitespace mail defines.  str.split() also splits on
        # Unicode whitespace, erasing e.g. a non-breaking space
        # inside a subject from the hash.
        seen[lowered] = " ".join(
            part for part in value.replace("\t", " ").split(" ")
            if part)
    parts = []
    for lowered in sorted(seen):
        name_bytes = lowered.encode("ascii")
        value_bytes = seen[lowered].encode("utf-8")
        parts.append(len(name_bytes).to_bytes(4, "big") + name_bytes
                     + len(value_bytes).to_bytes(8, "big") + value_bytes)
    return b"".join(parts)


def _framed(data: bytes) -> bytes:
    """Length-prefix one hash-input field (round 33)."""
    return len(data).to_bytes(8, "big") + data


def message_hash(body: str, headers: dict, attachments: list[bytes], salt: bytes,
                 freshness_block_hash: bytes | None = None) -> bytes:
    """H = SHA-256("FE3" || framed(body) || framed(headers) ||
    count || att_hashes || freshness_flag [|| B_F] || framed(salt))

    Round 33 replaces the FE1 NUL-separated concatenation: a
    separator byte that field content may itself contain is not a
    boundary, so bytes could in principle be shifted between body,
    headers and the attachment-hash run without changing the hash
    input, and the attachment count / freshness presence were
    implicit in lengths a presenter also controls. Every field is
    now length-prefixed, the attachment count and the freshness
    presence are explicit, and the domain tag was FE2; round 133
    freezes real-mail canonicalization (mail_canonical.py), fixes
    canonical_body / header whitespace to the frozen rules, and
    moves the tag to FE3 -- FE1/FE2 hashes do not verify under this
    formula and there is no legacy form,
    as with the receipt and author-signature upgrades (rounds
    26-28): accepting both encodings would keep the ambiguous one
    alive for exactly the bundles an attacker presents.

    In the CronoHash issuance form (HASH_TIME_BINDING.md §8) the
    freshness block hash B_F is hashed in as well: the hash then
    commits to the freshness block, so the signed form cannot have
    been created before block h_F existed.
    """
    if freshness_block_hash is not None and (
            not isinstance(freshness_block_hash, bytes)
            or len(freshness_block_hash) != 32):
        raise ValueError("freshness block hash must be 32 bytes")
    data = (
        b"FE3"
        + _framed(canonical_body(body))
        + _framed(covered_headers(headers))
        + len(attachments).to_bytes(8, "big")
        + b"".join(hashlib.sha256(a).digest() for a in attachments)
        + (b"\x01" + freshness_block_hash
           if freshness_block_hash is not None else b"\x00")
        + _framed(salt)
    )
    return hashlib.sha256(data).digest()


def dictionary_recovery(target: bytes, candidates, headers: dict,
                        salt: bytes, attachments: list[bytes] | None = None,
                        freshness_block_hash: bytes | None = None):
    """Try each candidate body against `target`; return (body, attempts).

    This is the C3 attack, modelled honestly: an attacker who holds
    the salt (it travels in the X-Forensic-Salt header and in every
    verification bundle) and knows the covered headers (they travel
    in clear) pays one SHA-256 per candidate body -- the 256-bit
    salt adds no work at all, because it is known. The salt only
    protects against observers who lack it (e.g. a reader of the
    public anchor/log alone), by making precomputation useless and
    each message's hash unlinkable to another's. Returns
    (None, attempts) when no candidate matches.
    """
    attachments = attachments or []
    attempts = 0
    for body in candidates:
        attempts += 1
        if hmac.compare_digest(
                message_hash(body, headers, attachments, salt,
                             freshness_block_hash), target):
            return body, attempts
    return None, attempts


# ---------------------------------------------------------------------------
# 2. Author signature: real Ed25519 (RFC 8032), pure Python
# ---------------------------------------------------------------------------
# Round 25. The HMAC stand-in this replaces was symmetric: whoever
# could verify could forge, so a "verified" bundle proved nothing
# about authorship to a third party — exactly the server-operator
# fabrication the thesis is about, one layer down. Ed25519 makes
# verification public-key-only. Implementation notes: extended
# coordinates (no per-addition inversion), deterministic nonces per
# RFC 8032, and STRICT verification — canonical encodings only,
# S < L (no malleable S + L), and both the public key A and the
# signature's R must lie in the prime-order subgroup ([L]P =
# identity), which rejects small-order and mixed-component points
# that lax verifiers accept and that have produced real-world
# signature-forgery differentials between libraries. Strictness is
# a choice with a cost: a signature some lax library produced with
# a small-order component in R rejects here. For a forensic bundle
# that must verify identically decades later, one canonical rule
# beats maximal acceptance. NOT constant-time: do not sign with a
# production secret under a timing adversary; use a hardware key.

_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)
_ED_IDENTITY = (0, 1, 1, 0)


def _ed_recover_x(y: int, sign: int):
    """x for a curve y with the given sign bit, or None if none exists."""
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = x * _ED_I % _ED_Q
    if (x * x - xx) % _ED_Q != 0:
        return None
    if x == 0 and sign:
        return None  # RFC 8032: x = 0 with sign bit 1 is invalid
    if x & 1 != sign:
        x = _ED_Q - x
    return x


_ED_BY = 4 * pow(5, _ED_Q - 2, _ED_Q) % _ED_Q
_ED_BX = _ed_recover_x(_ED_BY, 0)
_ED_BASE = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % _ED_Q)


def _ed_add(p, q_):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q_
    a = (y1 - x1) * (y2 - x2) % _ED_Q
    b = (y1 + x1) * (y2 + x2) % _ED_Q
    c = 2 * _ED_D * t1 * t2 % _ED_Q
    d_ = 2 * z1 * z2 % _ED_Q
    e, f, g, h = b - a, d_ - c, d_ + c, b + a
    return (e * f % _ED_Q, g * h % _ED_Q, f * g % _ED_Q, e * h % _ED_Q)


def _ed_double(p):
    x, y, z, _t = p
    a = x * x % _ED_Q
    b = y * y % _ED_Q
    c = 2 * z * z % _ED_Q
    d_ = -a
    e = (x + y) ** 2 - a - b
    g, f, h = d_ + b, d_ + b - c, d_ - b
    return (e * f % _ED_Q, g * h % _ED_Q, f * g % _ED_Q, e * h % _ED_Q)


def _ed_mul(p, scalar: int):
    result = _ED_IDENTITY
    addend = p
    while scalar > 0:
        if scalar & 1:
            result = _ed_add(result, addend)
        addend = _ed_double(addend)
        scalar >>= 1
    return result


def _ed_encode(p) -> bytes:
    x, y, z, _t = p
    z_inv = pow(z, _ED_Q - 2, _ED_Q)
    ax, ay = x * z_inv % _ED_Q, y * z_inv % _ED_Q
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_decode(data: bytes):
    """Strict point decoding: canonical y, on-curve, or None."""
    if not isinstance(data, bytes) or len(data) != 32:
        return None
    bits = int.from_bytes(data, "little")
    sign, y = bits >> 255, bits & ((1 << 255) - 1)
    if y >= _ED_Q:
        return None  # non-canonical encoding
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _ED_Q)


def _ed_equal(p, q_) -> bool:
    return (p[0] * q_[2] - q_[0] * p[2]) % _ED_Q == 0 and \
        (p[1] * q_[2] - q_[1] * p[2]) % _ED_Q == 0


def _ed_in_prime_subgroup(p) -> bool:
    return not _ed_equal(p, _ED_IDENTITY) and \
        _ed_equal(_ed_mul(p, _ED_L), _ED_IDENTITY)


def _ed_expand_seed(seed: bytes):
    if not isinstance(seed, bytes) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 63
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little"), h[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    a, _prefix = _ed_expand_seed(seed)
    return _ed_encode(_ed_mul(_ED_BASE, a))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _ed_expand_seed(seed)
    public = _ed_encode(_ed_mul(_ED_BASE, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(),
                       "little") % _ED_L
    r_enc = _ed_encode(_ed_mul(_ED_BASE, r))
    k = int.from_bytes(
        hashlib.sha512(r_enc + public + message).digest(), "little")
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes,
                   signature: bytes) -> bool:
    """Strict RFC 8032 verification; malformed input is False, never a raise."""
    if not isinstance(message, bytes) or not isinstance(signature, bytes) \
            or len(signature) != 64:
        return False
    a_point = _ed_decode(public_key)
    r_point = _ed_decode(signature[:32])
    if a_point is None or r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False  # malleable twin S + L is not a second signature
    if not _ed_in_prime_subgroup(a_point) \
            or not _ed_in_prime_subgroup(r_point):
        return False
    k = int.from_bytes(hashlib.sha512(
        signature[:32] + public_key + message).digest(), "little")
    return _ed_equal(_ed_mul(_ED_BASE, s),
                     _ed_add(r_point, _ed_mul(a_point, k)))


def author_keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """(seed, public_key). The seed never leaves the author's device;
    only the public key goes in the bundle / to verifiers."""
    if seed is None:
        seed = secrets.token_bytes(32)
    return seed, ed25519_public_key(seed)


# Round 28: the author signature is domain-separated. Until now it
# signed the bare digest H, so a signature the author produced in
# ANY other context over the same 32 bytes -- signing a document
# hash, answering a hash challenge, another protocol reusing the
# key -- verified here as a forensic author signature over H
# (reproduced this round): authorship attested by an act that never
# meant authorship, with no forgery. The signed payload now names
# this protocol, this role and version, and the intended public
# key, exactly as the receipt payload names its role (round 27).
# A raw-digest signature is a downgrade and rejects; there is no
# legacy author-signature form to fall back to. Domain separation
# does not stop an author who is tricked into signing THIS payload
# (that is a user-interface / key-custody problem), and it does not
# bind the key to a person -- identity binding remains deployment.
def _author_payload(public_key: bytes, digest: bytes) -> bytes:
    return b"FE-AUTHOR-1\x00" + public_key + digest


def author_sign_ed25519(seed: bytes, digest: bytes) -> bytes:
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError("author signature digest must be 32 bytes")
    return ed25519_sign(seed, _author_payload(ed25519_public_key(seed),
                                              digest))


def author_verify_ed25519(public_key: bytes, digest: bytes,
                          signature: bytes) -> bool:
    """Strict author-signature verification; malformed input is
    False, never a raise. Only the domain-separated payload
    verifies -- a signature over the bare digest, however genuine
    in its original context, is not an author signature here."""
    if not isinstance(public_key, bytes) or len(public_key) != 32 \
            or not isinstance(digest, bytes) or len(digest) != 32 \
            or not isinstance(signature, bytes) or len(signature) != 64:
        return False
    return ed25519_verify(public_key,
                          _author_payload(public_key, digest), signature)


# Legacy HMAC stand-in (pre-round-25 measurements). Symmetric: the
# verifier holds the signing key and can forge. Never a production
# signature; kept so old bundles/tests keep their meaning.
def author_sign(device_key: bytes, digest: bytes) -> bytes:
    """LEGACY HMAC stand-in for a signature. See round 25 note above."""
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


def _is_int(value) -> bool:
    """True for a real int — not bool (a subclass) and not float/str.

    Bundle fields are untrusted input (round 21): a height or time
    arriving as ``"900020"``, ``900020.0`` or ``True`` must be
    rejected as malformed, never coerced by Python's equality rules
    and never allowed to crash the verifier with a TypeError.
    """
    return isinstance(value, int) and not isinstance(value, bool)


def verify_proof(leaf: bytes, proof: list[dict], root: bytes) -> bool:
    if not isinstance(leaf, bytes) or not isinstance(root, bytes):
        return False
    if not isinstance(proof, list):
        return False
    h = leaf_hash(leaf)
    for step in proof:
        if not isinstance(step, dict):
            return False
        sibling = step.get("sibling")
        if not isinstance(sibling, bytes) or len(sibling) != 32:
            return False
        if not isinstance(step.get("is_left"), bool):
            return False
        h = node_hash(sibling, h) if step["is_left"] else node_hash(h, sibling)
    return hmac.compare_digest(h, root)


# ---------------------------------------------------------------------------
# 4. Delivery receipt: real Ed25519 (rounds 26-27)
# ---------------------------------------------------------------------------
# Until round 25 the receipt was an HMAC stand-in with NO verifier:
# the demo hashed it into the batch and nothing ever checked it.
# The symmetry flaw is worse here than for the author signature.
# A delivery receipt is precisely the artifact a sender (or a
# server operator acting at someone's behest) would forge — proof
# that a message arrived when it did not — and under HMAC whoever
# holds the key to verify it holds the key to mint it. The legacy
# constructor stays, labelled, for the old measurements; the
# verifier below rejects version-1 receipts outright, so there is
# no downgrade path back to the symmetric form.
#
# The signed payload is a canonical binary encoding, not JSON:
# domain-separated, fixed-width hashes, a length-prefixed recipient
# string (no field-boundary ambiguity), and the status as one byte
# so a signed non-delivery receipt (WHITEPAPER.md Pillar C) cannot
# be flipped into a delivery receipt. It binds BOTH the message
# hash H and the signature-bound author leaf SHA-256(H || sig): a
# receipt over H alone could be transplanted onto a different
# author signature over the same H, attesting delivery of an
# authored form the recipient never saw. `claimed_received_at` is
# the recipient's own clock assertion — signing it does not make
# it true; only anchoring the receipt hash bounds when the receipt
# existed, exactly as with the author leaf (round 3).
#
# Round 27: the receipt also signs WHO signed it — the recipient's
# server or the recipient's client (version 3). The whitepaper's
# strongest mode is the client, but a version-2 receipt did not say
# which key holder had signed, so a server receipt (proof the
# server accepted the message) could be presented as a client
# receipt (proof it reached the recipient's device): claim
# inflation with no forgery at all. The signed role byte stops a
# genuine server receipt being relabelled after issuance. It does
# not, by itself, stop the server key holder signing "client" —
# the role is the signer's assertion, so the verifier must pin the
# (public key, role) PAIR from its own source, and deployment must
# use distinct keys per role; one key used for both collapses the
# distinction the field exists to make.

RECEIPT_STATUSES = {"delivered": 1, "non-delivered": 2}
RECEIPT_SIGNER_ROLES = {"server": 1, "client": 2}
_RECEIPT_FIELDS = {"type", "version", "status", "signer_role",
                   "message_hash", "author_leaf", "recipient",
                   "recipient_public_key", "claimed_received_at",
                   "signature"}


def recipient_keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """(seed, public_key) for the receiving party. The seed never
    leaves the recipient; verifiers pin the public key from their
    own source — a receipt carrying its own key proves nothing
    about whose key it is (identity binding is deployment)."""
    if seed is None:
        seed = secrets.token_bytes(32)
    return seed, ed25519_public_key(seed)


def _receipt_payload(status: str, signer_role: str, digest: bytes,
                     author_leaf: bytes, recipient: str,
                     public_key: bytes, claimed_received_at) -> bytes:
    recipient_bytes = recipient.encode("utf-8")
    if claimed_received_at is None:
        claimed = b"\x00"
    else:
        claimed = b"\x01" + claimed_received_at.to_bytes(8, "big")
    return (b"FE-RECEIPT-3\x00" + bytes([RECEIPT_STATUSES[status],
                                          RECEIPT_SIGNER_ROLES[signer_role]])
            + digest + author_leaf + public_key
            + len(recipient_bytes).to_bytes(4, "big") + recipient_bytes
            + claimed)


def delivery_receipt_ed25519(recipient_seed: bytes, digest: bytes,
                             recipient: str, author_leaf: bytes, *,
                             signer_role: str,
                             status: str = "delivered",
                             claimed_received_at: int | None = None) -> dict:
    """Signed receipt (version 3) over H and the author leaf.
    `signer_role` ("server" or "client") is required, with no
    default: which key holder signed is part of the claim, and a
    silent default would let a server receipt pass as the stronger
    client form (round 27)."""
    if status not in RECEIPT_STATUSES:
        raise ValueError(f"unknown receipt status: {status!r}")
    if signer_role not in RECEIPT_SIGNER_ROLES:
        raise ValueError(f"unknown receipt signer role: {signer_role!r}")
    if not isinstance(digest, bytes) or len(digest) != 32 \
            or not isinstance(author_leaf, bytes) or len(author_leaf) != 32:
        raise ValueError("digest and author_leaf must be 32 bytes")
    if not isinstance(recipient, str) or not recipient:
        raise ValueError("recipient must be a non-empty string")
    if claimed_received_at is not None and (
            not _is_int(claimed_received_at)
            or not 0 <= claimed_received_at < 2 ** 64):
        raise ValueError("claimed_received_at must be a Unix time or None")
    public_key = ed25519_public_key(recipient_seed)
    payload = _receipt_payload(status, signer_role, digest, author_leaf,
                               recipient, public_key, claimed_received_at)
    return {
        "type": "forensic-delivery-receipt",
        "version": 3,
        "status": status,
        "signer_role": signer_role,
        "message_hash": digest.hex(),
        "author_leaf": author_leaf.hex(),
        "recipient": recipient,
        "recipient_public_key": public_key.hex(),
        "claimed_received_at": claimed_received_at,
        "signature": ed25519_sign(recipient_seed, payload).hex(),
    }


def _canonical_hex(value, nbytes: int):
    """Bytes for exact-length lowercase hex, else None. Uppercase or
    padded forms are a second encoding of the same receipt and
    reject: one canonical form, as with strict Ed25519 (round 25)."""
    if not isinstance(value, str) or len(value) != 2 * nbytes:
        return None
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return None
    return raw if raw.hex() == value else None


def verify_delivery_receipt(receipt, expected_public_key: bytes,
                            expected_digest: bytes | None = None,
                            expected_author_leaf: bytes | None = None,
                            expected_recipient: str | None = None,
                            expected_status: str | None = None,
                            expected_signer_role: str | None = None) -> bool:
    """Strict receipt verification; malformed input is False, never
    a raise. `expected_public_key` is required and must come from
    the verifier's own source: the key inside the receipt is only
    checked against it, never trusted — otherwise anyone could
    mint a keypair, sign a receipt naming any recipient, and pass.
    The expected_* bindings, when given, are what stop a genuine
    receipt being transplanted onto another message, author
    signature, recipient or status. `expected_signer_role` pins
    the (key, role) pair: the signed role stops relabelling a
    server receipt as a client receipt, but only the verifier's
    own record of which role the pinned key holds stops the server
    key holder asserting "client" at issuance (round 27). A
    verifier that wants the strongest mode must pass "client"."""
    if not isinstance(receipt, dict) or set(receipt) != _RECEIPT_FIELDS:
        return False
    if receipt["type"] != "forensic-delivery-receipt" \
            or not _is_int(receipt["version"]) or receipt["version"] != 3:
        return False  # v1 (HMAC) / v2 (no signer role): downgrades
    status = receipt["status"]
    signer_role = receipt["signer_role"]
    if status not in RECEIPT_STATUSES \
            or signer_role not in RECEIPT_SIGNER_ROLES:
        return False
    digest = _canonical_hex(receipt["message_hash"], 32)
    author_leaf = _canonical_hex(receipt["author_leaf"], 32)
    public_key = _canonical_hex(receipt["recipient_public_key"], 32)
    signature = _canonical_hex(receipt["signature"], 64)
    recipient = receipt["recipient"]
    claimed = receipt["claimed_received_at"]
    if digest is None or author_leaf is None or public_key is None \
            or signature is None or not isinstance(recipient, str) \
            or not recipient:
        return False
    if claimed is not None and (not _is_int(claimed)
                                or not 0 <= claimed < 2 ** 64):
        return False
    if not isinstance(expected_public_key, bytes) \
            or not hmac.compare_digest(public_key, expected_public_key):
        return False
    if expected_digest is not None and digest != expected_digest:
        return False
    if expected_author_leaf is not None and author_leaf != expected_author_leaf:
        return False
    if expected_recipient is not None and recipient != expected_recipient:
        return False
    if expected_status is not None and status != expected_status:
        return False
    if expected_signer_role is not None \
            and signer_role != expected_signer_role:
        return False
    payload = _receipt_payload(status, signer_role, digest, author_leaf,
                               recipient, public_key, claimed)
    return ed25519_verify(public_key, payload, signature)


def receipt_hash(receipt: dict) -> bytes:
    """Anchoring leaf for a receipt: SHA-256 over the canonical
    payload and the signature bytes, so the anchor proves the
    *signed* receipt existed by the anchor time — a recipient key
    obtained later cannot backdate a receipt into the batch
    (the round-3 argument, applied to Pillar C). Raises ValueError
    on a malformed receipt; verify first, anchor second."""
    if not isinstance(receipt, dict) or set(receipt) != _RECEIPT_FIELDS \
            or receipt.get("version") != 3 \
            or receipt.get("status") not in RECEIPT_STATUSES \
            or receipt.get("signer_role") not in RECEIPT_SIGNER_ROLES:
        raise ValueError("not a version-3 delivery receipt")
    digest = _canonical_hex(receipt["message_hash"], 32)
    author_leaf = _canonical_hex(receipt["author_leaf"], 32)
    public_key = _canonical_hex(receipt["recipient_public_key"], 32)
    signature = _canonical_hex(receipt["signature"], 64)
    claimed = receipt["claimed_received_at"]
    if digest is None or author_leaf is None or public_key is None \
            or signature is None or not isinstance(receipt["recipient"], str) \
            or (claimed is not None and not _is_int(claimed)):
        raise ValueError("malformed delivery receipt")
    payload = _receipt_payload(receipt["status"],
                               receipt["signer_role"], digest,
                               author_leaf, receipt["recipient"],
                               public_key, claimed)
    return hashlib.sha256(b"FE-RECEIPT-LEAF-3\x00" + payload
                          + signature).digest()


def delivery_receipt(recipient_key: bytes, digest: bytes, recipient: str) -> dict:
    """LEGACY HMAC stand-in (pre-round-26). Symmetric: whoever can
    verify can forge delivery. Never a production receipt;
    verify_delivery_receipt rejects it (and role-less version 2)
    as a downgrade."""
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

    This bare record carries NO transaction inclusion proof: nothing
    in it shows the root actually sits in the claimed block. It is
    enough for the basic-form arithmetic and for window-math
    measurements, but verify_issued_message rejects it as an
    issuance anchor (round 19) — use embed_anchor, which returns
    the record with the inclusion proof attached.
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
    if not isinstance(anchor, dict) or anchor.get("external") is not True:
        return False
    try:
        root = bytes.fromhex(anchor["root"])
    except (KeyError, TypeError, ValueError):
        return False
    if len(root) != 32:
        return False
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
    the median of the previous 11 blocks and at most the receiving
    node's system time + 2 hours, so up to 7,200 s of slop), plus
    any congestion delay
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
# 7. CronoHash issuance form (HASH_TIME_BINDING.md §8)
# ---------------------------------------------------------------------------
# The basic form proves only an upper bound: the content existed no
# later than A, so any claimed date S <= A passes — including a
# fabrication "from 2010" hashed and anchored in 2026. The issuance
# form adds a lower bound: at issuance the issuer reads the latest
# block hash B_F and commits to it in H, and the anchor must follow
# within G_max blocks. Verification then reports the window [F, A].
#
# Two grounding facts (research round 6, 2026-12-10):
#  - F is the MEDIAN-TIME-PAST at h_F, not the raw block timestamp.
#    MTP is the median of the previous 11 blocks' timestamps (BIP 113,
#    active since July 2016); a miner would need 6 of the last 11
#    blocks to move it, while a single block timestamp is miner-chosen
#    within a +2h / MTP window. MTP lags real time by roughly an hour
#    (half the 11-block window), so the honest §8 window is about one
#    to two hours in the reference configuration — not "minutes to
#    about an hour", as an earlier draft of the spec said.
#  - A verifier needs only block HEADERS to check B_F (SPV, Bitcoin
#    whitepaper §8): the header chain plus the Merkle branch, no full
#    node. The simulated chain below stands in for those headers.
#    Real unpredictability of B_F comes from proof-of-work mining; the
#    simulation models only the structure (chained hashes), not the
#    work. Do not mistake the simulation for a real chain.
#
# A third fact (research round 7, 2026-12-10): A is the MTP at
# h_A + K_A (reference K_A = 6), NOT the anchor block's raw timestamp.
# A miner may stamp a block up to ~1 hour behind real time (it must
# only exceed the MTP of the previous 11 blocks), so an honest bundle
# whose anchor block was stamped low would fail `S <= A` under the
# raw-timestamp rule — a false rejection caused by one miner's stamp.
# MTP at h_A + 6 is the median of the 11 block times around h_A
# (blocks h_A - 4 .. h_A + 6), so one low stamp moves it by at most
# one block interval, and with regular spacing it is the timestamp
# of the block one after the anchor: the reference window does not
# widen. This is a deliberate departure from OpenTimestamps, which reports the raw header time of the
# anchor block (python-opentimestamps) — the raw time is the right
# convention for a one-sided "existed by" proof, and the wrong one
# for a two-sided issuance window, where a low stamp can only hurt
# the honest issuer. Bitcoin Core exposes MTP directly as
# `mediantime` in `getblockheader`, so a production verifier reads
# A from headers without computing it.

G_MAX_REFERENCE = 6  # blocks; about 1 hour on Bitcoin (reference G_max)
K_A_REFERENCE = 6    # confirmations past the anchor block before A is read
# Maximum receipt-anchor delay D_max in seconds, adopted 2026-12-13
# (round 31): a receipt claiming a receipt time must be anchored
# promptly enough that its confirmation-delayed anchor bound minus
# the claimed time does not exceed this published cap. Round 30
# required the anchor but capped nothing, so a receipt signed and
# anchored a year later claiming receipt ten minutes after sending
# verified as "bounded" -- the bound was real and useless. The
# reference 7 days is a deployment parameter, not a theorem: a
# server receipt enters the next batch (reference period 10
# minutes, Tier-3 cap 60) and normally anchors within hours, while
# a client receipt may wait for a device to come back online and
# anchor congestion may defer for days (ARCHITECTURE.md §5.7). The
# cap bounds the backdating room a late signer keeps -- at most
# D_max, stated -- it does not make the claimed time true inside
# that room. The verifier knows its published value independently;
# nothing in the bundle may widen it.
RECEIPT_ANCHOR_DELAY_MAX_REFERENCE = 7 * 86400
# Tighter D_max for server receipts, adopted 2026-12-13 (round 32):
# the 7-day reference above is sized for a client receipt waiting
# for a device to come back online, but it applied to server
# receipts too -- reproduced this round, a server receipt anchored
# about 3 days after its claimed receipt verified by default, so
# always-on infrastructure kept a week of backdating room it never
# needs. A server receipt enters the next anchoring batch
# (reference period 10 minutes, Tier-3 cap 60), the delayed bound
# adds K_A confirmations and the median lag (about an hour each),
# and maximum-future stamps can inflate the measured delay by up
# to 7200 s: an honest server delay measures in hours, not days.
# The 24-hour reference absorbs a day of congestion or outage
# retry while cutting the server signer's backdating room
# sevenfold. It is a deployment parameter like the 7 days: the
# generic cap is the overall ceiling and this is a tighter
# sub-cap for the server role, the effective cap being the
# smaller of the two -- widening the generic cap alone never
# widens a server receipt, and exceeding the generic ceiling
# takes publishing both wider.
SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE = 86400
MAX_FUTURE_BLOCK_TIME = 7200  # seconds; Bitcoin Core's future-stamp bound
# Maximum issuance-window width W_max in seconds, adopted 2026-12-12
# (round 17) after round 16 priced it: W_max = 10800 + 600 * gap,
# where gap = h_A - h_F in blocks. At the reference gap 6 this is
# 14400 s, twice the reference width — no honest sample window on
# either frozen real chain rejected, ~0.23% modelled false
# rejection, every 11-block combined skew detected. The cap is
# gap-dependent because the mean honest width itself grows with the
# gap (3600 + 600 * gap in the round-16 model): a flat cap would
# penalise slow anchoring twice. It bounds the absolute width of a
# passing window, not the attacker's gain over the honest
# counterfactual; short skews tuned under it still pass.
W_MAX_BASE_SECONDS = 10800
W_MAX_PER_GAP_BLOCK_SECONDS = 600


def window_width_cap(gap: int) -> int:
    """Published maximum issuance-window width W_max, in seconds."""
    if not _is_int(gap) or gap < 0:
        raise ValueError("anchor gap must be an integer >= 0")
    return W_MAX_BASE_SECONDS + W_MAX_PER_GAP_BLOCK_SECONDS * gap


def restamp_block(chain: list[dict], height: int, new_time: int) -> None:
    """Change one block's timestamp and re-chain the hashes after it.

    Simulation aid only — a real chain cannot be restamped. It models
    a miner stamping a block low (a block time need only exceed the
    median-time-past of the previous 11 blocks, so a stamp up to
    ~1 hour behind real time is consensus-valid). Re-chaining keeps
    the simulated headers consistent: every hash from `height` on is
    recomputed from its (possibly new) predecessor.
    """
    idx = next((i for i, h in enumerate(chain) if h["height"] == height), None)
    if idx is None:
        raise ValueError(f"height {height} not in chain")
    chain[idx]["time"] = new_time
    prev = chain[idx - 1]["hash"] if idx else hashlib.sha256(b"genesis" + b"crono").digest()
    for j in range(idx, len(chain)):
        h = chain[j]
        h["prev_hash"] = prev
        h["hash"] = _header_hash(prev, h["height"], h["time"],
                                 h.get("merkle_root", bytes(32)))
        # Round 34: a restamped header is a counterfactual, not
        # the real 80-byte header it may have carried; keeping
        # header_bytes would claim bytes the fields no longer
        # match.
        h.pop("header_bytes", None)
        prev = h["hash"]


def anchor_time(chain: list[dict], height: int,
                confirmations: int = K_A_REFERENCE) -> int:
    """The anchor time A for the issuance window: MTP at h_A + K_A.

    A is NOT the anchor block's raw timestamp. A miner may stamp a
    block up to ~1 hour behind real time (it must only exceed the
    median-time-past of the previous 11 blocks), so an honest bundle
    whose anchor block was stamped low would fail `S <= A` under the
    raw-timestamp rule — a false rejection caused by one miner's
    stamp. MTP at h_A + K_A is the median of the 11 block times
    around h_A (blocks h_A - 4 .. h_A + 6): one low stamp can move
    it by at most one block interval, and it is readable straight
    from headers (Bitcoin Core reports it as `mediantime` in
    `getblockheader`; see median_time_past for the exact definition
    — median of the 11 blocks ending at the height, inclusive).
    The cost is that the verifier needs headers through h_A + K_A —
    it must wait for K_A confirmations past the anchor before
    verifying the issuance form (verification normally happens later
    anyway). With K_A = 6 and regular 10-minute blocks, MTP(h_A + 6)
    is the timestamp of the block one after the anchor, so the
    reference window does not widen: the delay compensates the MTP
    lag.
    """
    if not _is_int(confirmations) or confirmations < 0:
        raise ValueError("confirmation delay K_A must be an integer >= 0")
    if not _is_int(height):
        raise ValueError("anchor height must be an integer")
    return median_time_past(chain, height + confirmations)


def _header_hash(prev_hash: bytes, height: int, time: int,
                 merkle_root: bytes) -> bytes:
    """Simulated header hash, committing to the tx Merkle root.

    hash = SHA-256(prev_hash || height || time || merkle_root).
    A real 80-byte Bitcoin header commits to the block's transaction
    Merkle root the same way (bytes 36..68), which is what makes an
    SPV inclusion branch a proof about *that* block and not about a
    block the bundle merely names (round 19).
    """
    return hashlib.sha256(
        prev_hash + height.to_bytes(8, "big") + time.to_bytes(8, "big")
        + merkle_root).digest()


def simulated_chain(start_height: int, start_time: int, count: int,
                    block_interval: int = 600, seed: bytes = b"crono") -> list[dict]:
    """A deterministic simulated chain of block headers.

    Each header is {height, hash, time, prev_hash, merkle_root}; the
    hash chains and commits to the Merkle root (see _header_hash).
    The default Merkle root is a deterministic placeholder standing
    for "some other transactions"; embed_anchor replaces it at the
    anchor height with the root of a tx tree containing the anchor
    transaction, re-chaining the hashes from there — the simulation
    of the block that actually got mined. Block times are regular
    (start_time + i * block_interval) — real chains vary, and real
    timestamps are miner-chosen within the consensus rules.
    """
    headers = []
    prev = hashlib.sha256(b"genesis" + seed).digest()
    for i in range(count):
        height = start_height + i
        t = start_time + i * block_interval
        mr = hashlib.sha256(b"sim-block-txs" + seed
                            + height.to_bytes(8, "big")).digest()
        h = _header_hash(prev, height, t, mr)
        headers.append({"height": height, "hash": h, "time": t,
                        "prev_hash": prev, "merkle_root": mr})
        prev = h
    return headers


def header_at(chain: list[dict], height: int) -> dict | None:
    if not _is_int(height) or not isinstance(chain, list):
        return None
    for header in chain:
        if (isinstance(header, dict) and _is_int(header.get("height"))
                and header["height"] == height):
            return header
    return None


def median_time_past(chain: list[dict], height: int) -> int:
    """MTP at `height`: median of the timestamps of the 11 blocks ending at it.

    This is exactly the `mediantime` field Bitcoin Core reports for the
    block at `height` in `getblockheader` — the median of the block
    itself and the 10 blocks before it — so a header-only verifier
    reads F and A straight from headers, without computing anything.

    Do not confuse it with the BIP 113 validity rule: a block's
    timestamp must be greater than the median of the *previous* 11
    blocks, i.e. the `mediantime` of the block *before* it. The PoC
    originally computed that previous-11 median and called it "MTP
    at h"; the first real-chain vectors (research round 8, 2026-12-10)
    caught the off-by-one, because Core's `mediantime` for a block
    disagreed with the PoC's value by exactly one block. The two
    definitions differ by one block interval in the window endpoints
    and the window width is unchanged, but a verifier that reads
    `mediantime` from headers must use this definition, or its A
    would not be the A the spec's math assumes.
    """
    # Addressed by HEIGHT, never by list position (round 21). Until
    # this round the window was the 11 list entries ending at the
    # position of `height`, so junk headers inserted into the list
    # (height 0, outside the relied-on scope, so round 20's scoped
    # chain check filtered them out) shifted the window and
    # depressed F by 4200 s in the reproduction — backdating under
    # the width cap with no miner cooperation. The median is over
    # heights height-10..height; every one must be present exactly
    # once with an integer time, wherever it sits in the list.
    if not _is_int(height) or not isinstance(chain, list):
        raise ValueError(f"height {height!r} not in chain")
    by_height: dict[int, dict] = {}
    for header in chain:
        if (isinstance(header, dict) and _is_int(header.get("height"))
                and height - 10 <= header["height"] <= height):
            if header["height"] in by_height:
                raise ValueError(
                    f"duplicate header at height {header['height']}")
            by_height[header["height"]] = header
    times = []
    for h in range(height - 10, height + 1):
        header = by_height.get(h)
        if header is None:
            raise ValueError(
                f"need blocks {height - 10}..{height} for MTP at "
                f"height {height}; block {h} is missing")
        if not _is_int(header.get("time")):
            raise ValueError(f"header at height {h} has a non-integer time")
        times.append(header["time"])
    return sorted(times)[5]  # 6th of 11, sorted


def previous_median_time_past(chain: list[dict], height: int) -> int:
    """The BIP 113 bound for a new block at `height`: the median of
    the timestamps of the 11 blocks *before* it.

    This is the median-time-past of the block at height - 1 — the
    median of the 11 blocks ending at height - 1, inclusive — which
    is exactly what a consensus-valid block must exceed. Do not
    confuse it with median_time_past(chain, height), the median of
    the 11 blocks ending at height itself (which includes the block
    being checked and is therefore not a bound on it).
    """
    return median_time_past(chain, height - 1)


def block_time_valid(chain: list[dict], height: int) -> bool:
    """BIP 113 / consensus check for one block's timestamp.

    A block's timestamp must be strictly greater than the median of
    the timestamps of the previous 11 blocks; a block that violates
    this is invalid and is rejected by every node. There is no lower
    bound against real time other than this one — a miner may stamp
    a block up to ~1 hour behind real time, and a sustained run of
    minimum-legal stamps can hold the median nearly still (see
    skew_chain_minimum_legal). The upper bound (no more than 2 hours
    ahead of the receiving node's system time — network-adjusted
    time was removed from consensus code in Bitcoin Core 27.0) is
    not checkable from headers alone; it is modelled, under a
    stated proxy assumption, in skew_chain_maximum_future.
    """
    header = header_at(chain, height)
    if header is None:
        raise ValueError(f"height {height} not in chain")
    return header["time"] > previous_median_time_past(chain, height)


def chain_time_valid(chain: list[dict]) -> bool:
    """True if every block with 11 predecessors satisfies BIP 113.

    The first 11 blocks of a (partial) chain have no full window of
    predecessors and are not checked. A simulated chain built by
    restamping blocks must pass this to be a chain Bitcoin could
    have produced; a test that demonstrates a failure on an invalid
    chain proves nothing about the real residual.
    """
    if not isinstance(chain, list):
        return False
    heights = {h["height"] for h in chain
               if isinstance(h, dict) and _is_int(h.get("height"))}
    for header in chain:
        if not isinstance(header, dict) or not _is_int(header.get("height")):
            return False
        height = header["height"]
        # Only blocks whose 11 predecessors (by height, round 21)
        # are all present can be checked.
        if any(height - k not in heights for k in range(1, 12)):
            continue
        try:
            if not block_time_valid(chain, height):
                return False
        except ValueError:
            return False
    return True


def verify_header_chain(chain: list[dict],
                        from_height: int | None = None,
                        through_height: int | None = None) -> tuple[bool, str]:
    """Internal-consistency check of a supplied header list (round 20).

    Until this round the verifier read times and hashes out of the
    header list at face value: it never checked that the list is one
    chain. A list with a broken prev_hash link, a missing block
    (median windows silently computed over the wrong blocks), a
    duplicated or reordered height, or a BIP 113-invalid stamp
    verified exactly like an honest one — reproduced before fixing.
    Every quantity in [F, A] is read from these headers, so their
    mutual consistency is checkable and therefore must be checked
    (the round-18 rule, applied to the headers themselves).

    Checks, over the headers in [from_height, through_height]
    (the whole list by default): non-empty; every header carries an
    integer height and time and 32-byte hash / prev_hash /
    merkle_root; heights are consecutive and ascending; each
    prev_hash equals the previous header's hash; every block with
    11 predecessors in the list satisfies BIP 113 (time exceeds
    the median of the previous 11). The issuance verifier scopes
    this to the headers it actually relies on — h_F - 10 (the
    freshness median window) through h_A + K_A (the anchor median
    window): headers outside that range are not evidence for the
    window, and the skew measurements deliberately restamp only
    through h_A + K_A, leaving a counterfactual tail that no
    verifier reads.

    Round 21: scoping must not silently filter. The round-20
    implementation selected the scoped headers by height and
    ignored everything else in the list, while the median windows
    were read by list position — so junk headers inserted between
    relied-on headers (height 0, filtered out of scope) shifted
    the freshness median and depressed F by 4200 s, verifying a
    backdated claim under the width cap. Now every entry in the
    supplied list must be a header with an integer height, heights
    must strictly ascend through the whole list (an out-of-scope
    header may sit before or after the relied-on range, never
    inside it), the relied-on range must be covered from
    `from_height`, and medians are addressed by height
    (median_time_past), not by position.

    Round 34: the hash field must commit to the other fields.
    Rounds 20-33 checked linkage between stated hashes and read
    time / merkle_root at face value, but nothing recomputed a
    header's hash from its fields unless a PoW ceiling was
    configured -- reproduced, editing only the anchor header's
    merkle_root field (hash fields untouched, checkpoint still
    matching) let content fabricated today anchor into an old
    window and verify, checkpoint_checked and all. A header
    carrying header_bytes must match those 80 bytes field for
    field (the real-header form, checked with or without a PoW
    ceiling); a header without them is the simulated form and
    its hash must equal _header_hash(prev_hash, height, time,
    merkle_root). There is no third form in which hash, time and
    merkle_root are independent assertions. The relied-on range
    must also be covered through through_height, not merely
    from from_height, and the first relied-on header must link
    to an immediately preceding supplied header when one exists.

    Honest limit: this proves internal consistency only. It does
    NOT prove proof-of-work, difficulty, most-work, or which chain
    this is — a fabricated but self-consistent list passes, exactly
    as a simulated chain does. A production verifier must validate
    PoW and chain identity from its own header source / checkpoint
    (§8.4); this check stops tampering with, or accidental
    corruption of, a header list, not inventing one wholesale.
    Returns (ok, reason).
    """
    if not isinstance(chain, list) or not chain:
        return False, "supplied header list is empty"
    if ((from_height is not None and not _is_int(from_height))
            or (through_height is not None and not _is_int(through_height))):
        return False, "relied-on range bounds are not integer heights"
    # Whole list first (round 21): no entry may be silently skipped.
    for i, header in enumerate(chain):
        if not isinstance(header, dict) or not _is_int(header.get("height")):
            return False, (f"entry at position {i} in the supplied "
                           "header list is not a header with an "
                           "integer height")
        if i and header["height"] <= chain[i - 1]["height"]:
            return False, (f"header heights do not strictly ascend "
                           f"through the supplied list: "
                           f"{chain[i - 1]['height']} followed by "
                           f"{header['height']} (inserted, duplicated "
                           "or reordered block)")
    scoped = [h for h in chain
              if (from_height is None or h["height"] >= from_height)
              and (through_height is None or h["height"] <= through_height)]
    if not scoped:
        return False, "supplied headers do not cover the relied-on range"
    if from_height is not None and scoped[0]["height"] != from_height:
        return False, (f"supplied headers do not cover the relied-on "
                       f"range from height {from_height} (first "
                       f"relied-on header supplied is "
                       f"{scoped[0]['height']})")
    if through_height is not None and scoped[-1]["height"] != through_height:
        return False, (f"supplied headers do not cover the relied-on "
                       f"range through height {through_height} (last "
                       f"relied-on header supplied is "
                       f"{scoped[-1]['height']})")
    by_height = {h["height"]: h for h in chain}
    for pos, header in enumerate(scoped):
        height, time = header["height"], header.get("time")
        if not _is_int(time):
            return False, f"header at height {height} has a non-integer time"
        for field in ("hash", "prev_hash", "merkle_root"):
            value = header.get(field)
            if not isinstance(value, bytes) or len(value) != 32:
                return False, (f"header at height {height} carries no "
                               f"32-byte {field}")
        # Round 34: hash binding (see docstring). Height/time
        # range first, so a malformed bundle rejects instead of
        # raising in the hash formula (round 21).
        if not (0 <= height < 2 ** 64) or not (0 <= time < 2 ** 64):
            return False, (f"header at height {height} carries an "
                           "out-of-range height or time")
        if "header_bytes" in header:
            parsed = parse_block_header(header["header_bytes"])
            if parsed is None or any(
                    header[field] != parsed[field]
                    for field in ("hash", "prev_hash", "merkle_root",
                                  "time")):
                return False, (f"header at height {height} states "
                               "fields that do not match its 80-byte "
                               "header; its hash does not commit to "
                               "the time and Merkle root read from it")
        elif not hmac.compare_digest(
                header["hash"],
                _header_hash(header["prev_hash"], height, time,
                             header["merkle_root"])):
            return False, (f"header at height {height} states a hash "
                           "that is not the hash of its prev_hash, "
                           "height, time and Merkle root; the fields "
                           "read from it are uncommitted assertions")
        if pos == 0:
            predecessor = by_height.get(height - 1)
            if predecessor is not None and (
                    not isinstance(predecessor.get("hash"), bytes)
                    or not hmac.compare_digest(
                        header["prev_hash"], predecessor["hash"])):
                return False, (f"header at height {height} does not "
                               "link to its supplied predecessor: "
                               "prev_hash does not equal the previous "
                               "header's hash")
        if pos:
            prev = scoped[pos - 1]
            if height != prev["height"] + 1:
                return False, (f"header heights are not consecutive: "
                               f"{prev['height']} followed by {height} "
                               "(missing, duplicated or reordered block)")
            if not hmac.compare_digest(header["prev_hash"], prev["hash"]):
                return False, (f"header at height {height} does not link "
                               "to its predecessor: prev_hash does not "
                               "equal the previous header's hash")
        predecessors = [by_height.get(height - k) for k in range(11, 0, -1)]
        if all(p is not None and _is_int(p.get("time"))
               for p in predecessors):
            median = sorted(p["time"] for p in predecessors)[5]
            if time <= median:
                return False, (f"header at height {height} violates "
                               "BIP 113: its time does not exceed the "
                               "median of the previous 11 blocks")
    return True, "header list is one consecutive, linked, BIP 113-valid chain"


# ---------------------------------------------------------------------------
# 7b. Proof-of-work on real 80-byte headers (round 22)
# ---------------------------------------------------------------------------
# Round 20 checked the relied-on headers as one internally consistent
# chain and stated the honest limit: a fabricated but self-consistent
# list passes, because nothing checked work. This section checks the
# work — with one trap stated plainly. Checking only "hash <= target
# from the header's own nBits" proves nothing: the fabricator sets
# nBits to the easiest encoding (0x207fffff, target ~2^255) and mines
# each invented header in a couple of hashes. The target must also sit
# at or below a ceiling the VERIFIER configures for the chain it means
# to check (its pow limit / expected difficulty regime), exactly as
# G_max is enforced as the smaller of the bundle's and the published
# value (round 18). The ceiling is chain configuration, not a universal
# constant: the frozen Signet headers carry bits 0x1d14828b, whose
# target is ABOVE the mainnet pow limit (0x1d00ffff), so a mainnet
# ceiling correctly rejects Signet headers and vice versa the ceiling
# must be chosen per chain. What this still does not prove: most-work
# / chain identity (a minority fork at the same difficulty passes),
# the difficulty-retarget schedule, and Signet's block-signing rule.
# Those remain the verifier's own header source and checkpoint (§8.4).

BITCOIN_POW_LIMIT_BITS = 0x1D00FFFF  # mainnet pow limit, compact form


def compact_target(bits: int) -> int | None:
    """Decode nBits to its target, or None if the encoding is invalid.

    Follows the consensus compact decoding: exponent in the top byte,
    23-bit mantissa below it, a sign bit that makes a nonzero mantissa
    negative (invalid), and overflow encodings (exponent > 34, or a
    mantissa too wide for the exponent) invalid. A zero target is
    invalid too: no hash meets it, and accepting the encoding would
    only hide a malformed header behind a PoW failure.
    """
    if not _is_int(bits) or not (0 <= bits <= 0xFFFFFFFF):
        return None
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    if mantissa and bits & 0x00800000:
        return None  # negative target
    if (exponent > 34
            or (mantissa > 0xFF and exponent > 33)
            or (mantissa > 0xFFFF and exponent > 32)):
        return None  # overflow
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    return target or None


def parse_block_header(raw: bytes) -> dict | None:
    """Parse an 80-byte block header; None if it is not 80 bytes.

    Hash fields are returned in display order (the byte-reversed form
    block explorers print and this PoC's header dicts carry), so they
    compare directly against a header dict's hash / prev_hash /
    merkle_root. The block hash is the double-SHA-256 of the 80 bytes.
    """
    if not isinstance(raw, bytes) or len(raw) != 80:
        return None
    digest = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    return {
        "version": int.from_bytes(raw[0:4], "little"),
        "prev_hash": raw[4:36][::-1],
        "merkle_root": raw[36:68][::-1],
        "time": int.from_bytes(raw[68:72], "little"),
        "bits": int.from_bytes(raw[72:76], "little"),
        "nonce": int.from_bytes(raw[76:80], "little"),
        "hash": digest[::-1],
    }


def verify_header_pow(chain: list[dict], max_target: int,
                      from_height: int | None = None,
                      through_height: int | None = None) -> tuple[bool, str]:
    """Check proof-of-work on the relied-on real headers (round 22).

    Every header in [from_height, through_height] must carry its raw
    80-byte header as `header_bytes`; the parsed fields must equal the
    header dict's hash / prev_hash / merkle_root / time (the dict may
    not state different values than the bytes that were worked on);
    the nBits target must decode, must not exceed `max_target` — the
    verifier-configured ceiling for this chain, without which an
    easy-bits fabrication mines itself in a couple of hashes — and
    the block hash must meet the target. `max_target` is verifier
    configuration, so nonsense raises instead of rejecting (round 21).
    Returns (ok, reason).
    """
    if not _is_int(max_target) or max_target <= 0:
        raise ValueError("PoW target ceiling must be a positive integer")
    if not isinstance(chain, list) or not chain:
        return False, "supplied header list is empty"
    for i, header in enumerate(chain):
        if not isinstance(header, dict) or not _is_int(header.get("height")):
            return False, (f"entry at position {i} in the supplied "
                           "header list is not a header with an "
                           "integer height")
        if i and header["height"] <= chain[i - 1]["height"]:
            return False, ("header heights do not strictly ascend "
                           "through the supplied list")
    scoped = [h for h in chain
              if (from_height is None or h["height"] >= from_height)
              and (through_height is None or h["height"] <= through_height)]
    if not scoped:
        return False, "supplied headers do not cover the relied-on range"
    if from_height is not None and scoped[0]["height"] != from_height:
        return False, (f"supplied headers do not cover the relied-on "
                       f"range from height {from_height}")
    if through_height is not None and scoped[-1]["height"] != through_height:
        # Round 35, the round-34 coverage rule at this layer too: a
        # truncated tail previously passed the PoW check while the
        # headers the window is read from went unchecked for work.
        return False, (f"supplied headers do not cover the relied-on "
                       f"range through height {through_height}")
    for header in scoped:
        height = header["height"]
        parsed = parse_block_header(header.get("header_bytes"))
        if parsed is None:
            return False, (f"header at height {height} carries no "
                           "80-byte header_bytes; proof-of-work "
                           "cannot be checked from stated fields")
        for field in ("hash", "prev_hash", "merkle_root", "time"):
            if header.get(field) != parsed[field]:
                return False, (f"header at height {height} states a "
                               f"{field} that does not match its "
                               "80-byte header")
        target = compact_target(parsed["bits"])
        if target is None:
            return False, (f"header at height {height} carries an "
                           "invalid nBits target encoding")
        if target > max_target:
            return False, (f"header at height {height} claims a "
                           "target above the verifier's ceiling for "
                           "this chain (easy-bits fabrication or the "
                           "wrong chain)")
        if int.from_bytes(parsed["hash"], "big") > target:
            return False, (f"header at height {height} does not meet "
                           "its proof-of-work target")
    return True, "relied-on headers meet proof-of-work under the ceiling"


# ---------------------------------------------------------------------------
# 7c. Difficulty schedule / retarget (round 35)
# ---------------------------------------------------------------------------
# Round 22 checks each relied-on header's work against a ceiling, but
# nothing checked that the targets themselves follow the chain's
# difficulty schedule: reproduced this round, headers whose nBits
# changed at every block in the middle of a 2016-block period -- a
# list no consensus node would accept -- met proof-of-work under the
# ceiling and passed. A ceiling bounds how easy a fabricated header
# may be; it does not stop splicing headers mined under different
# difficulty regimes, or a boundary block claiming whatever target
# suits the fabricator within the ceiling. The schedule is checkable
# from the headers alone, so by the round-18 rule it must be checked
# when the verifier asks for production-grade header validation:
# nBits is constant within a difficulty period, changes only at a
# period boundary, and there only to the exact retarget value --
# previous target scaled by the previous period's timespan (last
# block time minus first block time, the known 2015-interval span),
# clamped to a factor of four either way, capped at the pow limit,
# in canonical compact encoding. The parameters (interval, target
# timespan, pow limit) are verifier chain configuration, like the
# PoW ceiling: a chain with different rules is checked under its
# own, never under values read from the bundle. What this still
# does not prove: most-work / chain identity (a minority fork
# following the schedule passes), the segment's starting difficulty
# when the relied-on range begins mid-period (constant from there
# is checked; that the starting value is the chain's is the
# checkpoint's / header source's job), and Signet's block-signing
# rule.

DIFFICULTY_ADJUSTMENT_INTERVAL = 2016
TARGET_TIMESPAN_SECONDS = 14 * 24 * 60 * 60  # two weeks


def compact_encode(target: int) -> int | None:
    """Encode a target in canonical compact (nBits) form, or None.

    The inverse of compact_target, following the consensus
    GetCompact: three mantissa bytes, shifted right one more byte
    when the top mantissa bit would read as the sign bit. A target
    whose encoding is not this canonical form is a target no
    retarget ever produced.
    """
    if not _is_int(target) or target <= 0:
        return None
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        mantissa = target << (8 * (3 - size))
    else:
        mantissa = target >> (8 * (size - 3))
    if mantissa & 0x00800000:
        mantissa >>= 8
        size += 1
    return (size << 24) | mantissa


def retarget_bits(previous_bits: int, first_time: int, last_time: int,
                  pow_limit_bits: int = BITCOIN_POW_LIMIT_BITS,
                  target_timespan: int = TARGET_TIMESPAN_SECONDS
                  ) -> int | None:
    """The nBits consensus requires at a difficulty boundary.

    previous target scaled by (last_time - first_time) /
    target_timespan, the timespan clamped to [target/4, target*4]
    and the result capped at the pow limit -- including the
    reference implementation's overflow-avoidance shift, which
    truncates one bit before the multiplication when the target is
    near the pow limit and therefore changes the exact result in
    that regime; a verifier that recomputes the retarget in exact
    arithmetic alone would reject honest boundary headers there.
    None if any input is not a valid encoding / integer.
    """
    previous_target = compact_target(previous_bits)
    pow_limit = compact_target(pow_limit_bits)
    if (previous_target is None or pow_limit is None
            or not _is_int(first_time) or not _is_int(last_time)
            or not _is_int(target_timespan) or target_timespan <= 0):
        return None
    timespan = last_time - first_time
    timespan = max(target_timespan // 4,
                   min(target_timespan * 4, timespan))
    new_target = previous_target
    shifted = False
    if new_target.bit_length() > pow_limit.bit_length() - 1:
        new_target >>= 1
        shifted = True
    new_target = new_target * timespan // target_timespan
    if shifted:
        new_target <<= 1
    if new_target > pow_limit:
        new_target = pow_limit
    return compact_encode(new_target)


def verify_difficulty_schedule(
        chain: list[dict], from_height: int | None = None,
        through_height: int | None = None,
        pow_limit_bits: int = BITCOIN_POW_LIMIT_BITS,
        interval: int = DIFFICULTY_ADJUSTMENT_INTERVAL,
        target_timespan: int = TARGET_TIMESPAN_SECONDS
        ) -> tuple[bool, str]:
    """Check nBits follows the difficulty schedule (round 35).

    Every header in [from_height, through_height] must carry its
    80-byte header (bits are read from the worked bytes, never from
    a stated field), in canonical compact encoding at or below the
    pow limit; nBits must be constant within a difficulty period
    and, at a period boundary, exactly the retarget value computed
    from the previous period's first and last block times. A
    boundary whose previous period start was not supplied rejects:
    the retarget is then uncheckable, and reporting the schedule
    checked would be the round-18 trap (supply the period-start
    header; it need not be inside the relied-on range). The
    schedule parameters are verifier configuration, so nonsense
    raises instead of rejecting (round 21). Returns (ok, reason).
    """
    if compact_target(pow_limit_bits) is None:
        raise ValueError("pow limit bits is not a valid target encoding")
    if not _is_int(interval) or interval <= 0:
        raise ValueError("difficulty interval must be a positive integer")
    if not _is_int(target_timespan) or target_timespan <= 0:
        raise ValueError("target timespan must be a positive integer")
    if not isinstance(chain, list) or not chain:
        return False, "supplied header list is empty"
    for i, header in enumerate(chain):
        if not isinstance(header, dict) or not _is_int(header.get("height")):
            return False, (f"entry at position {i} in the supplied "
                           "header list is not a header with an "
                           "integer height")
        if i and header["height"] <= chain[i - 1]["height"]:
            return False, ("header heights do not strictly ascend "
                           "through the supplied list")
    scoped = [h for h in chain
              if (from_height is None or h["height"] >= from_height)
              and (through_height is None or h["height"] <= through_height)]
    if not scoped:
        return False, "supplied headers do not cover the relied-on range"
    if from_height is not None and scoped[0]["height"] != from_height:
        return False, (f"supplied headers do not cover the relied-on "
                       f"range from height {from_height}")
    if through_height is not None and scoped[-1]["height"] != through_height:
        return False, (f"supplied headers do not cover the relied-on "
                       f"range through height {through_height}")
    by_height = {h["height"]: h for h in chain}

    def parsed_bits_time(header):
        parsed = parse_block_header(header.get("header_bytes"))
        if parsed is None:
            return None
        if any(header.get(field) != parsed[field]
               for field in ("hash", "prev_hash", "merkle_root", "time")):
            return None
        return parsed["bits"], parsed["time"]

    pow_limit = compact_target(pow_limit_bits)
    previous = None  # (height, bits, time) of the preceding header
    for header in scoped:
        height = header["height"]
        got = parsed_bits_time(header)
        if got is None:
            return False, (f"header at height {height} carries no "
                           "80-byte header_bytes matching its stated "
                           "fields; its difficulty cannot be checked")
        bits, time = got
        target = compact_target(bits)
        if target is None or compact_encode(target) != bits:
            return False, (f"header at height {height} carries a "
                           "non-canonical nBits encoding no retarget "
                           "produces")
        if target > pow_limit:
            return False, (f"header at height {height} claims a "
                           "target above the chain's pow limit")
        if previous is None and height > 0 and height - 1 in by_height:
            got_prev = parsed_bits_time(by_height[height - 1])
            if got_prev is None:
                return False, (f"header at height {height - 1} carries "
                               "no 80-byte header_bytes matching its "
                               "stated fields; its difficulty cannot "
                               "be checked")
            previous = (height - 1, got_prev[0], got_prev[1])
        if previous is not None:
            prev_height, prev_bits, prev_time = previous
            if height != prev_height + 1:
                return False, (f"header heights are not consecutive: "
                               f"{prev_height} followed by {height}")
            if height % interval == 0:
                first = by_height.get(height - interval)
                got_first = (parsed_bits_time(first)
                             if first is not None else None)
                if got_first is None:
                    return False, (
                        f"difficulty boundary at height {height} "
                        f"cannot be checked: the supplied headers do "
                        f"not reach the previous period's first block "
                        f"at height {height - interval} with its "
                        "80-byte header")
                expected = retarget_bits(prev_bits, got_first[1],
                                         prev_time,
                                         pow_limit_bits=pow_limit_bits,
                                         target_timespan=target_timespan)
                if bits != expected:
                    return False, (
                        f"header at difficulty boundary height "
                        f"{height} claims nBits {bits:#010x}, not "
                        f"the retarget value {expected:#010x} the "
                        "previous period's timespan requires")
            elif bits != prev_bits:
                return False, (
                    f"header at height {height} changes nBits "
                    f"mid-period ({prev_bits:#010x} -> {bits:#010x}); "
                    "difficulty changes only at a period boundary, "
                    "so these headers are not one chain under the "
                    "schedule")
        previous = (height, bits, time)
    return True, ("relied-on headers follow the difficulty schedule "
                  "(constant within periods, exact retarget at "
                  "boundaries)")


def skew_chain_minimum_legal(chain: list[dict], from_height: int,
                             through_height: int) -> None:
    """Restamp blocks from `from_height` to `through_height` at the
    lowest timestamp consensus accepts: the median of the previous
    11 blocks' timestamps, plus one second.

    This models the worst case a sustained low-stamp skew can do
    *inside the consensus rules*: every miner in the run stamps at
    the legal minimum. Because each new stamp is the previous median
    plus one second, the median itself then advances about one second
    per block — it freezes — while real time advances a full block
    interval per block. The lag between median-time-past and real
    time grows by roughly one block interval per skewed block, with
    no consensus bound stopping it: the only lower bound on a block
    time is the previous median, and the 2-hour bound constrains
    stamps in the *future*, not the past. The attack therefore needs
    a sustained majority of block production stamping at the minimum,
    not one miner — a single honest stamp moves the 11-block median
    by at most one position — but once the run covers the blocks
    around the anchor, an honest bundle's `A` falls below its `S`
    and the issuance is false-rejected (see the round-10 tests for
    the measured threshold).
    """
    for height in range(from_height, through_height + 1):
        restamp_block(chain, height,
                      previous_median_time_past(chain, height) + 1)


def minimum_legal_skew_outcomes(chain: list[dict], h_f: int, h_a: int,
                                claimed_send_time: int,
                                chain_name: str = "bitcoin",
                                k_a: int = K_A_REFERENCE) -> list[dict]:
    """Measure where a minimum-legal skew must start to false-reject.

    For every skew start height from ``h_f + 1`` through ``h_a + k_a``
    (the last header the delayed ``A`` reads; ``k_a`` defaults to the
    reference ``K_A``), copy the chain, restamp
    from that height through ``h_a + k_a`` at the lowest stamp
    consensus accepts, and verify the same honest issuance claim
    ``S`` against the counterfactual chain. Returns one dict per
    start: {start_height, offset_from_anchor, ok, a_minus_s,
    basic_ok, chain_valid}. ``basic_ok`` is the basic-form test
    (``S`` <= the anchor block's raw stamp): when the skew starts
    after the anchor block, the anchor stamp is honest, so the basic
    timestamp can survive while the issuance form false-rejects.

    The input chain is not mutated. The counterfactual is a
    timestamp sequence only: restamping real headers would change
    their hashes and proof-of-work, so this measures what the BIP 113
    time rule alone permits, not a chain that could have existed
    with the same blocks. The freshness block is never restamped
    (starts are after ``h_f``), so ``B_F`` stays the real hash.

    Round 11 (2026-12-11) ran this on the frozen real mainnet and
    Signet windows and found the round-10 threshold ("starting at
    the anchor verifies, one block earlier rejects") is not a
    protocol invariant: it holds only for particular placements of
    ``S`` relative to the freshness block's raw stamp. The later
    ``S`` sits after that stamp, the later a skew can start — even
    after the anchor block — and still push the delayed ``A`` below
    ``S``, because ``A`` reads stamps through ``h_a + K_A``.
    """
    if h_a <= h_f:
        raise ValueError("anchor height must follow freshness height")
    freshness = freshness_record(chain, h_f, chain_name=chain_name)
    outcomes = []
    for start in range(h_f + 1, h_a + k_a + 1):
        counterfactual = [dict(header) for header in chain]
        skew_chain_minimum_legal(counterfactual, start, h_a + k_a)
        anchor = anchor_root(
            bytes(32),
            block_time=header_at(counterfactual, h_a)["time"],
            block_height=h_a, chain=chain_name)
        result = verify_issuance_window(claimed_send_time, freshness,
                                        anchor, counterfactual, k_a=k_a)
        outcomes.append({
            "start_height": start,
            "offset_from_anchor": start - h_a,
            "ok": result["ok"],
            "a_minus_s": anchor_time(counterfactual, h_a, k_a)
                         - claimed_send_time,
            "basic_ok": verify_time_claim(claimed_send_time, anchor),
            "chain_valid": chain_time_valid(counterfactual),
        })
    return outcomes


def confirmation_delay_tradeoff(chain: list[dict], h_f: int, h_a: int,
                                claimed_send_time: int,
                                chain_name: str = "bitcoin",
                                k_values=range(0, 11)) -> list[dict]:
    """Measure what the confirmation delay ``K_A`` buys and costs.

    For each candidate ``k_a`` (default 0..10) on the same honest
    issuance, report: the window width ``A - F`` and margin ``A - S``
    with no attack; what a single minimum-legal stamp on the anchor
    block alone does to ``A`` (``single_low_anchor_drop`` and the
    resulting margin); and the first sustained-skew start offset
    that still verifies (``first_verifying_offset``, ``None`` when
    no start verifies — including when the honest ``A`` already
    falls below ``S``, which ``honest_ok`` distinguishes).

    Round 12 (2026-12-11) ran this on both frozen real windows
    (14 gap-6 positions each, ``S`` ten minutes after the freshness
    block's raw stamp). Smaller ``K_A`` narrows the window but
    false-rejects honest issuances even with no attack
    (``K_A`` <= 3 on mainnet, <= 2 on Signet in that sample) and
    leaves a single low anchor stamp able to move ``A`` by up to
    ~1800 s; larger ``K_A`` only widens the window and delays
    verification — the sustained-skew threshold stops moving at
    ``K_A`` = 5 (mainnet) / 4 (Signet) and is identical through
    ``K_A`` = 10, because once the skew covers the median the
    frozen stamp *value* at its start decides, not how many more
    skewed stamps the wider window reads. The reference ``K_A`` = 6
    sits at the knee of that trade-off in the measured sample; it
    is not changed by this measurement.

    Like ``minimum_legal_skew_outcomes`` this is a timestamp
    counterfactual (restamping real headers would change hashes
    and proof-of-work) and the input chain is not mutated.
    """
    freshness = freshness_record(chain, h_f, chain_name=chain_name)
    f_time = freshness["time"]
    rows = []
    for k_a in k_values:
        if k_a < 0:
            raise ValueError("confirmation delay K_A must be >= 0")
        a_time = anchor_time(chain, h_a, k_a)
        single_low = [dict(header) for header in chain]
        restamp_block(single_low, h_a,
                      previous_median_time_past(single_low, h_a) + 1)
        a_single_low = anchor_time(single_low, h_a, k_a)
        outcomes = minimum_legal_skew_outcomes(
            chain, h_f, h_a, claimed_send_time,
            chain_name=chain_name, k_a=k_a)
        rows.append({
            "k_a": k_a,
            "window_width": a_time - f_time,
            "a_minus_s": a_time - claimed_send_time,
            "honest_ok": f_time <= claimed_send_time <= a_time,
            "single_low_anchor_drop": a_time - a_single_low,
            "single_low_anchor_a_minus_s":
                a_single_low - claimed_send_time,
            "first_verifying_offset": next(
                (o["offset_from_anchor"] for o in outcomes if o["ok"]),
                None),
        })
    return rows


def skew_chain_maximum_future(chain: list[dict], from_height: int,
                              through_height: int,
                              offset: int = MAX_FUTURE_BLOCK_TIME) -> None:
    """Restamp blocks at the highest stamp a node clock accepts:
    each block's original stamp plus ``offset`` (default 7200 s).

    This models the mirror image of the minimum-legal low skew
    (research round 13, 2026-12-11). A block stamp may run ahead of
    the receiving node's system clock by at most
    ``MAX_FUTURE_BLOCK_TIME`` (7200 s; Bitcoin Core rejects a stamp
    further ahead as ``time-too-new`` — since Core 27.0 the
    comparison is against unadjusted system time, not the old
    network-adjusted time). Unlike the BIP 113 lower bound, this
    upper bound is NOT checkable from headers alone: a later
    verifier sees the stamps, not the clocks that received them.
    The model therefore takes each block's original stamp as a
    proxy for its real production time and adds the offset; that
    proxy is an assumption stated here, not a fact the headers
    prove. ``offset`` above 7200 would exceed the bound under that
    assumption and raises, as does a negative offset.

    A sustained run at the maximum needs a majority of block
    production stamping high — at least 6 of the 11 stamps in a
    median window for that window's median to move to a high stamp
    at all. And it cannot end abruptly: once the median sits in
    the future, the next honest stamp (real time) is at or below
    the previous median and BIP 113 rejects it, so following
    blocks are forced to stamp just above the median until real
    time catches up (measured in the round-13 tests: 7 forced
    blocks in the regular geometry, then honest stamps resume).
    The high skew is therefore bounded and self-correcting where
    the low skew is unbounded while sustained.
    """
    if offset < 0 or offset > MAX_FUTURE_BLOCK_TIME:
        raise ValueError(
            f"future-stamp offset must be within 0..{MAX_FUTURE_BLOCK_TIME} s")
    original = {h["height"]: h["time"] for h in chain}
    for height in range(from_height, through_height + 1):
        if height not in original:
            raise ValueError(f"height {height} not in chain")
        restamp_block(chain, height, original[height] + offset)


def maximum_future_skew_outcomes(chain: list[dict], h_f: int, h_a: int,
                                 claimed_send_time: int,
                                 chain_name: str = "bitcoin",
                                 k_a: int = K_A_REFERENCE,
                                 offset: int = MAX_FUTURE_BLOCK_TIME
                                 ) -> list[dict]:
    """Measure where a maximum-future skew must start to move [F, A].

    For every skew start height from ``h_f - 5`` (the earliest start
    that puts 6 high stamps in the freshness window
    ``h_f - 10 .. h_f``) through ``h_a + k_a``, copy the chain,
    restamp from that height through ``h_a + k_a`` at the original
    stamp plus ``offset``, and verify the same honest issuance
    claim ``S`` — and the translated claim ``S + offset`` — against
    the counterfactual chain. The freshness record is read from
    the counterfactual chain, because a skew that starts before
    issuance changes ``F`` itself (unlike the low-skew sweep, where
    the freshness block is never restamped). Returns one dict per
    start: {start_height, offset_from_freshness,
    offset_from_anchor, ok, translated_claim_ok, f_shift, a_shift,
    window_width, a_minus_s, bip113_valid_through_window}.

    ``bip113_valid_through_window`` checks the BIP 113 lower bound
    only through ``h_a + k_a``: past the skew's end, honest stamps
    are temporarily invalid until real time catches up with the
    future median (see skew_chain_maximum_future), so whole-chain
    validity would report the tail, not the skew. The input chain
    is not mutated. Like the low-skew sweep this is a timestamp
    counterfactual: restamping real headers would change their
    hashes and proof-of-work, and the original stamp is only a
    proxy for real production time (the future bound is not
    checkable from headers alone).

    Round 13 (2026-12-11) ran this on the simulated geometry and
    both frozen real windows. The thresholds are sharp and set by
    the 6-of-11 median rule: a skew starting at or before
    ``h_f - 5`` translates the whole window by the offset (width
    unchanged, the honest ``S`` falls before ``F`` and is
    false-rejected, the translated claim verifies); a skew
    starting from ``h_f - 4`` through ``h_a + 1`` leaves ``F``
    alone and widens the window by the offset, so a claim up to
    ``A`` — hours after the real issuance — verifies
    (future-dating); a skew starting at ``h_a + 2`` or later puts
    at most 5 high stamps in the ``A``-window and moves ``A`` by
    at most a few dozen seconds in the measured sample. No start
    lowers ``F`` or ``A``: the high skew attacks precision and,
    when it predates issuance, the honest issuer — it does not
    backdate.
    """
    if h_a <= h_f:
        raise ValueError("anchor height must follow freshness height")
    if k_a < 0:
        raise ValueError("confirmation delay K_A must be >= 0")
    honest_f = median_time_past(chain, h_f)
    honest_a = anchor_time(chain, h_a, k_a)
    outcomes = []
    for start in range(h_f - 5, h_a + k_a + 1):
        counterfactual = [dict(header) for header in chain]
        skew_chain_maximum_future(counterfactual, start, h_a + k_a,
                                  offset=offset)
        freshness = freshness_record(counterfactual, h_f,
                                     chain_name=chain_name)
        anchor = anchor_root(
            bytes(32),
            block_time=header_at(counterfactual, h_a)["time"],
            block_height=h_a, chain=chain_name)
        result = verify_issuance_window(claimed_send_time, freshness,
                                        anchor, counterfactual, k_a=k_a)
        translated = verify_issuance_window(
            claimed_send_time + offset, freshness, anchor,
            counterfactual, k_a=k_a)
        f_time = median_time_past(counterfactual, h_f)
        a_time = anchor_time(counterfactual, h_a, k_a)
        outcomes.append({
            "start_height": start,
            "offset_from_freshness": start - h_f,
            "offset_from_anchor": start - h_a,
            "ok": result["ok"],
            "translated_claim_ok": translated["ok"],
            "f_shift": f_time - honest_f,
            "a_shift": a_time - honest_a,
            "window_width": a_time - f_time,
            "a_minus_s": a_time - claimed_send_time,
            "bip113_valid_through_window": all(
                block_time_valid(counterfactual, h["height"])
                for i, h in enumerate(counterfactual)
                if i >= 11 and h["height"] <= h_a + k_a),
        })
    return outcomes


def combined_skew_outcomes(chain: list[dict], h_f: int, h_a: int,
                           claimed_send_time: int,
                           low_lengths=(0, 1, 6, 11, 20, 30),
                           chain_name: str = "bitcoin",
                           k_a: int = K_A_REFERENCE,
                           offset: int = MAX_FUTURE_BLOCK_TIME
                           ) -> list[dict]:
    """Measure the combined skew: low before issuance, high after it.

    Rounds 10-11 modelled a minimum-legal low skew starting *after*
    the freshness block, where it false-rejects an honest bundle by
    pushing ``A`` below ``S``. Round 13 modelled a maximum-future
    high skew, which can widen the window upward by at most the
    7200 s future bound. Neither modelled a low skew that runs
    *before* issuance and ends at ``h_f``: that depresses ``F``
    itself, so the earliest claim that verifies moves earlier than
    the real issuance — backdating room, not false rejection. The
    depression grows with the run's length (the median freezes
    while real time advances a block interval per block) and no
    consensus rule bounds it. Combined with a high skew from
    ``h_f + 1`` through ``h_a + k_a``, the window widens at both
    ends at once: ``width = honest width + |F depression| + offset``
    in the measured geometry. The low-to-high transition is itself
    consensus-valid (BIP 113 bounds stamps only from below), so
    one sustained majority can run both halves in sequence; and
    once a low run has depressed ``F``, any issuer reading that
    ``B_F`` inherits the early ``F`` without colluding with anyone.

    For each run length in ``low_lengths`` (blocks ending at
    ``h_f`` stamped minimum-legal; 0 = no low run), build two
    counterfactuals — low-only, and low then high — and report
    {low_blocks, f_shift, a_shift_low_only, a_shift_combined,
    width_low_only, width_combined, honest_ok_combined,
    earliest_claim_ok, before_f_ok, backdate_gain,
    bip113_valid_through_window}. ``backdate_gain`` is how much
    earlier than the honest ``F`` a claim may sit and still verify
    (``-f_shift``); ``earliest_claim_ok`` verifies a claim exactly
    at the depressed ``F`` and ``before_f_ok`` one second earlier,
    pinning that the depressed bound is the binding one. The
    freshness record is read from each counterfactual, because the
    issuer commits to the ``B_F`` that actually exists. The input
    chain is not mutated; like the earlier sweeps this is a
    timestamp counterfactual (restamping real headers would change
    hashes and proof-of-work, and the high half uses the original
    stamp as the real-time proxy).

    Round 15 (2026-12-12) measured it: in the regular geometry a
    30-block low run depresses ``F`` by 17990 s and the combined
    window is 32390 s wide (honest: 7200 s), with the honest claim
    still verifying — the attack is silent from the bundle alone,
    visible only as an anomalously wide reported window. ``G_max``
    caps the gap in blocks, not seconds, so nothing in §8 as then
    written rejected the widened window. Round 16 priced a
    published maximum window width in seconds, and round 17
    (2026-12-12) adopted it: ``W_max = 10800 + 600 * gap`` seconds,
    enforced by verify_issuance_window against the
    confirmation-delayed ``A``. Under it the combined windows
    measured here are rejected whenever they exceed the cap —
    in the regular geometry from a 1-block low run up (14999 s
    against a 14400 s cap at gap 6); the high-only widening
    (exactly 14400 s) still passes, as do short skews tuned
    under the cap.
    """
    if h_a <= h_f:
        raise ValueError("anchor height must follow freshness height")
    if k_a < 0:
        raise ValueError("confirmation delay K_A must be >= 0")
    honest_f = median_time_past(chain, h_f)
    honest_a = anchor_time(chain, h_a, k_a)
    outcomes = []
    for low_blocks in low_lengths:
        if low_blocks < 0:
            raise ValueError("low run length must be >= 0")
        row = {"low_blocks": low_blocks}
        for mode in ("low_only", "combined"):
            counterfactual = [dict(header) for header in chain]
            if low_blocks:
                skew_chain_minimum_legal(
                    counterfactual, h_f - low_blocks + 1, h_f)
            if mode == "combined":
                skew_chain_maximum_future(
                    counterfactual, h_f + 1, h_a + k_a, offset=offset)
            f_time = median_time_past(counterfactual, h_f)
            a_time = anchor_time(counterfactual, h_a, k_a)
            if mode == "low_only":
                row["f_shift"] = f_time - honest_f
                row["a_shift_low_only"] = a_time - honest_a
                row["width_low_only"] = a_time - f_time
            else:
                freshness = freshness_record(
                    counterfactual, h_f, chain_name=chain_name)
                anchor = anchor_root(
                    bytes(32),
                    block_time=header_at(counterfactual, h_a)["time"],
                    block_height=h_a, chain=chain_name)
                row["a_shift_combined"] = a_time - honest_a
                row["width_combined"] = a_time - f_time
                row["honest_ok_combined"] = verify_issuance_window(
                    claimed_send_time, freshness, anchor,
                    counterfactual, k_a=k_a)["ok"]
                row["earliest_claim_ok"] = verify_issuance_window(
                    f_time, freshness, anchor,
                    counterfactual, k_a=k_a)["ok"]
                row["before_f_ok"] = verify_issuance_window(
                    f_time - 1, freshness, anchor,
                    counterfactual, k_a=k_a)["ok"]
                row["bip113_valid_through_window"] = all(
                    block_time_valid(counterfactual, h["height"])
                    for i, h in enumerate(counterfactual)
                    if i >= 11 and h["height"] <= h_a + k_a)
        row["backdate_gain"] = -row["f_shift"]
        outcomes.append(row)
    return outcomes


def window_width_cap_tradeoff(chain: list[dict],
                              caps=(7200, 9000, 10800, 12600, 14400, 18000),
                              gap: int = G_MAX_REFERENCE,
                              k_a: int = K_A_REFERENCE,
                              low_lengths=(0, 1, 6, 11),
                              chain_name: str = "bitcoin") -> list[dict]:
    """Measure a published maximum window width (seconds).

    Round 15 left a decision prepared: ``G_max`` caps the anchor gap
    in blocks, so the combined skew's widened window was rejected by
    nothing in §8 as then written; a cap ``W_max`` on ``A - F`` in
    seconds would bound it. This function prices that cap on a
    given chain. Round 17 (2026-12-12) adopted the gap-dependent
    form ``W_max = 10800 + 600 * gap`` (see window_width_cap);
    this measurement is the evidence it rests on.
    For every freshness position the chain supports (10 predecessors
    for ``F``, headers through ``h_F + gap + k_a`` for ``A``) it
    computes the honest width, and for each low-run length in
    ``low_lengths`` (0 = high skew only) the combined-skew width at
    the positions that also have room for the low run. Each cap row
    reports {cap, honest_n, honest_rejected, honest_max_width,
    attacked: {low_blocks: {n, detected}}}, where "rejected" /
    "detected" mean width > cap.

    Two warnings are part of the measurement. First, positions in a
    short frozen window overlap heavily, so the honest counts are
    not independent samples and must not be read as a false-
    rejection rate — honest_window_width_simulation estimates that
    tail under a stated model. Second, a cap bounds the *absolute*
    width of a passing window, not the attacker's gain over the
    honest counterfactual: a skew tuned to sit just under the cap
    passes with a window ``cap`` seconds wide however narrow the
    honest window would have been. What the cap buys is a worst
    case; the verifier must still report the measured width.

    Round 16 (2026-12-12) ran this on both frozen real windows at
    gap 6: a 7200 s cap (the reference width) rejects 2 of 18 honest
    mainnet positions and 16 of 18 Signet ones, while 14400 s
    rejects none in either sample and still detects every 11-block
    combined skew (7/7 each) and most 6-block ones (9/12 mainnet,
    12/12 Signet) — but lets most high-only and 1-block combined
    skews through on mainnet (2/18 and 3/17 detected). The input chain is not
    mutated (combined_skew_outcomes works on copies).
    """
    if gap < 1:
        raise ValueError("gap must be >= 1 for the combined-skew model")
    if k_a < 0:
        raise ValueError("confirmation delay K_A must be >= 0")
    if any(cap <= 0 for cap in caps):
        raise ValueError("window-width caps must be positive")
    if any(low < 0 for low in low_lengths):
        raise ValueError("low run lengths must be >= 0")
    positions = [h["height"] for i, h in enumerate(chain)
                 if 10 <= i <= len(chain) - 1 - gap - k_a]
    if not positions:
        raise ValueError("chain too short for any freshness position")
    honest_widths = [anchor_time(chain, h_f + gap, k_a)
                     - median_time_past(chain, h_f) for h_f in positions]
    first_height = chain[0]["height"]
    attacked_widths = {}
    for low in low_lengths:
        widths = []
        for h_f in positions:
            if h_f - first_height < 10 + low:
                continue  # no room in-window for the low run
            claimed = header_at(chain, h_f)["time"] + 600
            row = combined_skew_outcomes(
                chain, h_f, h_f + gap, claimed, low_lengths=(low,),
                chain_name=chain_name, k_a=k_a)[0]
            widths.append(row["width_combined"])
        attacked_widths[low] = widths
    rows = []
    for cap in caps:
        rows.append({
            "cap": cap,
            "honest_n": len(honest_widths),
            "honest_rejected": sum(w > cap for w in honest_widths),
            "honest_max_width": max(honest_widths),
            "attacked": {
                low: {"n": len(widths),
                      "detected": sum(w > cap for w in widths)}
                for low, widths in attacked_widths.items()},
        })
    return rows


def honest_window_width_simulation(
        trials: int = 20000, seed: int = 20261212,
        gap: int = G_MAX_REFERENCE, k_a: int = K_A_REFERENCE,
        mean_interval: float = 600.0,
        caps=(7200, 9000, 10800, 12600, 14400, 18000)) -> dict:
    """Estimate the honest width tail a width cap would false-reject.

    The frozen real windows hold 18 overlapping gap-6 positions
    each — far too few, and too correlated, to price a cap's
    false-rejection rate. This Monte Carlo fills that gap under a
    stated model, not as a claim about any real chain: block
    production is a Poisson process (exponential intervals, mean
    ``mean_interval``), honest miners stamp the real production
    time, difficulty is constant, and there is no stamp choice.
    Each trial draws the 11 + gap + k_a block times the two
    medians read and computes ``A - F`` exactly as §8 defines it.
    Returns {trials, gap, k_a, mean, p50, p90, p95, p99,
    false_rejection_rate: {cap: rate}}; deterministic for a seed.

    Round 16 (2026-12-12), gap 6: mean width ~7172 s (the 7200 s
    reference), but the tail is wide — p90 ~9926 s, p99 ~12874 s —
    so a 9000 s cap that rejects 0 of 18 frozen mainnet positions
    would still false-reject roughly 18% of honest gap-6 issuances
    in this model, and even 10800 s roughly 5%. A 14400 s cap
    (twice the reference width) false-rejects roughly 0.23%. The
    frozen mainnet window was simply a fast stretch of blocks
    (median honest width 4943 s); calibrating a cap on it alone
    would punish honest issuers in ordinary slow stretches. The
    mean width also grows with the gap (3600 + 600 * gap seconds
    in this model), so a flat cap penalises slow anchoring twice:
    once in width, once in rejection risk — a gap-dependent cap
    is the shape to decide on, if any cap is adopted.
    """
    import random

    if trials < 1:
        raise ValueError("trials must be >= 1")
    if gap < 0 or k_a < 0:
        raise ValueError("gap and K_A must be >= 0")
    if mean_interval <= 0:
        raise ValueError("mean block interval must be positive")
    if any(cap <= 0 for cap in caps):
        raise ValueError("window-width caps must be positive")
    rng = random.Random(seed)
    span = gap + k_a  # blocks between the two median windows' ends
    widths = []
    for _ in range(trials):
        t = 0.0
        times = []
        for _ in range(11 + span):
            t += rng.expovariate(1.0 / mean_interval)
            times.append(t)
        f_time = sorted(times[:11])[5]
        a_time = sorted(times[span:11 + span])[5]
        widths.append(a_time - f_time)
    widths.sort()

    def quantile(q):
        return widths[min(trials - 1, int(q * trials))]

    return {
        "trials": trials,
        "gap": gap,
        "k_a": k_a,
        "mean": sum(widths) / trials,
        "p50": quantile(0.50),
        "p90": quantile(0.90),
        "p95": quantile(0.95),
        "p99": quantile(0.99),
        "false_rejection_rate": {
            cap: sum(w > cap for w in widths) / trials for cap in caps},
    }


# ---------------------------------------------------------------------------
# 7b. Anchor transaction inclusion (research round 19, 2026-12-12)
# ---------------------------------------------------------------------------
# Round 18 removed every bundle-trusted field the verifier could check
# except one: the anchor record itself. verify_issued_message checked
# leaf -> root against the root *stated in the bundle* and read h_A
# from the bundle, with nothing showing that root sits in that block.
# Reproduced before fixing: fabricate content today committing to an
# old B_F, invent a root and an anchor height h_F + 6 that was never
# anchored anywhere, and the bundle verified as issued in the old
# window — unbounded backdating, no miner cooperation, cheaper than
# every skew in rounds 10-15. The spec already said "check R is in
# the stated block" (§3 step 5); the PoC never did.
#
# The production check is SPV (Bitcoin whitepaper §8): the anchor
# transaction carries R in an OP_RETURN output; its txid plus a
# Merkle branch must lead to the transaction Merkle root committed
# in the header at h_A. Then h_A is read from the chain, not the
# bundle — the round-18 rule ("the bundle carries claims, never
# values") one layer down. The simulated anchor transaction below is
# a stand-in byte string committing to R; a production verifier
# parses the real transaction and checks its OP_RETURN output.
# Bitcoin's tx Merkle tree pairs with double-SHA-256 and duplicates
# an odd last node; that duplication is modelled as-is.

def _dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def anchor_transaction(root: bytes) -> bytes:
    """Stand-in anchor transaction committing to the batch root R.

    Production: a real Bitcoin transaction whose OP_RETURN output
    carries R. Here: a tagged byte string, so the txid commits to R
    and to nothing else the bundle could swap afterwards.
    """
    if len(root) != 32:
        raise ValueError("anchor root must be 32 bytes")
    return b"FE1-ANCHOR\x00" + root


def tx_id(tx: bytes) -> bytes:
    """Transaction id: double-SHA-256 of the (non-witness) tx bytes.

    For the simulated stand-in that is the whole byte string. For a
    real SegWit transaction the witness is excluded (BIP 141) — use
    parse_bitcoin_transaction, whose "txid" is computed that way;
    hashing the full SegWit serialization gives the wtxid, which is
    not what the block's transaction Merkle tree commits to.
    """
    return _dsha256(tx)


# --- Real anchor transactions (research round 23, 2026-12-13) -------
# Round 19 left the anchor transaction itself a tagged stand-in. A
# production verifier receives a real raw transaction and must parse
# it: the root R counts only where the protocol puts it — exactly
# one OP_RETURN output, value zero, script exactly
# OP_RETURN <push-32 R>. R appearing anywhere else (scriptSig,
# witness, another output's data) commits to nothing the anchor
# rule recognises, and a second OP_RETURN output makes the
# commitment ambiguous. The parser is strict on purpose: canonical
# varints only, no trailing bytes, no truncated fields, output
# values inside the money range, SegWit marker/flag per BIP 144
# with the txid taken over the stripped serialization. Anything
# else is malformed and rejects, never a best-effort read — the
# bundle is untrusted input (round 21) at this layer too.

_MAX_MONEY_SAT = 21_000_000 * 100_000_000
_MAX_TX_BYTES = 4_000_000  # a block is at most 4 MWU; no tx is larger
_MAX_BLOCK_WEIGHT = 4_000_000  # BIP 141: whole-block weight cap (WU)
# Round 41: the cap is on the whole block, whose base size includes
# the 80-byte header and the transaction-count varint as well as the
# transactions, and the anchor never sits alone in its block (round
# 37: index 0 is the coinbase's). The smallest block that can hold
# an anchor therefore also carries, at absolute minimum: header
# 80 x 4 = 320 WU, tx-count 1 x 4 = 4 WU, and a coinbase. The
# smallest legacy coinbase is 62 stripped bytes (version 4, input
# count 1, null outpoint 36, scriptSig length 1 + the 2-byte
# minimum scriptSig, sequence 4, output count 1, one output of
# value 8 + script length 1 + empty script, locktime 4) = 248 WU.
# A SegWit anchor means the block contains witness data, so its
# coinbase must also carry the BIP 141 witness commitment: the
# smallest such coinbase is 100 stripped bytes (as above, but its
# one output is the 38-byte commitment script) plus marker/flag and
# the 32-byte witness reserved value, weight 3 x 100 + 136 = 436 WU.
#
# Round 42 closes round 41's stated remainder -- those floors were
# era-independent minima, so the bound was sound but not tight at
# modern heights, and it ignored the anchor's own position:
# - BIP 34 (enforced from height 227,931): the coinbase scriptSig
#   must begin with the block height as a minimally encoded
#   serialized CScript number -- a length byte plus the height in
#   little-endian including a sign bit, 4 bytes in total at every
#   height from 227,931 to 2^23 - 1 -- so the 2-byte scriptSig
#   floor no longer exists there and the coinbase floor rises by
#   8 WU (legacy 256, with witness commitment 444).
# - An anchor at index i means the block holds at least i + 1
#   transactions: the transaction-count CompactSize widens past
#   252 transactions (3 bytes, then 5, then 9), and the i - 1
#   transactions between coinbase and anchor each weigh at least
#   240 WU (the smallest transaction shape -- one input, one
#   output, empty scripts -- is 60 stripped bytes; legacy weighs
#   4x that and a SegWit form weighs more, never less).
# Reproduced before the fix: a legacy anchor weighing 3,999,428
# (exactly round 41's cap-minus-572) at height 900,026, and one
# weighing 3,999,420 at index 252, each verified as included with
# an honest branch although the smallest block that could contain
# either weighs past the cap. Below the BIP 34 height the 2-byte
# floor still applies on mainnet.
#
# Round 43 closes the era remainders round 42 stated. Era rules
# are chain rules, so they are read from the chain the VERIFIER
# pinned (`expected_chain`, round 24), never from the name the
# bundle asserts -- a bundle relabelled "signet" must not relax
# mainnet's SegWit activation, and one relabelled "bitcoin" must
# not borrow Signet's floors. Unpinned, only the era-independent
# bound applies and identity stays reported unchecked:
# - Mainnet SegWit (BIPs 141/143/144) activated at height
#   481,824. A SegWit-serialized anchor claimed below that height
#   on the pinned mainnet sits in a block no node of that era
#   accepts (the marker/flag form did not exist), however honest
#   its branch. Reproduced before the fix: a small SegWit anchor
#   at height 481,823 verified as included.
# - Signet enforces BIP 34 immediately after genesis (heights
#   1-16 push OP_1..OP_16, still under the 2-byte scriptSig
#   minimum) and BIP 325 requires a BIP 141 witness commitment
#   in EVERY block's coinbase, legacy anchor or not. So on the
#   pinned Signet the coinbase floor carries the height push at
#   every height and the witness commitment always: at height
#   100,026 the overhead is 768 WU, not the 572 the mainnet-era
#   floors gave. Reproduced before the fix: a legacy anchor
#   weighing cap - 572 at Signet height 100,026 verified as
#   included although the smallest Signet block containing it
#   weighs 196 WU past the cap. The block-signing solution BIP
#   325 appends to the commitment is NOT charged: a custom
#   signet may carry an empty solution, so charging it would
#   overstate the floor -- the bound stays a floor, never a
#   claim of block validity.
_BIP34_ENFORCEMENT_HEIGHT = 227_931
_SEGWIT_ACTIVATION_HEIGHT = 481_824  # mainnet, BIPs 141/143/144
_DERSIG_ACTIVATION_HEIGHT = 363_725  # mainnet, BIP 66
_CLTV_ACTIVATION_HEIGHT = 388_381  # mainnet, BIP 65
_CSV_ACTIVATION_HEIGHT = 419_328  # mainnet, BIPs 68/112/113
# Round 64: BIP 68 sequence encoding read by CSV (BIP 112).
_SEQUENCE_LOCKTIME_DISABLE_FLAG = 1 << 31
_SEQUENCE_LOCKTIME_TYPE_FLAG = 1 << 22
_SEQUENCE_LOCKTIME_MASK = 0x0000FFFF
_MIN_TX_WEIGHT_WU = 240  # 60 stripped bytes x 4; SegWit weighs more
# Round 44: a block's signature-operation cost is capped too --
# 80,000 weighted units (MAX_BLOCK_SIGOPS_COST; before SegWit the
# same bound read as 20,000 legacy sigops). The legacy term is
# decidable from the anchor's own bytes: OP_CHECKSIG /
# OP_CHECKSIGVERIFY in any input scriptSig or output scriptPubKey
# count 1 each, OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY count a
# flat 20 (the legacy count is not the accurate per-key count --
# that applies to P2SH redeem and witness scripts), and each
# legacy sigop costs 4. The P2SH and witness terms read the
# outputs the inputs spend, which the bundle does not carry, and
# the coinbase and other transactions only add, so the legacy
# term alone is a floor on the block's cost: past the cap, no
# block contains the anchor, in any era. Reproduced before the
# fix: an anchor whose change script carries 20,001 OP_CHECKSIG
# bytes (legacy cost 80,004) and one carrying 1,001
# OP_CHECKMULTISIG bytes (20,020 sigops, cost 80,080) each
# verified as included with an honest branch, although either
# alone busts the whole block's sigop budget. Bytes inside a
# data push are not opcodes and never count.
_MAX_BLOCK_SIGOPS_COST = 80_000
# Round 45: the anchor's own input scriptSigs are EXECUTED when
# the block is validated, so the script execution limits bind
# them whatever output they spend: at most 10,000 bytes
# (MAX_SCRIPT_SIZE), at most 201 non-push operations
# (MAX_OPS_PER_SCRIPT; every opcode above OP_16 counts, in
# unexecuted branches too), and no pushed element over 520
# bytes (MAX_SCRIPT_ELEMENT_SIZE, likewise checked whether or
# not the branch executes); a truncated push cannot even be
# read by the interpreter. A witness spend only tightens this
# (its scriptSig must be empty, or the single push of the
# nested witness program), so the limits are necessary in
# every form. The change output's scriptPubKey is NOT executed
# at creation -- an oversized or op-heavy one is merely
# unspendable later -- so these limits are not applied to
# outputs (round 44's legacy sigop term, which counts outputs
# without executing them, is the separate rule there).
# Reproduced before the fix: anchors whose scriptSig carries
# 202 OP_NOP, a 521-byte push, 10,027 bytes of pushes, or a
# truncated push each verified as included with an honest
# branch, in blocks no consensus node accepts.
_MAX_SCRIPT_SIZE = 10_000
_MAX_OPS_PER_SCRIPT = 201
_MAX_SCRIPT_ELEMENT_SIZE = 520
_OP_16 = 0x60
# Round 46: some opcodes fail a scriptSig by their mere presence.
# The fifteen opcodes disabled in 2010 (splice, bitwise and
# multiplication forms) are refused by the interpreter before it
# asks whether the branch executes, so one inside an unexecuted
# OP_IF branch fails exactly as one in the open does.
# OP_VERIF / OP_VERNOTIF fail the same way: they sit inside the
# OP_IF..OP_ENDIF opcode range the interpreter always evaluates,
# so no branch hides them either. The merely reserved forms
# (OP_RESERVED, OP_VER, OP_RESERVED1, OP_RESERVED2) and OP_RETURN
# are the opposite case -- they fail only when executed -- so
# their presence in a scriptSig proves nothing and is not
# rejected here. Bytes inside a data push are not opcodes, and
# the change output's scriptPubKey is not executed at creation,
# so the same bytes there still verify (round 45's line).
# Reproduced before the fix: anchors whose scriptSig carries
# OP_CAT, OP_CAT inside an unexecuted branch, OP_VERIF,
# OP_VERNOTIF inside an unexecuted branch, or OP_LSHIFT each
# verified as included with an honest branch, in blocks whose
# validation fails on that input.
_DISABLED_OPCODES = {
    0x7E: "OP_CAT", 0x7F: "OP_SUBSTR", 0x80: "OP_LEFT",
    0x81: "OP_RIGHT", 0x83: "OP_INVERT", 0x84: "OP_AND",
    0x85: "OP_OR", 0x86: "OP_XOR", 0x8D: "OP_2MUL",
    0x8E: "OP_2DIV", 0x95: "OP_MUL", 0x96: "OP_DIV",
    0x97: "OP_MOD", 0x98: "OP_LSHIFT", 0x99: "OP_RSHIFT",
}
_ALWAYS_FAILING_OPCODES = {
    0x65: "OP_VERIF", 0x66: "OP_VERNOTIF",
}
# Round 47: conditional structure is likewise decidable from
# the scriptSig bytes alone. The interpreter tracks every
# OP_IF / OP_NOTIF on its conditional stack -- an OP_IF inside
# an unexecuted branch still opens a level there -- so an
# OP_ELSE or OP_ENDIF with no open conditional, and a script
# that ends with a conditional still open, fail as an
# unbalanced conditional whatever output is spent and whatever
# the stack holds. Repeated OP_ELSE at one level is NOT
# unbalanced (the interpreter toggles the level each time),
# so only the depth is judged, never the else count. Bytes
# inside a data push are not opcodes, and the change output's
# scriptPubKey is not executed at creation, so the same shapes
# there still verify (rounds 45-46's line). A witness spend
# only tightens the form -- its scriptSig must be empty or the
# single nested-program push -- so the refusal is necessary in
# every form. Reproduced before the fix: scriptSigs carrying
# a lone OP_ENDIF, a lone OP_ELSE, an unclosed OP_IF, an
# unclosed OP_NOTIF, a nested conditional closed once, or an
# extra OP_ENDIF after a balanced pair each verified as
# included with an honest branch, in blocks whose validation
# fails on that input.
_OP_IF = 0x63
_OP_NOTIF = 0x64
_OP_ELSE = 0x67
_OP_ENDIF = 0x68
# Round 48: the opcodes round 46 left alone -- the reserved
# forms and OP_RETURN, which fail only when executed -- are
# decidable after all when they sit at conditional depth zero.
# Execution of a scriptSig starts outside every conditional and
# there are no jumps, so an opcode at depth zero is reached
# executed whenever every earlier opcode succeeded, and if an
# earlier opcode failed the input is invalid anyway: either way
# no block contains it, whatever output is spent. Inside a
# conditional (depth > 0) the same opcode may sit in the branch
# that never executes, so presence there still proves nothing
# and is not rejected; whether that branch executes depends on
# stack values this check does not track. Bytes inside a push
# payload are data, and the change output's scriptPubKey is not
# executed at creation, so the same shapes there still verify.
# A scriptSig is never a tapscript (a taproot spend's scriptSig
# must be empty; the tapscript lives in the witness), so the
# OP_SUCCESS reading these bytes carry there never applies to
# this position. Reproduced before the fix: scriptSigs carrying
# OP_RETURN, OP_RESERVED, OP_VER, OP_RESERVED1 or OP_RESERVED2
# in the open, or OP_RETURN after a balanced conditional, each
# verified as included with an honest branch.
_EXECUTED_FAILURE_OPCODES = {
    0x50: "OP_RESERVED", 0x62: "OP_VER", 0x6A: "OP_RETURN",
    0x89: "OP_RESERVED1", 0x8A: "OP_RESERVED2",
}
# Round 52: the same depth-zero argument closes the opcode
# space. Every byte up to OP_NOP10 (0xB9) is assigned --
# pushes, the disabled and reserved forms rounds 46-48
# judge, and the defined forms rounds 49-51 price -- but
# 0xBA is OP_CHECKSIGADD, defined only in tapscript, and
# 0xBB..0xFE are unassigned (OP_SUCCESSx in tapscript) with
# 0xFF the invalid opcode. A scriptSig is never a tapscript
# (round 48), so none of those readings applies in this
# position: executed, each is a bad opcode and fails. At
# conditional depth zero execution necessarily reaches it
# (or an earlier opcode already failed), so no block
# contains it whatever output is spent; inside a
# conditional it may sit in the branch that never executes
# and still verifies, as do its bytes inside a push payload
# or in the change output's scriptPubKey. Reproduced before
# the fix: scriptSigs carrying 0xBA, 0xBB, 0xFE or 0xFF in
# the open, and 0xBA after a balanced conditional, each
# verified as included with an honest branch.
_FIRST_UNDEFINED_OPCODE = 0xBA
# Round 49: the combined stack size is likewise decidable as
# a floor. Execution of a scriptSig starts on an empty stack
# and the interpreter fails it once the main and alt stacks
# together hold more than 1,000 elements (MAX_STACK_SIZE),
# checked after every opcode. Round 48's depth-zero argument
# prices the guaranteed depth: a push outside every
# conditional (data pushes, OP_0, OP_1NEGATE, OP_1..OP_16)
# necessarily executes and adds one element, OP_DUP adds one
# whenever it succeeds, OP_DROP removes one, and OP_NOP /
# OP_TOALTSTACK / OP_FROMALTSTACK leave the combined count
# unchanged -- moving an element to the alt stack does not
# evade a limit that counts both. Anything else at depth
# zero, OP_IF / OP_NOTIF included, resets the guarantee to
# zero: an unmodelled opcode may pop any number of elements
# (or fail, which is invalid anyway), and inside a
# conditional a push may never execute while a pop may, so
# no depth is guaranteed there or carried across it. The
# floor is sound, not complete: a script whose guaranteed
# depth passes 1,000 fails whatever output it spends, while
# one that exceeds only through unmodelled opcodes or an
# executed branch still verifies. Bytes inside a push
# payload are data, and the change output's scriptPubKey is
# not executed at creation, so 1,001 pushes there still
# verify. Reproduced before the fix: scriptSigs carrying
# 1,001 OP_1, 1,001 data pushes, 1,000 pushes then
# OP_TOALTSTACK then a push, and 999 pushes then two OP_DUP
# each verified as included with an honest branch, in blocks
# whose validation fails on that input.
_MAX_STACK_SIZE = 1_000
_OP_NOP = 0x61
_OP_TOALTSTACK = 0x6B
_OP_FROMALTSTACK = 0x6C
_OP_DROP = 0x75
_OP_DUP = 0x76
# Round 50: the remaining stack-manipulation opcodes have a
# fixed net effect on the combined count whenever they
# succeed (an underflow or bad index fails, invalid anyway),
# so the floor prices them too instead of resetting: OP_3DUP
# adds three, OP_2DUP / OP_2OVER two, OP_OVER / OP_TUCK /
# OP_DEPTH / OP_SIZE one; OP_SWAP / OP_2SWAP / OP_ROT /
# OP_2ROT only reorder, OP_PICK pops its index and pushes a
# copy, and OP_IFDUP duplicates only a nonzero top, so each
# guarantees no decrease; OP_NIP and OP_ROLL (which pops its
# index and moves the element) remove one, OP_2DROP two.
# Reproduced before the fix: 999 pushes then OP_2DUP, 998
# then OP_3DUP, 999 then OP_2OVER, and 1,000 then OP_OVER,
# OP_TUCK, OP_DEPTH or OP_SIZE each verified as included
# past the limit, as did 1,000 pushes, OP_SWAP and one more
# push -- the shape round 49 recorded as still verifying.
_STACK_OPCODE_DELTAS = {
    0x6D: -2,  # OP_2DROP
    0x6E: 2,   # OP_2DUP
    0x6F: 3,   # OP_3DUP
    0x70: 2,   # OP_2OVER
    0x71: 0,   # OP_2ROT
    0x72: 0,   # OP_2SWAP
    0x73: 0,   # OP_IFDUP (floor: may add one, never removes)
    0x74: 1,   # OP_DEPTH
    0x77: -1,  # OP_NIP
    0x78: 1,   # OP_OVER
    0x79: 0,   # OP_PICK (index out, copy in)
    0x7A: -1,  # OP_ROLL (index out, element moved)
    0x7B: 0,   # OP_ROT
    0x7C: 0,   # OP_SWAP
    0x7D: 1,   # OP_TUCK
    0x82: 1,   # OP_SIZE
}
# Round 51: the arithmetic, logic, hash and signature
# opcodes likewise have a fixed net effect whenever they
# succeed (a bad operand, a false VERIFY or a failed
# signature check that must hold fails execution, invalid
# anyway), so the floor prices them too instead of
# resetting: the unary forms (OP_1ADD / OP_1SUB / OP_NEGATE
# / OP_ABS / OP_NOT / OP_0NOTEQUAL and the five hash forms)
# replace one element with one, OP_CODESEPARATOR, the
# OP_NOP1 / OP_NOP4..OP_NOP10 forms and the timelock forms
# OP_CHECKLOCKTIMEVERIFY / OP_CHECKSEQUENCEVERIFY (which
# only peek at the top element, and are no-ops where their
# check is not enabled) change nothing; the binary forms
# and OP_VERIFY / OP_CHECKSIG remove one net; the VERIFY
# pairs (OP_EQUALVERIFY / OP_NUMEQUALVERIFY /
# OP_CHECKSIGVERIFY) and OP_WITHIN (three in, one out)
# remove two. OP_CHECKMULTISIG and its VERIFY form stay
# unmodelled: how much they pop depends on the counts on
# the stack, so no positive depth is guaranteed across
# them. Reproduced before the fix: 1,000 pushes then
# OP_SHA256, OP_1ADD, OP_CODESEPARATOR or
# OP_CHECKLOCKTIMEVERIFY then one more push, 1,000 then
# OP_ADD, OP_EQUAL or OP_CHECKSIG then two pushes, and
# 1,000 then OP_WITHIN then three pushes each verified as
# included past the limit.
_FIXED_EFFECT_OPCODE_DELTAS = {
    0x69: -1,  # OP_VERIFY
    0x87: -1,  # OP_EQUAL
    0x88: -2,  # OP_EQUALVERIFY
    0x8B: 0,   # OP_1ADD
    0x8C: 0,   # OP_1SUB
    0x8F: 0,   # OP_NEGATE
    0x90: 0,   # OP_ABS
    0x91: 0,   # OP_NOT
    0x92: 0,   # OP_0NOTEQUAL
    0x93: -1,  # OP_ADD
    0x94: -1,  # OP_SUB
    0x9A: -1,  # OP_BOOLAND
    0x9B: -1,  # OP_BOOLOR
    0x9C: -1,  # OP_NUMEQUAL
    0x9D: -2,  # OP_NUMEQUALVERIFY
    0x9E: -1,  # OP_NUMNOTEQUAL
    0x9F: -1,  # OP_LESSTHAN
    0xA0: -1,  # OP_GREATERTHAN
    0xA1: -1,  # OP_LESSTHANOREQUAL
    0xA2: -1,  # OP_GREATERTHANOREQUAL
    0xA3: -1,  # OP_MIN
    0xA4: -1,  # OP_MAX
    0xA5: -2,  # OP_WITHIN (three in, one out)
    0xA6: 0,   # OP_RIPEMD160
    0xA7: 0,   # OP_SHA1
    0xA8: 0,   # OP_SHA256
    0xA9: 0,   # OP_HASH160
    0xAA: 0,   # OP_HASH256
    0xAB: 0,   # OP_CODESEPARATOR
    0xAC: -1,  # OP_CHECKSIG
    0xAD: -2,  # OP_CHECKSIGVERIFY
    0xB0: 0,   # OP_NOP1
    0xB1: 0,   # OP_CHECKLOCKTIMEVERIFY (peeks only)
    0xB2: 0,   # OP_CHECKSEQUENCEVERIFY (peeks only)
    0xB3: 0,   # OP_NOP4
    0xB4: 0,   # OP_NOP5
    0xB5: 0,   # OP_NOP6
    0xB6: 0,   # OP_NOP7
    0xB7: 0,   # OP_NOP8
    0xB8: 0,   # OP_NOP9
    0xB9: 0,   # OP_NOP10
}
_OP_CHECKSIG = 0xAC
_OP_CHECKSIGVERIFY = 0xAD
_OP_CHECKMULTISIG = 0xAE
_OP_CHECKMULTISIGVERIFY = 0xAF
# Round 53: the mirror of rounds 49-51's floor is a ceiling.
# A scriptSig starts on empty main and alt stacks, so before
# the first conditional -- whose executed branch depends on
# stack values -- and before OP_CHECKMULTISIG, whose pop
# count is read off the stack, the greatest depth the main
# stack can have reached is decidable from the bytes alone:
# pushes and OP_DEPTH add one, OP_IFDUP at most one, the
# fixed-effect forms move it by their priced delta, and the
# alt-stack moves transfer one element between the stacks.
# An opcode at conditional depth zero needing more main-stack
# elements than that ceiling -- OP_DROP or OP_IF on an empty
# stack, OP_ADD with one push, OP_2ROT with five -- or
# OP_FROMALTSTACK with an empty alt stack therefore
# underflows necessarily, whatever output is spent (or an
# earlier opcode already failed). OP_CHECKMULTISIG needs at
# least three elements in any form that can succeed: the
# key count, the signature count and the extra dummy element
# the interpreter always pops. The timelock peeks are not
# charged a minimum: where their check is not enabled they
# are no-ops needing nothing (round 51), and this check does
# not know the era. After a conditional opens or a
# CHECKMULTISIG form runs, the depth is no longer decidable
# here and no underflow is claimed. Bytes inside a push
# payload are data, and the change output's scriptPubKey is
# not executed at creation, so the same shapes there still
# verify. Reproduced before the fix: scriptSigs carrying
# OP_DROP alone, OP_1 OP_ADD, OP_IF..OP_ENDIF on an empty
# stack, a push then OP_FROMALTSTACK, five pushes then
# OP_2ROT, and two pushes then OP_CHECKMULTISIG each
# verified as included with an honest branch.
_OPCODE_MIN_MAIN_STACK = {
    0x63: ("OP_IF", 1), 0x64: ("OP_NOTIF", 1),
    0x69: ("OP_VERIFY", 1),
    0x6B: ("OP_TOALTSTACK", 1),
    0x6D: ("OP_2DROP", 2), 0x6E: ("OP_2DUP", 2),
    0x6F: ("OP_3DUP", 3), 0x70: ("OP_2OVER", 4),
    0x71: ("OP_2ROT", 6), 0x72: ("OP_2SWAP", 4),
    0x73: ("OP_IFDUP", 1), 0x75: ("OP_DROP", 1),
    0x76: ("OP_DUP", 1), 0x77: ("OP_NIP", 2),
    0x78: ("OP_OVER", 2), 0x79: ("OP_PICK", 2),
    0x7A: ("OP_ROLL", 2), 0x7B: ("OP_ROT", 3),
    0x7C: ("OP_SWAP", 2), 0x7D: ("OP_TUCK", 2),
    0x82: ("OP_SIZE", 1),
    0x87: ("OP_EQUAL", 2), 0x88: ("OP_EQUALVERIFY", 2),
    0x8B: ("OP_1ADD", 1), 0x8C: ("OP_1SUB", 1),
    0x8F: ("OP_NEGATE", 1), 0x90: ("OP_ABS", 1),
    0x91: ("OP_NOT", 1), 0x92: ("OP_0NOTEQUAL", 1),
    0x93: ("OP_ADD", 2), 0x94: ("OP_SUB", 2),
    0x9A: ("OP_BOOLAND", 2), 0x9B: ("OP_BOOLOR", 2),
    0x9C: ("OP_NUMEQUAL", 2), 0x9D: ("OP_NUMEQUALVERIFY", 2),
    0x9E: ("OP_NUMNOTEQUAL", 2), 0x9F: ("OP_LESSTHAN", 2),
    0xA0: ("OP_GREATERTHAN", 2),
    0xA1: ("OP_LESSTHANOREQUAL", 2),
    0xA2: ("OP_GREATERTHANOREQUAL", 2),
    0xA3: ("OP_MIN", 2), 0xA4: ("OP_MAX", 2),
    0xA5: ("OP_WITHIN", 3),
    0xA6: ("OP_RIPEMD160", 1), 0xA7: ("OP_SHA1", 1),
    0xA8: ("OP_SHA256", 1), 0xA9: ("OP_HASH160", 1),
    0xAA: ("OP_HASH256", 1),
    0xAC: ("OP_CHECKSIG", 2), 0xAD: ("OP_CHECKSIGVERIFY", 2),
    0xAE: ("OP_CHECKMULTISIG", 3),
    0xAF: ("OP_CHECKMULTISIGVERIFY", 3),
}
_OP_FROMALTSTACK_NAME = "OP_FROMALTSTACK"
_OP_IFDUP = 0x73
_OP_DEPTH = 0x74
# Round 54: before the first conditional the stack CONTENTS
# are decidable too, not only its depth. A scriptSig starts
# empty and every element on it was pushed by the scriptSig
# itself, so literal pushes (data pushes, OP_0, OP_1NEGATE,
# OP_1..OP_16) and the deterministic stack, arithmetic and
# logic forms give exact known values; only hash and
# signature results are unknown placeholders (their depth
# effect is still exact). Failures that follow from the
# known values alone therefore reject whatever output is
# spent: OP_VERIFY on a known false top, OP_EQUALVERIFY /
# OP_NUMEQUALVERIFY on known unequal operands, OP_PICK /
# OP_ROLL with a known index that is negative or past the
# elements below it, a numeric opcode whose known operand
# is over the 4-byte script-number limit (results may
# overflow to 5 bytes, but no numeric opcode may consume
# them again), OP_IFDUP on a known false top adding
# nothing so a later opcode underflows at the exact depth
# (round 53's ceiling could not see the value), and
# OP_CHECKMULTISIG whose known key count is negative or
# past 20, whose known signature count is negative or past
# the key count, or whose counts need more elements --
# keys, signatures, both counts and the dummy -- than the
# exact depth holds (round 53 charged only three). The
# timelock peeks stay uncharged (era-dependent, round 53),
# the dummy element's emptiness is era-dependent too, and
# tracking stops at the first conditional, CHECKMULTISIG
# form, or OP_IFDUP on an unknown top, where depth or
# branch execution stops being decidable here. Bytes inside
# a push payload are data, and the change output's
# scriptPubKey is not executed at creation, so the same
# shapes there still verify. Reproduced before the fix:
# scriptSigs carrying OP_0 OP_VERIFY, OP_1 OP_2
# OP_EQUALVERIFY, OP_1 OP_5 OP_PICK, a 5-byte push then
# OP_1ADD, OP_1 OP_1 OP_SUB OP_VERIFY, OP_0 OP_IFDUP
# OP_ADD, and dummy / 0 signatures / 2 keys then
# OP_CHECKMULTISIG each verified as included with an
# honest branch.
# Round 55: a conditional whose top element is known has a
# decidable branch too, so the known-contents tracking no
# longer stops at the first OP_IF / OP_NOTIF. The execution
# state of each conditional level is tracked the way the
# interpreter tracks it (a level opened inside an unexecuted
# branch is itself unexecuted and pops nothing, OP_ELSE
# toggles its level, OP_ENDIF closes it), with a level
# unknown only when the element it tests is unknown -- a
# hash or signature result, or contents past a
# CHECKMULTISIG form. Inside a branch that necessarily
# executes, the round-48/52 executed-failure and undefined
# opcodes and the round-54 known-value failures reject
# exactly as they do at depth zero, and the exact known
# depth prices underflow there (OP_1 OP_IF OP_DROP OP_ENDIF:
# the OP_IF spent the only element). Inside a branch that
# necessarily does not execute, nothing is applied -- the
# same shapes still verify -- and inside a branch whose
# execution is unknown, no claim is made either way.
# Reproduced before the fix: scriptSigs carrying OP_1 OP_IF
# OP_RETURN OP_ENDIF, OP_0 OP_IF OP_1 OP_ELSE OP_RETURN
# OP_ENDIF, OP_0 OP_NOTIF OP_RETURN OP_ENDIF, OP_1 OP_IF
# OP_0 OP_VERIFY OP_ENDIF, OP_1 OP_IF OP_DROP OP_ENDIF, and
# OP_1 OP_IF OP_1 OP_IF 0xBA OP_ENDIF OP_ENDIF each verified
# as included with an honest branch.
# Round 56: a CHECKMULTISIG form whose counts are both
# known no longer ends the known-contents tracking. It
# pops exactly keys + signatures + 3 elements (the keys,
# the signatures, both counts and the dummy), the
# contents below survive untouched, and the result is a
# known true when no signatures are required -- the
# matching loop never runs -- and an unknown placeholder
# otherwise, exactly like OP_CHECKSIG's result. The
# VERIFY form pops the same count and pushes nothing;
# if its check fails the script fails there, and if it
# passes the known contents below are what runs next, so
# a necessary failure after it is necessary either way.
# Tracking still stops when either count is unknown,
# where the pop count itself is undecidable. Reproduced
# before the fix: scriptSigs carrying dummy / 0 / 0
# OP_CHECKMULTISIG OP_DROP OP_0 OP_VERIFY, the same with
# OP_DROP OP_DROP, a known false below the form then
# OP_DROP OP_VERIFY, dummy / 0 / 0 OP_CHECKMULTISIG
# OP_IF OP_RETURN OP_ENDIF, a 1-of-1 form then OP_DROP
# OP_0 OP_VERIFY, a known false below a 1-of-1
# OP_CHECKMULTISIGVERIFY then OP_VERIFY, and dummy / 0 /
# 0 OP_CHECKMULTISIGVERIFY OP_0 OP_VERIFY each verified
# as included with an honest branch.
# Round 57: a hash opcode on a known element no longer
# ends the known-contents tracking either. The digest of
# a known input is itself known -- OP_RIPEMD160, OP_SHA1,
# OP_SHA256, OP_HASH160 and OP_HASH256 are deterministic
# functions the verifier can simply run (RIPEMD-160 in
# pure Python below, so the verdict does not depend on
# whether the platform's crypto library still offers it)
# -- and every digest is 20 or 32 bytes, past the 4-byte
# script-number limit, so a numeric opcode, a multisig
# count or a PICK/ROLL index reading one fails execution
# necessarily, and a branch testing one is decidable.
# Only a hash of an unknown element stays a placeholder.
# Reproduced before the fix: scriptSigs carrying OP_1
# OP_SHA256 OP_1ADD (likewise OP_SHA1, OP_RIPEMD160,
# OP_HASH160), dummy / 0 / OP_1 OP_HASH256
# OP_CHECKMULTISIG OP_0 OP_VERIFY, OP_1 OP_SHA256 OP_IF
# OP_RETURN OP_ENDIF, OP_1 OP_SHA256 OP_SIZE <31>
# OP_EQUALVERIFY, and OP_1 OP_SHA256 <32 zero bytes>
# OP_EQUALVERIFY each verified as included with an
# honest branch.
# Round 58: a signature check that cannot pass no
# longer leaves an unknown placeholder. An empty
# signature never verifies, and a public key that is
# neither a 33-byte compressed form (0x02/0x03 header)
# nor a 65-byte uncompressed/hybrid form (0x04/0x06/
# 0x07 header) can never verify either, whatever
# transaction is being signed and whatever output is
# spent; in eras whose encoding flags refuse such a
# key outright the script fails there instead, which
# only strengthens the rejection. So OP_CHECKSIG on a
# known empty signature or a known malformed key
# leaves a known false, OP_CHECKSIGVERIFY on one
# fails necessarily, and a known-count multisig form
# requiring signatures leaves a known false (its
# VERIFY form fails) when a required signature is
# known empty or fewer keys could possibly match
# than signatures are required. A non-empty signature
# against a well-formed key stays a placeholder: only
# the spent output and the transaction could decide
# it. Reproduced before the fix: scriptSigs carrying
# an empty signature and a well-formed key under
# OP_CHECKSIGVERIFY, the same under OP_CHECKSIG
# OP_VERIFY, OP_1 OP_1 OP_CHECKSIG OP_VERIFY, and
# 1-of-1 multisig forms with an empty signature or a
# malformed key under OP_VERIFY each verified as
# included with an honest branch.
# Round 59: a well-formed key encoding whose point is
# not on the curve no longer leaves a placeholder
# either. A compressed key whose x is at or past the
# field prime, or whose x^3 + 7 is a quadratic
# non-residue modulo the prime (x = 0 is one: 7 has no
# square root there), names no point; neither does an
# uncompressed/hybrid key with a coordinate at or past
# the prime or with y^2 != x^3 + 7. No signature
# verifies against a point that does not exist,
# whatever transaction is being signed, in any era --
# the encoding flags only ever refuse the shape, and
# point parsing fails the verification itself. So the
# known-false reading of round 58 extends to off-curve
# keys, in OP_CHECKSIG, its VERIFY form and the
# possibly-matching count of a known-count multisig
# form. A key naming a real point stays a placeholder.
# Reproduced before the fix: scriptSigs carrying OP_1
# against a compressed x = 0 key under
# OP_CHECKSIGVERIFY, and a 1-of-1 multisig form with
# that key under OP_VERIFY, each verified as included
# with an honest branch.
# Round 60: a hybrid key whose header parity disagrees
# with its own y coordinate no longer leaves a
# placeholder either. The 0x06 header promises an even
# y and 0x07 an odd one, redundantly, since y is also
# written out in full; point parsing refuses the
# internally inconsistent encoding, so no signature
# verifies against it in any era -- eras whose
# strict-encoding flag refuses the hybrid shape
# outright fail the script there instead, which only
# strengthens the rejection. So the known-false
# reading of rounds 58-59 extends to a parity-
# mismatched hybrid key, in OP_CHECKSIG, its VERIFY
# form and the possibly-matching count of a known-
# count multisig form. A hybrid key whose parity
# agrees stays a placeholder, exactly like the
# uncompressed form. Reproduced before the fix:
# scriptSigs carrying OP_1 against a 0x07 header over
# the generator's even y under OP_CHECKSIGVERIFY, and
# a 1-of-1 multisig form with that key under
# OP_VERIFY, each verified as included with an honest
# branch.
# Round 61: a signature that cannot verify from its
# own bytes no longer leaves a placeholder either.
# The last byte is the sighash flag, so what precedes
# it must carry two integers, r and s, each at least
# one nonzero byte under any parsing: a known
# signature shorter than 9 bytes (the empty and
# sighash-only forms included) either does not parse
# or names a zero scalar. And a strict-DER signature
# -- the one encoding every era parses identically --
# whose r or s is zero or at or past the curve order
# fails ECDSA verification itself, which requires
# both scalars in [1, n - 1], whatever transaction is
# signed and whatever key it is checked against. A
# non-strict encoding stays a placeholder: the lax
# parser and pre-strict eras accept some of those,
# and a high s verifies in eras without the low-s
# rule. So the known-false reading of rounds 58-60
# extends to such a signature, in OP_CHECKSIG, its
# VERIFY form and the required signatures of a
# known-count multisig form. Reproduced before the
# fix: scriptSigs carrying OP_1 as the signature
# against a well-formed key under OP_CHECKSIGVERIFY,
# a strict-DER r = 0 signature against the same key,
# and a 1-of-1 multisig form requiring the OP_1
# signature each verified as included with an honest
# branch.
# Round 62: the dummy element a CHECKMULTISIG form
# pops is no longer uninspected where the NULLDUMMY
# rule (BIP 147, deployed with SegWit) is enforced:
# it must be the empty byte array, and anything else
# fails execution immediately, whatever signatures
# and keys follow. That is an era rule, so it is
# read the round-43 way -- from the chain the
# verifier pinned and the claimed height, never
# from a bundle assertion: pinned mainnet at or
# after SegWit activation (481,824), and pinned
# Signet at every height (SegWit rules there from
# genesis). Before activation, unpinned, or on an
# unmodelled chain the dummy stays uninspected, as
# it was when the form was created; an unknown
# dummy (a signature-check result) and a form
# whose counts are unknown -- where which element
# is the dummy is itself undecidable -- stay
# placeholders too. Reproduced before the fix: a
# scriptSig carrying OP_1 as the dummy of a 0-of-0
# OP_CHECKMULTISIG form verified as included at a
# modern pinned-mainnet height and on pinned
# Signet, in blocks whose validation fails on that
# input.
# Round 63: the timelock peeks are no longer wholly
# uncharged where they are enforced. OP_CHECKLOCKTIME-
# VERIFY (BIP 65) and OP_CHECKSEQUENCEVERIFY (BIP 112)
# redefine NOP2 / NOP3, so before activation they are
# no-ops that read nothing; where enforced, each peeks
# at the top element as a script number of at most 5
# bytes and fails execution when the stack is empty,
# the argument is longer than 5 bytes, or its value is
# negative -- all decidable from the known contents
# alone, whatever transaction fields follow. Era is
# read the round-43/62 way, from the verifier-pinned
# chain and claimed height: pinned mainnet at or after
# 388,381 (CLTV) / 419,328 (CSV), pinned Signet at
# every height an anchor can sit at (both heights are
# 1 there). Before activation, unpinned, or on an
# unmodelled chain the peeks stay no-ops; an unknown
# top element stays a placeholder. What the argument
# is then compared against -- the transaction's
# nLockTime and input sequence (CLTV), its version
# and input sequence (CSV) -- is transaction context
# this slice does not read yet. Reproduced before the
# fix: scriptSigs carrying OP_1NEGATE OP_CHECKLOCK-
# TIMEVERIFY, the same under OP_CHECKSEQUENCEVERIFY,
# either opcode on an empty stack, a 6-byte argument
# under either, and OP_1 OP_SHA256 OP_CHECKLOCKTIME-
# VERIFY (a known 32-byte argument) each verified as
# included at a modern pinned-mainnet height.
# Round 64: the peeks' comparisons are read too, against
# transaction fields the bundle itself carries -- the
# anchor's nLockTime and this input's sequence (CLTV,
# BIP 65), its version and this input's sequence (CSV,
# BIPs 68/112) -- so no spent-output context is needed.
# Where CLTV is enforced, a known argument fails when
# its lock type (height below 500,000,000, timestamp at
# or above) differs from nLockTime's, when it exceeds
# nLockTime, or when this input's sequence is final
# (0xffffffff, which switches nLockTime off); the last
# fails whatever the argument is, so it binds an unknown
# top element too. Where CSV is enforced, a known
# argument with the disable flag (1 << 31) set is a NOP
# and checks nothing; without it, the peek fails when
# the transaction version is below 2, when this input's
# sequence carries the disable flag, when the relative
# lock types (the 1 << 22 flag) differ, or when the
# argument masked to type flag plus low 16 bits exceeds
# the sequence masked the same way. An unknown CSV
# argument might carry the disable flag, so it stays a
# placeholder. Era gating is round 63's, unchanged.
# Reproduced before the fix: a CLTV argument of 1
# against nLockTime 0, a timestamp argument against a
# height nLockTime, a zero CLTV argument on a final
# sequence, a zero CSV argument on the builder's
# default disable-flagged sequence, a CSV argument of
# 5 in a version-1 transaction and against sequence 3,
# and both relative-type mismatches each verified as
# included at a modern pinned-mainnet height. What
# still needs the spent output is BIP 68 satisfaction
# itself -- whether the sequence's relative lock has
# actually elapsed since that output confirmed.
# Round 65: a known signature that is not strict DER
# is no longer merely a known false (round 61) or a
# placeholder where BIP 66 is enforced. BIP 66 makes
# the encoding itself a consensus rule: every
# non-empty signature a check actually reaches must
# pass IsValidSignatureEncoding (9..73 bytes, exact
# DER structure, minimal positive r and s), and one
# that fails is a script ERROR -- execution stops
# there, so OP_NOT cannot recover it the way it
# recovers a known false. The empty signature is
# exempt by design (the deliberately-invalid form)
# and stays a known false. Era is read the
# round-43/62 way: pinned mainnet at or after
# 363,725, pinned Signet at every height an anchor
# can sit at; before activation or unpinned, a
# non-strict encoding may still parse under the lax
# parser and stays a placeholder (or round 61's
# known false when too short). In a known-count
# multisig form only the first required signature
# is decidable this way in the plain form: the
# matching loop reaches each later signature only
# if the previous one matched a key, which the
# bundle cannot show, so a non-DER signature in a
# later slot may never be encoding-checked and
# stays a placeholder. Round 74 closes the VERIFY
# form: there a later non-DER slot fails either
# way -- reached, the encoding check refuses it;
# unreached, an earlier signature failed to match
# and the form's false result fails the VERIFY.
# Reproduced before the fix: OP_1 as the signature
# under OP_CHECKSIG recovered by OP_NOT OP_VERIFY,
# a padded-r signature under OP_CHECKSIGVERIFY, and
# the same as the required signature of a 1-of-1
# multisig form each verified as included at a
# modern pinned-mainnet height.
# Round 66: a signature check whose sighash is known
# no longer leaves a placeholder. Legacy SIGHASH_SINGLE
# (flag 0x03, or 0x83 with ANYONECANPAY) on an input
# whose index has no corresponding output signs the
# constant hash 1 -- the original implementation's
# error return, kept as consensus -- instead of a
# digest of the transaction, so neither the spent
# output nor the scriptCode enters the verification.
# The anchor transaction itself carries both numbers
# (this input's index, its output count), so where
# the index reaches the output count a known
# strict-DER SIGHASH_SINGLE signature against a known
# real-point key is decidable exactly: ECDSA against
# z = 1 either verifies (a known true OP_NOT cannot
# revive) or it does not (a known false, rounds
# 58-61's reading). A scriptSig carrying the check
# opcode at all can only be spending a legacy output
# -- a witness spend has an empty scriptSig and a
# P2SH scriptSig is push-only -- so the legacy
# sighash is the one that applies, and every other
# spend type fails the script anyway. In a
# known-count multisig form whose required
# signatures are all such signatures and whose keys
# are all known, the matching loop is decidable the
# same way. A signature with any other flag, a
# non-strict encoding the lax parser might read
# differently, an unknown signature or key, and an
# input with a corresponding output all stay
# placeholders. Reproduced before the fix: a
# three-input, two-output anchor whose third input
# carries a strict-DER r = s = 1 SIGHASH_SINGLE
# signature against the generator key under
# OP_CHECKSIGVERIFY, and the same as the required
# signature of a 1-of-1 multisig form, each verified
# as included with an honest branch, although the
# signature does not verify against hash 1.
_MAX_SCRIPT_NUM_SIZE = 4
_MAX_MULTISIG_KEYS = 20
_UNARY_NUMERIC_OPCODES = {
    0x8B: "OP_1ADD", 0x8C: "OP_1SUB", 0x8F: "OP_NEGATE",
    0x90: "OP_ABS", 0x91: "OP_NOT", 0x92: "OP_0NOTEQUAL",
}
_BINARY_NUMERIC_OPCODES = {
    0x93: "OP_ADD", 0x94: "OP_SUB", 0x9A: "OP_BOOLAND",
    0x9B: "OP_BOOLOR", 0x9C: "OP_NUMEQUAL",
    0x9D: "OP_NUMEQUALVERIFY", 0x9E: "OP_NUMNOTEQUAL",
    0x9F: "OP_LESSTHAN", 0xA0: "OP_GREATERTHAN",
    0xA1: "OP_LESSTHANOREQUAL",
    0xA2: "OP_GREATERTHANOREQUAL", 0xA3: "OP_MIN",
    0xA4: "OP_MAX",
}
_HASH_OPCODES = {
    0xA6: "OP_RIPEMD160", 0xA7: "OP_SHA1", 0xA8: "OP_SHA256",
    0xA9: "OP_HASH160", 0xAA: "OP_HASH256",
}
_OP_VERIFY = 0x69
_OP_EQUAL = 0x87
_OP_EQUALVERIFY = 0x88
_OP_PICK = 0x79
_OP_ROLL = 0x7A
_OP_WITHIN = 0xA5


def _script_num_decode(element: bytes) -> int:
    """Signed-magnitude little-endian script number."""
    if not element:
        return 0
    magnitude = int.from_bytes(
        element[:-1] + bytes([element[-1] & 0x7F]), "little")
    return -magnitude if element[-1] & 0x80 else magnitude


def _script_num_encode(value: int) -> bytes:
    """Minimal signed-magnitude little-endian encoding."""
    if value == 0:
        return b""
    magnitude = abs(value)
    encoded = magnitude.to_bytes(
        (magnitude.bit_length() + 8) // 8, "little")
    if encoded[-1] & 0x80:
        encoded += b"\x00"
    if value < 0:
        encoded = encoded[:-1] + bytes([encoded[-1] | 0x80])
    return encoded


def _cast_to_bool(element: bytes) -> bool:
    """False is any zero representation, negative zero too."""
    return any(element[:-1]) or (
        bool(element) and element[-1] not in (0x00, 0x80))


def _numeric_operand_violation(name: str, opcode: int,
                               element) -> str | None:
    if element is not None and len(element) > _MAX_SCRIPT_NUM_SIZE:
        return (f"carries {name} (0x{opcode:02x}) on a known "
                f"{len(element)}-byte operand, past the "
                f"{_MAX_SCRIPT_NUM_SIZE}-byte script-number "
                "limit, which fails script execution")
    return None


_RIPEMD160_R = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8),
    (3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12),
    (1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2),
    (4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13))
_RIPEMD160_RP = (
    (5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12),
    (6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2),
    (15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13),
    (8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14),
    (12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11))
_RIPEMD160_S = (
    (11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8),
    (7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12),
    (11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5),
    (11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12),
    (9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6))
_RIPEMD160_SP = (
    (8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6),
    (9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11),
    (9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5),
    (15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8),
    (8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11))
_RIPEMD160_K = (0x00000000, 0x5A827999, 0x6ED9EBA1,
                0x8F1BBCDC, 0xA953FD4E)
_RIPEMD160_KP = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3,
                 0x7A6D76E9, 0x00000000)


def _ripemd160(data: bytes) -> bytes:
    """RIPEMD-160 in pure Python (round 57).

    The known-contents tracking runs the hash opcodes on
    known elements; hashlib only offers RIPEMD-160 where
    the platform crypto library still enables it, and the
    verdict must not depend on that. Pinned to the
    published vectors: empty input hashes to
    9c1185a5c5e9fc54612808977ee8f548b2258d31.
    """
    mask = 0xFFFFFFFF

    def f(round_index, x, y, z):
        if round_index == 0:
            return x ^ y ^ z
        if round_index == 1:
            return (x & y) | (~x & z)
        if round_index == 2:
            return (x | ~y) ^ z
        if round_index == 3:
            return (x & z) | (y & ~z)
        return x ^ (y | ~z)

    padded = bytearray(data)
    bit_length = len(data) * 8
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0)
    padded += bit_length.to_bytes(8, "little")
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE,
             0x10325476, 0xC3D2E1F0]
    for offset in range(0, len(padded), 64):
        words = [int.from_bytes(
            padded[offset + 4 * i:offset + 4 * i + 4],
            "little") for i in range(16)]
        a, b, c, d, e = state
        ap, bp, cp, dp, ep = state
        for j in range(5):
            for i in range(16):
                t = (a + f(j, b, c, d)
                     + words[_RIPEMD160_R[j][i]]
                     + _RIPEMD160_K[j]) & mask
                s = _RIPEMD160_S[j][i]
                t = (((t << s) | (t >> (32 - s))) + e) & mask
                a, e, d, c, b = (e, d,
                                 ((c << 10) | (c >> 22)) & mask,
                                 b, t)
                t = (ap + f(4 - j, bp, cp, dp)
                     + words[_RIPEMD160_RP[j][i]]
                     + _RIPEMD160_KP[j]) & mask
                s = _RIPEMD160_SP[j][i]
                t = (((t << s) | (t >> (32 - s))) + ep) & mask
                ap, ep, dp, cp, bp = (
                    ep, dp, ((cp << 10) | (cp >> 22)) & mask,
                    bp, t)
        state = [(state[1] + c + dp) & mask,
                 (state[2] + d + ep) & mask,
                 (state[3] + e + ap) & mask,
                 (state[4] + a + bp) & mask,
                 (state[0] + b + cp) & mask]
    return b"".join(v.to_bytes(4, "little") for v in state)


def _hash_opcode_digest(opcode: int, element: bytes) -> bytes:
    """The digest a hash opcode leaves for a known element."""
    if opcode == 0xA6:  # OP_RIPEMD160
        return _ripemd160(element)
    if opcode == 0xA7:  # OP_SHA1
        return hashlib.sha1(element).digest()
    if opcode == 0xA8:  # OP_SHA256
        return hashlib.sha256(element).digest()
    if opcode == 0xA9:  # OP_HASH160
        return _ripemd160(hashlib.sha256(element).digest())
    # OP_HASH256
    return hashlib.sha256(
        hashlib.sha256(element).digest()).digest()


_SECP256K1_FIELD_PRIME = 2 ** 256 - 2 ** 32 - 977
_SECP256K1_ORDER = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03B"
    "BFD25E8CD0364141", 16)


@functools.lru_cache(maxsize=8192)
def _pubkey_bytes_possible(element: bytes) -> bool:
    """`_pubkey_form_possible` on known bytes, once per key.

    Round 210: the compressed form costs a Legendre
    exponentiation, and the false-result simulation re-reads
    the keys after every multisig, so one presented script
    asked the same key thousands of times -- measured 6,666
    exponentiations, the larger part of a 0.7 s-CPU input a
    transaction can carry hundreds of.  Whether bytes name a
    point is a fact about the bytes, so it is remembered,
    bounded; a key never seen costs what it always did.
    """
    prime = _SECP256K1_FIELD_PRIME
    if len(element) == 33 and element[0] in (0x02, 0x03):
        x = int.from_bytes(element[1:], "big")
        return x < prime and pow(
            (pow(x, 3, prime) + 7) % prime,
            (prime - 1) // 2, prime) == 1
    if len(element) == 65 and element[0] in (0x04, 0x06, 0x07):
        x = int.from_bytes(element[1:33], "big")
        y = int.from_bytes(element[33:], "big")
        if element[0] in (0x06, 0x07) and (
                (y & 1) != (element[0] & 1)):
            return False
        return (x < prime and y < prime
                and (y * y - pow(x, 3, prime) - 7) % prime == 0)
    return False


def _pubkey_form_possible(element) -> bool:
    """Could this element be a public key that verifies?

    Round 58: only the two encodings the interpreter
    accepts can ever verify -- 33 bytes with a 0x02/0x03
    header, or 65 bytes with a 0x04/0x06/0x07 header
    (hybrid included: eras without the strict-encoding
    flag accept it). An unknown element counts as
    possible; a known element of any other shape never
    verifies, and eras that refuse its encoding fail
    the script there instead. Round 59: the encoding
    must also name a point on the curve -- a compressed
    x at or past the field prime, or with x^3 + 7 a
    quadratic non-residue modulo the prime, and an
    uncompressed/hybrid pair with a coordinate at or
    past the prime or y^2 != x^3 + 7, name no point,
    and no signature verifies against one in any era.
    Round 60: a hybrid header (0x06 even y, 0x07 odd
    y) whose parity disagrees with the y written out
    in full is refused by point parsing the same way.
    """
    if element is None:
        return True
    return _pubkey_bytes_possible(element)


def _signature_form_possible(element) -> bool:
    """Could this element be a signature that verifies?

    Round 61: an unknown element counts as possible.
    A known element shorter than 9 bytes cannot: the
    last byte is the sighash flag, and the DER form
    before it needs a sequence tag and length, two
    integer tags and lengths, and at least one
    nonzero byte each for r and s -- 8 bytes -- so a
    shorter element either does not parse under any
    era's parser or names a zero scalar, and ECDSA
    verification requires both scalars in [1, n - 1].
    A strict-DER element (the encoding every era
    parses identically) whose r or s is zero or at
    or past the curve order fails that same range
    check. Anything else stays possible: a
    non-strict encoding may still parse under the
    lax parser or a pre-strict era, and a high s
    verifies in eras without the low-s rule.
    """
    if element is None:
        return True
    if len(element) < 9:
        return False
    # Strict-DER structure; a deviation is not decided
    # here, for the reasons above.
    if element[0] != 0x30 or element[1] != len(element) - 3:
        return True
    len_r = element[3]
    if 5 + len_r >= len(element):
        return True
    len_s = element[5 + len_r]
    if len_r + len_s + 7 != len(element):
        return True
    if element[2] != 0x02 or element[4 + len_r] != 0x02:
        return True
    if len_r == 0 or len_s == 0:
        return True
    r_bytes = element[4:4 + len_r]
    s_bytes = element[6 + len_r:6 + len_r + len_s]
    # Minimal positive encoding: no negative integer,
    # no null byte at the start unless the next byte
    # has its highest bit set.
    for value in (r_bytes, s_bytes):
        if value[0] & 0x80:
            return True
        if (len(value) > 1 and value[0] == 0x00
                and not value[1] & 0x80):
            return True
    r = int.from_bytes(r_bytes, "big")
    s_value = int.from_bytes(s_bytes, "big")
    return (1 <= r < _SECP256K1_ORDER
            and 1 <= s_value < _SECP256K1_ORDER)


def _strict_der_signature(element) -> bool:
    """BIP 66 IsValidSignatureEncoding, exactly.

    Round 65: 9..73 bytes including the sighash flag,
    sequence tag and exact length, two integer tags
    with exact lengths, r and s minimal positive
    (no negative form, no null padding unless the
    next byte has its highest bit set). The scalar
    range is NOT part of the encoding check: a
    strict-DER r = 0 passes here and stays round
    61's known false.
    """
    if not 9 <= len(element) <= 73:
        return False
    if element[0] != 0x30 or element[1] != len(element) - 3:
        return False
    len_r = element[3]
    if 5 + len_r >= len(element):
        return False
    len_s = element[5 + len_r]
    if len_r + len_s + 7 != len(element):
        return False
    if element[2] != 0x02 or element[4 + len_r] != 0x02:
        return False
    if len_r == 0 or len_s == 0:
        return False
    r_bytes = element[4:4 + len_r]
    s_bytes = element[6 + len_r:6 + len_r + len_s]
    for value in (r_bytes, s_bytes):
        if value[0] & 0x80:
            return False
        if (len(value) > 1 and value[0] == 0x00
                and not value[1] & 0x80):
            return False
    return True


_SECP256K1_GENERATOR = (
    int("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d"
        "959f2815b16f81798", 16),
    int("483ada7726a3c4655da4fbfc0e1108a8fd17b448a685541"
        "99c47d08ffb10d4b8", 16))


def _pubkey_point(element):
    """The curve point a known key element names, or None.

    Round 66: None for an unknown element and for every
    form rounds 58-60 already read as never verifying
    (malformed, off-curve, parity-mismatched hybrid);
    the affine point otherwise. A compressed key's y is
    the square root of x^3 + 7 with the header's parity
    (the field prime is 3 mod 4, so the root is one
    exponentiation).
    """
    if element is None or not _pubkey_form_possible(element):
        return None
    prime = _SECP256K1_FIELD_PRIME
    x = int.from_bytes(element[1:33], "big")
    if len(element) == 33:
        y = pow((pow(x, 3, prime) + 7) % prime,
                (prime + 1) // 4, prime)
        if (y & 1) != (element[0] & 1):
            y = prime - y
        return x, y
    return x, int.from_bytes(element[33:], "big")


def _scalar_mul(scalar: int, point):
    """scalar * point on secp256k1, affine or None (infinity).

    Jacobian coordinates with mixed addition, so the
    256-step ladder needs one field inversion, at the
    end, not one per step.
    """
    prime = _SECP256K1_FIELD_PRIME

    def double(acc):
        x, y, z = acc
        if not z or not y:
            return 0, 1, 0
        y_sq = y * y % prime
        s_value = 4 * x * y_sq % prime
        m_value = 3 * x * x % prime
        new_x = (m_value * m_value - 2 * s_value) % prime
        new_y = (m_value * (s_value - new_x)
                 - 8 * y_sq * y_sq) % prime
        return new_x, new_y, 2 * y * z % prime

    def add_affine(acc, other):
        x, y, z = acc
        if not z:
            return other[0], other[1], 1
        z_sq = z * z % prime
        u2 = other[0] * z_sq % prime
        s2 = other[1] * z % prime * z_sq % prime
        h = (u2 - x) % prime
        r_value = (s2 - y) % prime
        if h == 0:
            return double(acc) if r_value == 0 else (0, 1, 0)
        h_sq = h * h % prime
        h_cu = h * h_sq % prime
        new_x = (r_value * r_value - h_cu
                 - 2 * x * h_sq) % prime
        new_y = (r_value * (x * h_sq - new_x)
                 - y * h_cu) % prime
        return new_x, new_y, h * z % prime

    acc = (0, 1, 0)
    for bit in bin(scalar)[2:]:
        acc = double(acc)
        if bit == "1":
            acc = add_affine(acc, point)
    if not acc[2]:
        return None
    z_inv = pow(acc[2], -1, prime)
    z_inv_sq = z_inv * z_inv % prime
    return (acc[0] * z_inv_sq % prime,
            acc[1] * z_inv_sq % prime * z_inv % prime)


def _is_single_bug_signature(signature) -> bool:
    """A known strict-DER SIGHASH_SINGLE signature, scalars in range.

    Round 66: the form whose verification against the
    constant legacy sighash 1 is decidable; the caller
    separately establishes that the input index has no
    corresponding output.
    """
    if signature is None or not _strict_der_signature(signature):
        return False
    if signature[-1] not in (0x03, 0x83):
        return False
    len_r = signature[3]
    r = int.from_bytes(signature[4:4 + len_r], "big")
    len_s = signature[5 + len_r]
    s_value = int.from_bytes(
        signature[6 + len_r:6 + len_r + len_s], "big")
    return (1 <= r < _SECP256K1_ORDER
            and 1 <= s_value < _SECP256K1_ORDER)


def _single_bug_signature_result(signature, public_key):
    """ECDSA result where the sighash is the constant 1.

    Round 66: True / False when decidable -- a known
    strict-DER signature (the encoding every era parses
    identically) whose flag is SIGHASH_SINGLE (0x03 or
    0x83), with r and s in [1, n - 1], against a known
    key naming a real point -- and None otherwise (an
    unknown element, another flag, a non-strict
    encoding, or a key that never verifies, which
    rounds 58-60 already decide). The caller applies
    this only where the input index has no
    corresponding output, the case whose legacy sighash
    is 1 whatever output is spent.
    """
    if public_key is None \
            or not _is_single_bug_signature(signature):
        return None
    len_r = signature[3]
    r = int.from_bytes(signature[4:4 + len_r], "big")
    len_s = signature[5 + len_r]
    s_value = int.from_bytes(
        signature[6 + len_r:6 + len_r + len_s], "big")
    order = _SECP256K1_ORDER
    point = _pubkey_point(public_key)
    if point is None:
        return None
    # z = 1: u1 = s^-1, u2 = r * s^-1 (mod n).
    w = pow(s_value, -1, order)
    summed = _scalar_mul(w, _SECP256K1_GENERATOR)
    other = _scalar_mul(r * w % order, point)
    if summed is None:
        total = other
    elif other is None:
        total = summed
    elif summed[0] == other[0] and (
            summed[1] + other[1]) % _SECP256K1_FIELD_PRIME == 0:
        total = None
    elif summed == other:
        total = _scalar_mul(2, summed)
    else:
        prime = _SECP256K1_FIELD_PRIME
        slope = (other[1] - summed[1]) * pow(
            other[0] - summed[0], -1, prime) % prime
        x = (slope * slope - summed[0] - other[0]) % prime
        total = (x, (slope * (summed[0] - x)
                     - summed[1]) % prime)
    return total is not None and total[0] % order == r


def _checksig_known_false(signature, public_key) -> bool:
    """Rounds 58-61: a check that cannot pass, from the bytes.

    A signature that cannot verify from its own bytes
    (empty, too short, or strict-DER with r or s
    outside [1, n - 1]) never verifies, and neither
    does any signature against a malformed, off-curve
    or parity-mismatched hybrid public key.
    """
    return (not _signature_form_possible(signature)
            or not _pubkey_form_possible(public_key))


# Round 85: an unknown canonical boolean result --
# b"\x01" or b"" , which one undecided -- as left by a
# signature check or an OP_EQUAL whose outcome this
# reading cannot evaluate. Distinct from the None
# placeholder (a digest or other element of unknown
# bytes): a canonical result read as a signature is
# either the non-empty non-DER b"\x01" the BIP 66
# encoding check refuses or the empty signature that
# checks false, and read as a public key neither
# canonical form can verify, so a chained check on
# one is a known false either way.
_CANONICAL_UNKNOWN = object()

# Round 100: an affine depth form is (kind, offset) with
# kind "depth" / "negdepth" at coefficient +-1 and
# "depth<k>" / "negdepth<k>" above that; its value is
# coefficient * unknown base + signed offset, the
# offset's sign matching the coefficient's. Round 101
# capped the coefficient where the encoding stays
# within four bytes for every base. Round 102 drops
# that cap and the offset cap with it: no consumer
# needs the encoding bounded for every base, because
# a form only exists in a surviving execution if
# every numeric opcode that built it ran, and a
# numeric opcode runs only on operands of at most
# four bytes, leaving a result of at most five -- so
# a surviving form is never a 33- or 65-byte key and
# never strict DER (at least nine bytes with its
# sighash byte), a hash of it always runs, and where
# a base would make a building or consuming numeric
# operand pass four bytes, execution has already
# failed at that opcode, which is the failure the
# reading claims. The value, truthiness, comparisons
# and exact encoding sizes are read off the affine
# form itself, at any coefficient and offset.
# Round 103: the offset is signed along the
# coefficient's direction, so a constant opposing
# the coefficient (a depth element minus more than
# its offset, a shift crossing zero) is the same
# form at a negative offset: ("depth", -3) is the
# base minus 3, ("negdepth", -3) is 3 minus the
# base. Every consumer already read the value
# through _affine_form or a one-sided bound the
# signed offset still gives; what changes is
# truthiness (known exactly when the form never
# hits zero over a non-negative base -- 32*base-1
# never does, base-1 does at base 1), OP_ABS
# (unread at a negative offset, where the sign
# crosses), and the consumers that keyed
# non-emptiness, a negative count or index, or a
# minimum/maximum against a canonical result on
# the offset's sign alone.


def _affine_form(element):
    """(coefficient, constant) of an affine depth form."""
    kind, offset = element
    if kind.startswith("negdepth"):
        suffix = kind[len("negdepth"):]
        return (-int(suffix) if suffix else -1), -offset
    suffix = kind[len("depth"):]
    return (int(suffix) if suffix else 1), offset


def _affine_kind(coefficient: int) -> str:
    if coefficient > 0:
        return "depth" if coefficient == 1 \
            else f"depth{coefficient}"
    return "negdepth" if coefficient == -1 \
        else f"negdepth{-coefficient}"


def _affine_never_zero(element) -> bool:
    """An affine form is non-zero for every base >= 0.

    Round 103: coefficient * base + constant hits
    zero exactly when the constant is a multiple of
    the coefficient naming a non-negative base.
    """
    coefficient, constant = _affine_form(element)
    return constant % coefficient != 0 \
        or -constant // coefficient < 0


# Round 104: a digest of an unknown element -- an
# affine depth form, a canonical unknown result, or
# unknown bytes -- has unknown bytes but an exact
# length: 20 bytes for OP_RIPEMD160 / OP_SHA1 /
# OP_HASH160, 32 for OP_SHA256 / OP_HASH256. The
# length alone decides consumers the plain None
# placeholder left unread: OP_SIZE is known, a
# numeric opcode / OP_PICK index / multisig count
# on it fails past the four-byte script-number
# limit, equality against anything of another
# length (a constant, a canonical result, an affine
# form's at-most-five-byte encoding, the other
# digest length) is a known false, and as a public
# key it is neither key form and can never verify.
# Its bytes stay unknown: truthiness is undecided
# (an all-zero digest is false), equality against
# its own length is undecided, and as a signature
# 20 or 32 bytes can be strict DER, so a check on
# it stays a canonical unknown result.
_DIGEST_20 = object()
_DIGEST_32 = object()


def _digest_length(element):
    """Exact length of a digest element, else None."""
    if element is _DIGEST_20:
        return 20
    if element is _DIGEST_32:
        return 32
    return None


# Round 105: OP_ABS of a sign-crossing affine form
# (round 103's unread case: 2*base-1, base-2) is not
# affine -- the absolute value folds at zero -- but
# what survives the opcode is still exact where it
# matters: the operand ran only at four bytes or
# fewer (a wider base fails at OP_ABS itself, the
# failure the reading claims either way), so the
# result is a non-negative script number encoding in
# at most five bytes -- neither key form, never
# strict DER -- and it is zero exactly where the
# form was, so it is known non-zero exactly when
# _affine_never_zero held. Two sentinels carry that:
# known non-zero, or possibly zero. OP_1ADD of one
# is known non-zero again and OP_ABS of one is
# itself; OP_1SUB, OP_NEGATE, binary arithmetic and
# OP_WITHIN on one stay unread. Round 106: arithmetic
# that keeps the result non-negative is the same
# sentinel again -- OP_1SUB of the known-non-zero form
# (at least 0, zero possible), a sum with another
# sentinel, a canonical result or a constant not below
# the sentinel's lower bound, and a difference
# subtracting a canonical result or such a constant
# from it (each operand ran at four bytes or fewer, so
# the result still encodes in at most five); a result
# that can cross below zero, OP_NEGATE and OP_WITHIN
# stay unread. Round 107: OP_NEGATE of a sentinel is
# the mirror sentinel -- non-positive, at most five
# encoding bytes, known non-zero exactly when the
# sentinel was -- and every consumer reads the mirror
# by the same properties with the sign flipped,
# including sign-preserving arithmetic in both
# directions and, where the sign alone decides, a
# known-non-zero mirror as a necessarily negative
# multisig count or OP_ROLL / OP_PICK index;
# arithmetic crossing back above zero stays unread.
# Round 108: OP_WITHIN reads a sentinel in any operand
# position as a variable on one side of zero, independent
# of the base and of any other sentinel. Round 110:
# arithmetic crossing zero was the remaining unread
# sentinel consumer, but a sentinel is only a value
# between two bounds -- the OP_ABS result is at least 0
# or 1 and unbounded above, its negation the mirror --
# and every consumer already reads it through those
# bounds, so the four sentinels become one bounded
# element carrying (lo, hi), either side possibly
# unbounded (None). Shifting, negating, OP_ABS, adding
# or subtracting a constant, a canonical result or
# another bounded element, and OP_MIN / OP_MAX of any
# two bounded-readable operands then stay bounded with
# exact bounds, crossing zero or not; the encoding is
# still at most five bytes in a surviving execution
# (each numeric operand ran at four bytes or fewer, or
# the script failed at that opcode, the failure the
# reading claims either way), so it is still neither
# key form and never strict DER, known non-zero
# exactly when the bounds exclude zero. A bound past
# what a surviving execution can hold only means the
# execution already failed at a building opcode, so
# claims read off the bounds stay sound either way.
class _Bounded:
    """A script number between lo and hi (None: open)."""

    __slots__ = ("lo", "hi")

    def __init__(self, lo, hi):
        self.lo = lo
        self.hi = hi

    def __eq__(self, other):
        return isinstance(other, _Bounded) \
            and (self.lo, self.hi) == (other.lo, other.hi)

    def __hash__(self):
        return hash((self.lo, self.hi))

    def __repr__(self):
        return f"_Bounded({self.lo!r}, {self.hi!r})"


_ABS_NONZERO = _Bounded(1, None)
_ABS_MAYBE_ZERO = _Bounded(0, None)
_NEG_NONZERO = _Bounded(None, -1)
_NEG_MAYBE_ZERO = _Bounded(None, 0)


def _abs_element(element) -> bool:
    """A bounded element known non-negative."""
    return isinstance(element, _Bounded) \
        and element.lo is not None and element.lo >= 0


def _neg_element(element) -> bool:
    """A bounded element known non-positive."""
    return isinstance(element, _Bounded) \
        and element.hi is not None and element.hi <= 0


def _sentinel_element(element) -> bool:
    """A bounded element: at most five encoding bytes."""
    return isinstance(element, _Bounded)


def _sentinel_nonzero(element) -> bool:
    """A bounded element whose bounds exclude zero."""
    return isinstance(element, _Bounded) and (
        (element.lo is not None and element.lo > 0)
        or (element.hi is not None and element.hi < 0))


# Round 116: an element of unknown bytes (None -- picked
# or rolled up from below the simulated stack, or the
# size of one) as a numeric operand was unread, although
# the opcode itself bounds it: past four encoding bytes
# execution fails at that opcode, the failure the
# reading claims either way, and at four bytes or fewer
# its signed-magnitude value lies between -(2**31 - 1)
# and 2**31 - 1. That is a round-110 bounded element,
# and every numeric consumer already reads one, so the
# operand is read as that bounded element and the
# surviving case followed. The bounds only widen the
# values it can hold (a duplicated unknown read as two
# independent bounded elements, OP_SIZE's result read
# at the full script-number range), so claims read off
# them stay sound either way.
_SCRIPT_NUM_MAX = 2 ** 31 - 1


def _unknown_numeric(element):
    """Unknown bytes as the bounded numeric operand."""
    return _Bounded(-_SCRIPT_NUM_MAX, _SCRIPT_NUM_MAX) \
        if element is None else element


def _element_bounds(element):
    """(lo, hi) value bounds, None for an open side.

    Reads a bounded element, a canonical unknown result
    (0 or 1), an affine depth form (one side open) and
    a known constant; anything else is unread (None).
    """
    if isinstance(element, _Bounded):
        return element.lo, element.hi
    if element is _CANONICAL_UNKNOWN:
        return 0, 1
    if isinstance(element, tuple):
        coefficient, constant = _affine_form(element)
        return (constant, None) if coefficient > 0 \
            else (None, constant)
    if isinstance(element, bytes):
        value = _script_num_decode(element)
        return value, value
    return None


def _count_options(element, legal_max: int):
    """Legal multisig counts an unread element can hold.

    Round 111: a count the simulation cannot read
    exactly -- unknown bytes, a bounded element, or an
    affine depth form -- still survives the consumer
    only at a legal value: outside 0..legal_max (or
    past the four-byte script-number limit) execution
    fails at the consumer itself, the failure the
    reading claims either way. So the surviving
    values are enumerable: every legal value for
    unknown bytes, the bounds intersected with the
    legal range for a bounded element, and the legal
    values some non-negative base names for an affine
    form. Returns None for an element read another
    way (known bytes, a canonical unknown result, a
    digest), and an empty list where no legal value
    survives.
    """
    if element is None:
        return list(range(legal_max + 1))
    if isinstance(element, _Bounded):
        lo = 0 if element.lo is None \
            else max(0, element.lo)
        hi = legal_max if element.hi is None \
            else min(legal_max, element.hi)
        return list(range(lo, hi + 1))
    if isinstance(element, tuple):
        coefficient, constant = _affine_form(element)
        return [value
                for value in range(legal_max + 1)
                if (value - constant) % coefficient == 0
                and (value - constant) // coefficient >= 0]
    return None


def _index_options(element, below: int):
    """Surviving OP_PICK / OP_ROLL index readings.

    Round 112: an index the simulation cannot read
    exactly -- unknown bytes, a canonical unknown
    result, a bounded element, or an affine depth
    form -- was unread because it can reach below the
    simulated stack. But the opcode itself decides
    the range: a negative index, an encoding past
    four bytes, or an index past the elements there
    are (at most 998 below the index itself, under
    the 1,000-element combined stack limit) fails
    execution at the opcode, the failure the reading
    claims either way. So the surviving readings are
    enumerable: every value landing in the simulated
    stack (`below` elements under the index), plus
    one representative reading landing below it,
    where the element picked or rolled up is unknown
    bytes. Returns (values, below_possible), or None
    for an element read another way (known bytes, a
    digest).
    """
    cap = _MAX_STACK_SIZE - 2  # largest surviving index
    if element is None:
        return list(range(below)), below <= cap
    if element is _CANONICAL_UNKNOWN:
        return ([value for value in (0, 1)
                 if value < below], 1 >= below)
    if isinstance(element, _Bounded):
        lo = 0 if element.lo is None \
            else max(0, element.lo)
        hi = below - 1 if element.hi is None \
            else min(below - 1, element.hi)
        return (list(range(lo, hi + 1)),
                max(below, lo) <= cap
                and (element.hi is None
                     or element.hi >= below))
    if isinstance(element, tuple):
        coefficient, constant = _affine_form(element)

        def names(value):
            return (value - constant) % coefficient == 0 \
                and (value - constant) // coefficient >= 0

        return ([value for value in range(below)
                 if names(value)],
                any(names(value)
                    for value in range(below, cap + 1)))
    return None


def _unknown_element(element) -> bool:
    """A placeholder element: unknown bytes or canonical."""
    return element is None \
        or element is _CANONICAL_UNKNOWN \
        or _digest_length(element) is not None \
        or _sentinel_element(element)


def _conditional_segment_parity_fails(script: bytes, pos: int):
    """Rounds 125-128: does each parity of a conditional fail?

    `pos` is just after an OP_IF / OP_NOTIF. The segments
    between the conditional's own OP_ELSEs alternate
    between the taken and the not-taken execution (a
    repeated OP_ELSE toggles the level, round 81), so the
    scan records, per segment parity, whether that parity
    necessarily fails at the conditional's own level:
    round 125's executed-failure or undefined opcode, or
    round 126's stack failure on constants the segment
    itself pushes. Each parity carries a local stack of
    known constants (bytes) and unknown elements (None)
    over an unknown base -- the empty local stack is that
    base alone, so resetting to it widens, never narrows,
    the executions read -- and a parity's local stack is
    kept across its repeated-OP_ELSE segments, the stack
    that execution actually keeps. Round 127 carries a
    matching local altstack the same way, so a known
    constant a segment parks with OP_TOALTSTACK is still
    known when OP_FROMALTSTACK returns it, in a later
    segment of the same parity too; an element pulled
    from either unknown base stays unknown. Round 128
    reads the multi-element stack moves (OP_2DUP,
    OP_3DUP, OP_2OVER, OP_2ROT, OP_2SWAP) as the plain
    permutations/copies they are. A nested
    conditional, an unknown operand and an unmodelled
    opcode reset the known suffixes to their bases, so
    a failure only inside a nested conditional, or on
    an element this reading cannot know, claims
    nothing. Returns (scan, fails)
    with scan just past the matching OP_ENDIF, or None
    when the conditional has no matching OP_ENDIF or a
    push inside it is truncated (round 47 judges the
    unbalanced form).
    """
    depth = 1
    scan = pos
    segment = 0
    parity_fails = [False, False]
    locals_ = [[], []]
    alts_ = [[], []]
    while scan < len(script) and depth:
        inner = script[scan]
        scan += 1
        constant = None
        pushed = True
        if inner == 0x00:
            constant = b""
        elif inner == 0x4F:  # OP_1NEGATE
            constant = b"\x81"
        elif 0x51 <= inner <= _OP_16:
            constant = bytes([inner - 0x50])
        elif 0x01 <= inner <= 0x4B:
            if scan + inner > len(script):
                return None
            constant = script[scan:scan + inner]
            scan += inner
        elif inner in (0x4C, 0x4D, 0x4E):
            width = {0x4C: 1, 0x4D: 2, 0x4E: 4}[inner]
            if scan + width > len(script):
                return None
            size = int.from_bytes(
                script[scan:scan + width], "little")
            if scan + width + size > len(script):
                return None
            constant = script[scan + width:
                              scan + width + size]
            scan += width + size
        else:
            pushed = False
        parity = segment % 2
        local = locals_[parity]
        if pushed:
            if depth == 1:
                if len(constant) > _MAX_SCRIPT_ELEMENT_SIZE:
                    parity_fails[parity] = True
                local.append(constant)
            continue
        if inner in (_OP_IF, _OP_NOTIF):
            if depth == 1 and local:
                local.pop()  # the nested test element
            depth += 1
            continue
        if inner == _OP_ENDIF:
            depth -= 1
            if depth == 1:
                # The nested conditional's effect on the
                # stacks is unread: forget to the bases.
                locals_[parity] = []
                alts_[parity] = []
            continue
        if depth > 1:
            continue
        if inner == _OP_ELSE:
            segment += 1
            continue
        if inner in _EXECUTED_FAILURE_OPCODES \
                or inner >= _FIRST_UNDEFINED_OPCODE:
            parity_fails[parity] = True
            continue
        if inner in (0x61, 0xAB, 0xB0, 0xB1, 0xB2, 0xB3,
                     0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9):
            # OP_NOP, OP_CODESEPARATOR, OP_NOP1 /
            # OP_NOP4..OP_NOP10 move nothing; the
            # timelock peeks (round 90) either fail or
            # leave the stack exactly as it was.
            continue

        def pad(count):
            while len(local) < count:
                local.insert(0, None)

        if inner == _OP_VERIFY:
            if local:
                top = local.pop()
                if isinstance(top, bytes) \
                        and not _cast_to_bool(top):
                    parity_fails[parity] = True
        elif inner == _OP_DROP:
            if local:
                local.pop()
        elif inner == 0x6D:  # OP_2DROP
            del local[-2:]
        elif inner == _OP_DUP:
            if local:
                local.append(local[-1])
            else:
                local.extend([None, None])
        elif inner == 0x7C:  # OP_SWAP
            pad(2)
            local[-2], local[-1] = local[-1], local[-2]
        elif inner == 0x78:  # OP_OVER
            pad(2)
            local.append(local[-2])
        elif inner == 0x77:  # OP_NIP
            pad(2)
            del local[-2]
        elif inner == 0x7D:  # OP_TUCK
            pad(2)
            local.insert(-2, local[-1])
        elif inner == 0x7B:  # OP_ROT
            pad(3)
            local[-3], local[-2], local[-1] = \
                local[-2], local[-1], local[-3]
        elif inner in (0x6E, 0x6F, 0x70, 0x71, 0x72):
            # Round 128: the multi-element stack moves
            # are plain permutations/copies of the top
            # elements, so known constants stay known
            # through them (elements pulled from the
            # unknown base stay unknown, via pad).
            if inner == 0x6E:  # OP_2DUP
                pad(2)
                local += local[-2:]
            elif inner == 0x6F:  # OP_3DUP
                pad(3)
                local += local[-3:]
            elif inner == 0x70:  # OP_2OVER
                pad(4)
                local += local[-4:-2]
            elif inner == 0x71:  # OP_2ROT
                pad(6)
                local[-6:] = local[-4:] + local[-6:-4]
            else:  # OP_2SWAP
                pad(4)
                local[-4:] = local[-2:] + local[-4:-2]
        elif inner == _OP_TOALTSTACK:
            # Round 127: park the known top (or an
            # unknown element pulled from the base,
            # underflowing there if the base is empty)
            # on this parity's local altstack.
            alts_[parity].append(
                local.pop() if local else None)
        elif inner == _OP_FROMALTSTACK:
            alt = alts_[parity]
            local.append(alt.pop() if alt else None)
        elif inner == _OP_DEPTH:
            local.append(None)
        elif inner == _OP_IFDUP:
            if local and isinstance(local[-1], bytes):
                if _cast_to_bool(local[-1]):
                    local.append(local[-1])
            else:
                locals_[parity] = [None]
        elif inner == 0x82:  # OP_SIZE
            if local and isinstance(local[-1], bytes):
                local.append(
                    _script_num_encode(len(local[-1])))
            elif local:
                local.append(None)
            else:
                local.extend([None, None])
        elif inner in _UNARY_NUMERIC_OPCODES:
            if local and isinstance(local[-1], bytes):
                if len(local[-1]) > _MAX_SCRIPT_NUM_SIZE:
                    parity_fails[parity] = True
                else:
                    value = _script_num_decode(local[-1])
                    result = {
                        0x8B: value + 1, 0x8C: value - 1,
                        0x8F: -value, 0x90: abs(value),
                        0x91: int(value == 0),
                        0x92: int(value != 0),
                    }[inner]
                    local[-1] = _script_num_encode(result)
            elif local:
                local[-1] = None
            else:
                local.append(None)
        elif inner in _BINARY_NUMERIC_OPCODES \
                or inner in (_OP_EQUAL, _OP_EQUALVERIFY):
            operands = local[-2:]
            if inner in _BINARY_NUMERIC_OPCODES and any(
                    isinstance(operand, bytes)
                    and len(operand) > _MAX_SCRIPT_NUM_SIZE
                    for operand in operands):
                # An oversized known operand fails the
                # opcode, and a missing second operand
                # underflows it: either way this parity
                # fails here.
                parity_fails[parity] = True
                del local[-2:]
                continue
            known = len(operands) == 2 and all(
                isinstance(operand, bytes)
                for operand in operands)
            # A known zero under OP_BOOLAND (a known
            # nonzero under OP_BOOLOR) decides the
            # result whatever the other operand is, on
            # every execution that reaches past it.
            decided = None
            if inner == 0x9A and any(
                    isinstance(operand, bytes)
                    and _script_num_decode(operand) == 0
                    for operand in operands):
                decided = b""
            elif inner == 0x9B and any(
                    isinstance(operand, bytes)
                    and _script_num_decode(operand) != 0
                    for operand in operands):
                decided = b"\x01"
            if decided is not None:
                del local[-2:]
                local.append(decided)
            elif known:
                first, second = operands
                if inner in (_OP_EQUAL, _OP_EQUALVERIFY):
                    equal = first == second
                    if inner == _OP_EQUALVERIFY:
                        if not equal:
                            parity_fails[parity] = True
                        del local[-2:]
                    else:
                        del local[-2:]
                        local.append(
                            b"\x01" if equal else b"")
                else:
                    left = _script_num_decode(first)
                    right = _script_num_decode(second)
                    result = {
                        0x93: left + right,
                        0x94: left - right,
                        0x9A: int(left != 0 and right != 0),
                        0x9B: int(left != 0 or right != 0),
                        0x9C: int(left == right),
                        0x9D: int(left == right),
                        0x9E: int(left != right),
                        0x9F: int(left < right),
                        0xA0: int(left > right),
                        0xA1: int(left <= right),
                        0xA2: int(left >= right),
                        0xA3: min(left, right),
                        0xA4: max(left, right),
                    }[inner]
                    del local[-2:]
                    if inner == 0x9D:  # OP_NUMEQUALVERIFY
                        if not result:
                            parity_fails[parity] = True
                    else:
                        local.append(
                            _script_num_encode(result))
            else:
                del local[-2:]
                if inner not in (_OP_EQUALVERIFY, 0x9D):
                    local.append(None)
        elif inner == _OP_WITHIN:
            operands = local[-3:]
            if any(isinstance(operand, bytes)
                   and len(operand) > _MAX_SCRIPT_NUM_SIZE
                   for operand in operands):
                parity_fails[parity] = True
                del local[-3:]
                continue
            if len(operands) == 3 and all(
                    isinstance(operand, bytes)
                    for operand in operands):
                value, low, high = (
                    _script_num_decode(operand)
                    for operand in operands)
                del local[-3:]
                local.append(
                    b"\x01" if low <= value < high else b"")
            else:
                del local[-3:]
                local.append(None)
        elif inner in _HASH_OPCODES:
            if local and isinstance(local[-1], bytes):
                local[-1] = _hash_opcode_digest(
                    inner, local[-1])
            elif local:
                local[-1] = None
            else:
                local.append(None)
        elif inner in (_OP_CHECKSIG, _OP_CHECKSIGVERIFY):
            operands = local[-2:]
            known_false = len(operands) == 2 and all(
                isinstance(operand, bytes)
                for operand in operands) \
                and _checksig_known_false(*operands)
            del local[-2:]
            if inner == _OP_CHECKSIGVERIFY:
                if known_false:
                    parity_fails[parity] = True
            else:
                local.append(b"" if known_false else None)
        elif inner in (_OP_PICK, _OP_ROLL):
            if local and isinstance(local[-1], bytes):
                if len(local[-1]) > _MAX_SCRIPT_NUM_SIZE:
                    parity_fails[parity] = True
                    locals_[parity] = []
                else:
                    index = _script_num_decode(local[-1])
                    if index < 0 or index >= _MAX_STACK_SIZE - 1:
                        # No execution names an element
                        # there: the stack holds at most
                        # 1,000 before the index pops.
                        parity_fails[parity] = True
                        locals_[parity] = []
                    elif len(local) - 1 > index:
                        locals_[parity] = [
                            local[-2 - index]]
                    else:
                        locals_[parity] = [None]
            else:
                locals_[parity] = [None]
        else:
            # Unmodelled: the surviving stacks are some
            # stacks, which the unknown bases widen.
            locals_[parity] = []
            alts_[parity] = []
        if len(locals_[parity]) > _MAX_STACK_SIZE \
                or len(alts_[parity]) > _MAX_STACK_SIZE:
            parity_fails[parity] = True
    if depth:
        return None
    return scan, parity_fails


def _false_result_fails(script: bytes, pos: int,
                        _state=None, _forks: int = 6) -> bool:
    """Does the code at `pos` necessarily fail on a false top?

    Rounds 75-80: `pos` is the byte just after a plain
    OP_CHECKMULTISIG in a necessarily-executed branch, so
    the following bytes are its next opcodes, necessarily
    executed in the same branch. The result it leaves is
    canonical -- b"\x01" or b"" -- so an adjacent consumer
    is decidable exactly by simulating it on both
    canonical results and reading whether it succeeds --
    at an OP_VERIFY, OP_NUMEQUALVERIFY or
    OP_EQUALVERIFY -- only in the true case. Round 75's
    immediate OP_VERIFY and round 76's truth-preserving
    unary run are the smallest cases; round 77 adds the
    small-constant consumers (OP_0, OP_1NEGATE,
    OP_1..OP_16: OP_1 OP_BOOLAND OP_VERIFY, OP_0
    OP_BOOLOR OP_VERIFY, OP_1 OP_NUMEQUALVERIFY, OP_1
    OP_EQUALVERIFY, ...), which the truthiness-only
    reading could not see; round 78 reads a data-pushed
    constant the same way (a direct push or
    OP_PUSHDATA1/2/4), where the pushed bytes are the
    constant -- so a non-minimal encoding of 1
    (b"\x01\x00") requires truth under OP_NUMEQUALVERIFY
    but matches neither canonical result under
    OP_EQUALVERIFY, and a negative zero (b"\x80") is
    numerically 0 while bytewise distinct from both.
    Round 79 generalises the two cases from a single top
    element to a small known stack (and alt stack)
    seeded with the result alone, so stack moves between
    the form and its consumer simulate exactly too:
    OP_DUP OP_VERIFY, OP_IFDUP OP_VERIFY (the false
    result is not duplicated, so the OP_VERIFY pops it),
    OP_TOALTSTACK OP_FROMALTSTACK OP_VERIFY, OP_DUP
    OP_SWAP OP_VERIFY, OP_0 OP_PICK OP_VERIFY and OP_SIZE
    OP_VERIFY all succeed only in the true case. A
    verifying opcode that succeeds in both cases is
    popped and the simulation continues past it; one
    that succeeds only in the false case, or fails in
    both, claims nothing here. Round 80 adds the two
    remaining exact consumers of a known element:
    OP_WITHIN, whose three operands are all simulated
    (OP_1 OP_2 OP_WITHIN OP_VERIFY reads the result as
    x in [1, 2); OP_0 OP_0 OP_ROT OP_WITHIN OP_VERIFY
    reads it as the exclusive upper bound), and the
    hash opcodes, whose digest of a known element is
    known (OP_SHA256 <sha256(b"\x01")> OP_EQUALVERIFY,
    and likewise OP_RIPEMD160 / OP_SHA1 / OP_HASH160 /
    OP_HASH256; a verifying opcode on a digest that
    succeeds in both cases, e.g. OP_DUP OP_SHA256
    OP_SIZE <32> OP_NUMEQUALVERIFY OP_DROP, is popped
    and the simulation continues to the OP_VERIFY on
    the result). Round 81 follows execution itself: the
    no-op forms (OP_NOP, OP_CODESEPARATOR, OP_NOP1 /
    OP_NOP4..OP_NOP10) leave both simulated stacks
    untouched, so OP_NOP OP_VERIFY requires truth
    exactly as the bare OP_VERIFY does, and a
    conditional opened on a simulated element is
    tracked per case -- OP_IF OP_1 OP_ELSE OP_RETURN
    OP_ENDIF OP_VERIFY and OP_NOTIF OP_RETURN OP_ENDIF
    OP_1 OP_VERIFY succeed only in the true case,
    because the executed-failure opcode (OP_RETURN and
    the reserved forms, round 48) executes only in the
    false case; a repeated OP_ELSE toggles its level
    as the interpreter does, a conditional inside a
    branch dead in both cases is still tracked for
    nesting while its body changes nothing, and a
    verifying opcode inside a branch counts only for
    the case that executes it. Round 82 reads OP_DEPTH:
    the depth below the simulated stack is unknown, but
    it is the same base in both cases, so the pushed
    depth is that base plus the simulated offset at the
    push -- discarding it (OP_DEPTH OP_DROP OP_VERIFY),
    verifying it where the offset makes it necessarily
    positive (OP_DEPTH OP_VERIFY OP_VERIFY), testing it
    in a conditional, or comparing it with a depth at
    the same offset (OP_DEPTH OP_DUP OP_EQUALVERIFY
    OP_VERIFY) leaves the result exactly where the bare
    OP_VERIFY reads it, while comparing it with a
    constant, reading it numerically, hashing or sizing
    it, or verifying a depth taken at offset zero --
    whose value the unknown base decides -- claims
    nothing. Round 83 drops the stronger-than-needed
    half of the reading: rounds 75-82 claimed a
    consumer only when it succeeded in the true case
    and failed in the false case, but the either-way
    argument never needed the true case to succeed --
    a later non-DER slot is either reached, and the
    encoding check refuses it, or unreached because an
    earlier signature failed to match, leaving the
    false result for the following code. So this
    simulation now claims exactly when the false case
    necessarily fails at a followed opcode, whether or
    not the true case fails there too (OP_0 OP_BOOLAND
    OP_VERIFY, OP_2 OP_NUMEQUALVERIFY, a non-minimal 1
    under OP_EQUALVERIFY, OP_WITHIN over [2, 3), a
    conditional returning in both branches), and a
    true case that fails first (OP_NOT OP_VERIFY) is
    simply dead while the false case is followed on
    (OP_NOT OP_VERIFY OP_0 OP_VERIFY). A known numeric
    operand past the 4-byte script-number limit, a
    known negative OP_PICK / OP_ROLL index, and a
    simulated stack alone past the size limit fail
    the executing case the same way. Round 84 follows
    a signature-checking consumer: OP_CHECKSIG /
    OP_CHECKSIGVERIFY whose operands are simulated --
    the result itself as the signature (b"\x01" is a
    non-empty non-DER signature the encoding check
    refuses, b"" is the empty signature that checks
    false, so <key> OP_CHECKSIG OP_VERIFY and
    <key> OP_CHECKSIGVERIFY fail in the false case),
    the result as the public key (neither canonical
    result is a key that can verify, so <sig> OP_SWAP
    OP_CHECKSIG OP_VERIFY fails in both), or a check
    on pushed constants above the result, whose
    outcome is a known false (empty or impossible
    signature, malformed key) or an unknown
    placeholder. A verifying opcode on a placeholder
    (OP_VERIFY, OP_EQUALVERIFY, OP_NUMEQUALVERIFY,
    OP_CHECKSIGVERIFY itself) may fail or may pass;
    either way a later opcode that necessarily fails
    the false case still claims, because the false
    case fails at the placeholder verifier or at the
    later opcode -- so <sig> <key> OP_CHECKSIGVERIFY
    OP_VERIFY and <sig> <key> OP_CHECKSIG OP_DROP
    OP_VERIFY read the result exactly as the bare
    OP_VERIFY does. Round 85 keeps the placeholder's
    shape: a check's (or an OP_EQUAL's) unknown result
    is canonical -- b"\x01" or b"" -- not unknown
    bytes, so a chained check reading it is decidable
    the same way the bare result is: as a signature it
    is either the non-empty non-DER b"\x01" the
    encoding check refuses or the empty signature that
    checks false, and as a public key neither canonical
    form can verify, so <sig> <key> OP_CHECKSIG <key>
    OP_CHECKSIGVERIFY and <sig> <key> OP_CHECKSIG
    <sig> OP_SWAP OP_CHECKSIG OP_VERIFY fail in the
    false case either way. A digest of that result is
    unknown bytes again, and a conditional or unary
    opcode on it still claims nothing. Round 86 follows a
    multisig consumer the same way: a second
    OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY whose counts
    are simulated constants pops exactly its dummy,
    signatures, counts and keys, so the result itself as a
    required signature (b"\x01" refused by the encoding
    check, b"" unable to match), as a key (neither canonical
    form can verify), or as the key count (the false result
    is a count of 0 under a signature count of 1, which
    fails execution), a canonical unknown result in a
    signature slot, a 0-of-0 consumer verified before the
    result, and an undecidable consumer above the result
    verified or dropped before it all fail in the false
    case either way; a consumer whose counts are unknown
    bytes and a digest of the result in a slot
    claim nothing (a canonical-unknown count is round
    91, a depth element in a slot round 92). Round 87
    reads a canonical unknown
    result numerically: its value is 0 or 1, so a numeric
    consumer is decidable over that pair -- OP_2
    OP_NUMEQUALVERIFY and OP_2 OP_EQUALVERIFY on one fail
    either way, OP_0 OP_BOOLAND OP_VERIFY leaves a known
    false, OP_1 OP_BOOLOR leaves a known true, OP_WITHIN
    over [2, 3) leaves a known false, and OP_NOT,
    OP_0NOTEQUAL, OP_ABS and OP_SIZE of one are canonical
    unknown again (the size is 0 or 1, pushed as b"" or
    b"\\x01"), while a result set leaving {0, 1} (OP_1ADD,
    OP_NEGATE, OP_ADD of two) and a digest of one still
    claim nothing. Round 88 forks a conditional testing
    an element of undecided truthiness -- a canonical
    unknown result, unknown bytes (a digest of one), or
    a depth element at offset 0 -- over every assignment
    of the undecided cases: OP_IF OP_RETURN OP_ELSE
    OP_RETURN OP_ENDIF on one, a returning taken branch
    falling through to OP_VERIFY on the false result,
    and nested unknown conditionals whose every leaf
    returns all fail the false case either way, while a
    branch the false case may survive still claims
    nothing; the fork budget (six undecided cases) caps
    the exploration, and past it the reading claims
    nothing. Round 89 forks OP_IFDUP on an element of
    undecided truthiness the same way: a canonical
    unknown result duplicated is b"\x01" over b"\x01"
    and unduplicated is b"", unknown bytes duplicated
    stay unknown bytes (unduplicated, their falsy bytes
    stay unread), and a depth element at offset 0 is
    either an unknown positive value duplicated or the
    zero b"" unduplicated -- so OP_IFDUP OP_VERIFY
    OP_VERIFY OP_VERIFY on a canonical unknown result,
    OP_IFDUP OP_VERIFY OP_0 OP_VERIFY on its digest,
    and nested OP_IFDUP forms, fail the
    false case either way, while a fork the false case
    may survive still claims nothing. Round 90 follows
    a timelock consumer the same way: OP_CHECKLOCKTIME-
    VERIFY / OP_CHECKSEQUENCEVERIFY only peek at the
    top element, so enforced each either fails the
    script outright or leaves the stack exactly as it
    was, and unenforced each is a NOP that also leaves
    it -- OP_CHECKLOCKTIMEVERIFY OP_VERIFY on the
    result, a known negative argument peeked and
    dropped before OP_VERIFY, and a canonical unknown
    or depth element peeked before the false result is
    verified all fail the false case either way,
    whatever the transaction's locktime, sequence or
    version, while a peek the false case may survive
    (the result dropped after it, then a known true
    verified) still claims nothing. Round 91 forks a
    multisig consumer whose count is a canonical
    unknown result: the count is 0 or 1 and that is
    the only unknown, so the simulation forks over
    every assignment of the undecided cases, under
    the round-88 budget, resolving the key count
    first and then the signature count its layout
    locates -- a canonical key count under a
    signature count of 1 either fails execution (a
    count of 0) or leaves an unknown result the
    following verifiers refuse in the false case, a
    canonical signature count under one key either
    needs no signature or one, and both counts
    canonical fork in turn, while a fork the false
    case may survive (one verifier where two are
    needed, a negated consumer result) still claims
    nothing; a count of unknown bytes or a depth
    element still claims nothing. Round 92 reads a
    depth element in a signature or key slot: the
    combined stack limit (1,000) bounds its value, so
    its script-number encoding is at most two bytes
    whatever the unknown base -- as a key it is
    neither the 33- nor the 65-byte form and can
    never verify, and as a signature it is empty
    (offset 0 with an empty base) or a non-empty
    non-DER element the encoding check refuses,
    exactly the canonical unknown result's two
    readings, with a depth at offset >= 1 known
    non-empty. Round 93 reads a depth element as a
    multisig count where its offset alone decides:
    the value is the unknown base (never negative)
    plus the offset, so a key count at offset >= 21
    is necessarily past the 20-key limit and a
    signature count at an offset past the known key
    count necessarily exceeds it -- either fails
    execution whatever the base, while a count
    whose offset leaves a legal value for some base
    (key count at offset <= 20, signature count at
    offset <= keys) still claims nothing. Round 94
    reads a unary numeric consumer of a depth
    element: OP_1ADD / OP_1SUB shift the offset
    (OP_1SUB only at offset >= 1, OP_1ADD only while
    the offset stays <= 1000, keeping the two-byte
    encoding round 92 relies on), OP_ABS is the
    element itself, and OP_NOT / OP_0NOTEQUAL are
    known at offset >= 1 and canonical unknown at
    offset 0, while OP_NEGATE still claims nothing.
    Round 95 reads a binary numeric consumer of a
    depth element where the offset decides: adding
    a constant to it or subtracting one from it
    shifts the offset (only while the result stays
    a depth form at offset 0..1000), subtracting
    one depth element from another cancels the
    shared unknown base and leaves the known offset
    difference, a comparison against a constant or
    a canonical unknown result is known where the
    offset puts the depth element past it and
    canonical unknown otherwise (OP_NUMEQUALVERIFY
    fails outright where equality is impossible),
    OP_BOOLAND / OP_BOOLOR follow the operands'
    truthiness (known at offset >= 1, undecided at
    offset 0, correlated between two depth
    elements), and OP_MIN / OP_MAX keep the depth
    element or the constant where the offset
    decides, while OP_ADD of two depth elements, a
    constant minus a depth element, and arithmetic
    against a canonical unknown result still claim
    nothing. Round 96 reads OP_WITHIN with a depth
    element among its operands: each operand is
    affine in the shared unknown base (depth is base
    plus offset, a constant or canonical unknown
    result is constant, the canonical read over 0
    and 1), so min <= x < max is known where no
    non-negative base satisfies it or its negation
    and canonical unknown where some base satisfies
    each -- correlated depth bounds decide -- while
    an operand of unknown bytes still claims
    nothing and an oversized known operand fails
    its case whatever the others are. Round 97
    reads the hash and OP_SIZE consumers of a
    depth element: its encoding is at most two
    bytes (round 92), so a hash opcode on it
    always runs and leaves unknown bytes, a
    placeholder exactly as a canonical unknown
    result's digest is (round 85) -- dropped, or
    verified on assumed passing, before a later
    opcode that necessarily fails the false case
    -- and OP_SIZE of it is forked over the sizes
    its minimal encoding can have (0, 1 or 2 at
    offset 0 as the base decides, 1 or 2 at offset
    1..127, known 2 at offset >= 128, the value
    bounded by the 1,000-element stack limit),
    under the round-88 budget, claiming only when
    every fork necessarily fails the false case;
    OP_SIZE of unknown bytes pushes unknown
    bytes the same way, while OP_NEGATE of a
    depth element still claims nothing. Round 98
    reads that negation: OP_NEGATE of a depth
    element is ("negdepth", offset), the negated
    unknown base minus the offset, and every
    consumer of a depth element reads the negated
    form by the same affine arithmetic -- unary
    shifts and OP_ABS / OP_NOT / OP_0NOTEQUAL,
    comparisons and OP_WITHIN over affine
    operands in the shared base, OP_ADD / OP_SUB
    cancelling the base where the coefficients
    cancel (a depth plus its negation is the
    known offset difference, a constant minus a
    depth element is a negated depth form),
    OP_MIN / OP_MAX keeping the operand the sign
    decides, hash and OP_SIZE by the same
    two-byte magnitude, a signature or key slot
    as in round 92, and a necessarily negative
    multisig count or OP_PICK / OP_ROLL index
    failing execution outright -- while adding
    two depth elements or two negated ones
    (twice the base), arithmetic against a
    canonical unknown result, and a negated
    element at offset 0 verified, counted or
    used as an index (zero or negative, as the
    base decides) still claim nothing. Round 99
    reads twice the base: OP_ADD of two depth
    elements (or OP_SUB of a depth element minus
    a negated one) is ("depth2", offset), twice
    the unknown base plus the offset, and the
    negated sum is ("negdepth2", offset), and
    every consumer reads the doubled form by the
    same affine arithmetic -- coefficient +-2 in
    comparisons, OP_WITHIN and bytewise equality
    (a doubled form equals a single one only at
    the one base the offsets name, if any),
    OP_ADD / OP_SUB keeping a surviving
    coefficient of +-2, +-1 or 0, OP_MIN / OP_MAX
    keeping the operand one side always bounds,
    unary shifts and OP_ABS / OP_NOT /
    OP_0NOTEQUAL, hash and OP_SIZE by the same
    two-byte magnitude (twice a base of at most
    1,000, plus an offset of at most 1,000), a
    signature or key slot as in round 92, and a
    necessarily negative or over-limit multisig
    count or OP_PICK / OP_ROLL index failing
    execution outright -- while a coefficient of
    +-3 or more (a doubled form plus a single
    one of the same sign), arithmetic against a
    canonical unknown result, and a doubled form
    at offset 0 verified, counted or used as an
    index (zero or of its sign, as the base
    decides) still claim nothing. Round 100
    reads every coefficient the two-byte encoding
    admits: repeated OP_ADD / OP_SUB of affine
    forms keeps a surviving coefficient of
    magnitude up to 31 (31 * 1,000 for the base
    plus a 1,000 offset is 32,000, still two
    bytes; 32 could pass the two-byte range), as
    ("depth<k>", offset) or its negation, and
    every consumer above reads it by the same
    affine arithmetic -- unary flips, shifts and
    OP_ABS preserving the coefficient, comparisons,
    OP_WITHIN and bytewise equality over the
    coefficient, OP_MIN / OP_MAX, hash and OP_SIZE
    by the same two-byte magnitude (the size
    forks by offset are unchanged: at offset 0
    the size is 0, 1 or 2 as the base decides, at
    offset 1..127 it is 1 or 2, at offset >= 128
    known 2), a signature or key slot, and a
    necessarily negative or over-limit multisig
    count or OP_PICK / OP_ROLL index -- while a
    coefficient of magnitude 32 or more,
    arithmetic against a canonical unknown
    result, and an affine form at offset 0
    verified, counted or used as an index still
    claim nothing. Round 101 reads every
    coefficient the four-byte script-number limit
    admits, magnitude up to 2,147,482 (that times a
    base of at most 1,000 plus a 1,000 offset is
    2,147,483,000, inside the four-byte range every
    numeric consumer imposes; one more could pass
    it): the affine arithmetic and every consumer
    above are coefficient-agnostic, at most four
    bytes is still neither key form and never
    strict DER, and OP_SIZE forks over the exact
    encoding sizes the coefficient, offset and a
    base of 0..1,000 admit (a coefficient of 64 at
    offset 1 sizes 1, 2 or 3 as the base decides, a
    coefficient past 32,767 at offset 1 sizes 2, 3
    or 4 -- never 1, which the step jumps over).
    A coefficient past the cap, arithmetic against
    a canonical unknown result, and an affine form
    at offset 0 verified, counted or used as an
    index still claim nothing. Round 102 drops the
    cap and the 1,000 offset cap: a form exists in a
    surviving execution only if every numeric opcode
    that built it ran on operands of at most four
    bytes, leaving at most five, so it is still
    neither key form and never strict DER and a hash
    of it always runs, while a base that would pass
    four bytes at a building or consuming numeric
    opcode fails execution there -- the failure this
    reading claims either way. Every consumer above
    therefore reads any coefficient and offset by
    value, truthiness and exact encoding size
    (OP_SIZE's fork now sizes past four bytes too),
    Round 103 reads a constant opposing the
    coefficient's sign too, as the same form at a
    negative offset (see the affine-form note
    above): truthiness is known exactly when the
    form never hits zero over a non-negative base,
    and only OP_ABS of a sign-crossing form,
    arithmetic against a canonical unknown result,
    and an affine form that can be zero verified,
    counted or used as an index still claim
    nothing. Round 109 reads a conditional opened
    before the form: the form sits in a branch that
    necessarily executed, so an OP_ELSE closing that
    conditional necessarily does not execute its
    branch -- the flipped outer level is recorded as
    a dead level until its OP_ENDIF pops it or a
    repeated OP_ELSE flips it back, nested
    conditionals and data pushes in the dead branch
    stepped over as the interpreter steps over them
    -- and an OP_ENDIF closing it necessarily resumes
    execution, however many outer levels close or
    flip in turn, so a consumer after the outer
    OP_ENDIF (or after the outer OP_ELSE branch) is
    read exactly as one in the same branch. Round 110
    reads arithmetic crossing zero on a sentinel: the
    four sentinels are one bounded element carrying
    (lo, hi), either side possibly open, so shifting,
    negating, OP_ABS, adding or subtracting a
    constant, a canonical result, an affine form or
    another bounded element, and OP_MIN / OP_MAX stay
    bounded with exact bounds, crossing zero or not,
    and comparisons, OP_WITHIN carrying both bounds,
    disjoint-range equality, and a count or index
    whose bounds lie wholly outside the legal values
    read it. Round 111 forks a multisig count whose
    bounds cross the legal values -- and likewise an
    affine or unknown-bytes count, the honest limit
    since rounds 86/93/110: the consumer survives
    only at a legal count (0..20 keys, 0..keys
    signatures; anything else, or an encoding past
    four bytes, fails at the consumer itself), so
    the simulation forks the false case over every
    legal value the element can hold, resolving the
    key count first and then the signature count its
    layout locates, under the round-88 budget charged
    in bits. Only the false case forks: round 83's
    claim never needed the true case, so the true
    case is left dead in each fork, and a consumer
    unread only in the true case no longer blocks a
    false case that fails; the round-88 conditional
    fork likewise forks only the false case, which
    is what leaves budget for a 21-value count under
    an unknown conditional. Round 112 forks an
    OP_PICK / OP_ROLL index the same way -- bounded,
    affine, canonical unknown or unknown bytes, the
    honest limit since rounds 83/98/110: the opcode
    survives only at an index naming an element
    there is (anything negative, past four encoding
    bytes, or past the 998 elements that can lie
    below it under the stack limit fails at the
    opcode itself), so the false case forks over
    every value landing in the simulated stack plus
    one representative reading landing below it,
    where the element picked or rolled up is unknown
    bytes; a roll landing below moves one element
    out of the unknown base, so affine forms already
    on either stack are rewritten against the base
    one smaller. An index unread only in the true
    case, or a known index reaching below only
    there, leaves the true case dead. Round 114
    applies round 111's false-case-only fork to the
    three fork sites that still forked both cases --
    OP_IFDUP (round 89), OP_SIZE of an affine or
    bounded element (rounds 97/105) and a canonical
    multisig count (round 91): each charged the
    round-88 budget once per undecided case and
    multiplied the assignments by the true case's
    readings, so a fourth such fork in a row was
    unread purely for budget the claim never needed
    to spend, although the false case's readings
    alone decide it. Each now forks only the false
    case at a charge of one, and an element undecided
    only in the true case leaves it dead while the
    false case is followed deterministically. Round 115
    reads arithmetic whose result leaves {0, 1}: a
    canonical unknown result shifted or negated
    (OP_1ADD, OP_1SUB, OP_NEGATE), two canonical
    results or a canonical result and a constant
    added or subtracted past {0, 1}, an affine form
    added to or subtracted from a canonical unknown
    result, and an OP_MIN / OP_MAX the offset does
    not decide were all unread, although every such
    result is a value between exact bounds -- the
    round-110 bounded element, whose consumers
    (comparisons, OP_WITHIN, equality by disjoint
    ranges, a count or index fork over its bounds,
    a signature or key slot at most five encoding
    bytes) already read it. Each now leaves that
    bounded element: finite bounds where both
    operands are finite, one side open where an
    affine form is, the bounds only ever widening
    the values the result can hold. Round 116 reads an
    element of unknown bytes as a numeric operand: a
    unary, binary or OP_WITHIN operand picked or rolled
    up from below the simulated stack (or the size of
    one) was unread, although the opcode bounds it --
    past four encoding bytes execution fails there, the
    failure the reading claims either way, and at four
    bytes or fewer its value lies between -(2**31 - 1)
    and 2**31 - 1, the round-110 bounded element every
    numeric consumer already reads. Each such operand is
    now read as that bounded element, the bounds only
    widening the values it can hold. Round 117 reads
    a verifier or equality on an affine form: an
    OP_VERIFY where the form can be zero and an
    OP_EQUAL / OP_EQUALVERIFY against a constant some
    base makes equal were unread, although each is
    the round-84 undecided verifier -- it either
    fails there, the failure the reading claims, or
    passes and the following code is followed, with
    OP_EQUAL leaving a canonical unknown result. A
    constant no base makes byte-equal (a non-minimal
    encoding, or a value the form's equation never
    names) is a known false equality instead.
    Round 118 reads a consumer
    reaching below the simulated stack: the elements
    below the form (and below the simulated alt
    stack) are unknown bytes, so an opcode needing
    more elements than the simulation holds either
    underflows there -- the failure the reading
    claims either way -- or runs on those unknown
    bytes, materialized as placeholders at the bottom
    of the simulated stack. Materializing k of them
    shrinks the unknown base by k, so every affine
    form already on either stack is rewritten against
    the smaller base (its offset grows by the
    coefficient's magnitude times k, as round 112's
    roll landing below already rewrote it), and a
    later OP_DEPTH names the same value it would have
    named without the materialization. A known
    OP_PICK / OP_ROLL index reaching below
    materializes the elements it names, and an index
    past the 998 elements that can lie below it under
    the stack limit fails at the opcode itself. A
    multisig consumer whose counts are simulated
    materializes the dummy, signature and key slots
    below the same way; a count itself below the
    simulated stack stays unread, as does a truncated
    push. Round 119 reads that count: a signature
    count below the simulated stack, under a known
    key count, materializes like the slots (the
    layout locates it exactly) and forks over its
    legal values as round 111 already forks a
    simulated unknown count, while a key count below
    -- the simulated main stack empty at the
    consumer -- is read by abstraction instead of
    forking both counts (231 layouts, past the fork
    budget): the consumer either fails there, the
    failure the reading claims either way, or pops
    its 3..43 elements from below the simulation and
    leaves a canonical unknown result (the plain
    form; a known true at zero signatures is one
    canonical value) or nothing (the VERIFY form,
    followed on assumed passing), so the simulated
    main stack restarts from that result over the
    shrunk unknown base. An affine form on the alt
    stack names the old base, shrunk by the at
    least three elements a surviving consumer
    popped, so it widens to the bounded element
    that shrink leaves (one side open), losing its
    correlation with a later OP_DEPTH but no value
    it can hold. Round 120 extends that abstraction
    to a key count simulated as unknown bytes, a
    bounded element or an affine form with its
    layout below: forking both counts there spent
    five budget bits on the keys and up to five
    more on the signature count, past the budget
    at large key counts, although the consumer
    either fails there or pops its keys +
    signatures + 3 elements and leaves the same
    canonical unknown result (or nothing, VERIFY
    form) over the shrunk base, the simulated
    elements it may or may not have popped
    forgotten into that base. The abstraction runs
    only where the two forks together would pass
    the budget; where they fit they keep their
    narrower reading, and an alt affine form
    widens by the at-least shrink the smallest
    legal key count leaves. Round 121 extends the
    abstraction to the remaining count forks that
    pass the remaining budget on their own: a
    signature count below the simulated stack (or
    simulated as unknown bytes, a bounded element
    or an affine form) under a known large key
    count spends up to five bits, so earlier forks
    leaving fewer claimed nothing, and a canonical
    count with no budget left claimed nothing,
    although the same abstraction reads either
    consumer without forking -- a surviving
    consumer pops at least the smallest legal
    count's layout (keys + 3, or keys + signatures
    + 3 at the smallest legal signature count),
    and the restart over the shrunk base, alt
    affine forms widened by that at-least shrink,
    is unchanged. Where a fork fits the remaining
    budget it still runs, keeping its narrower
    reading. Round 122 extends the restart to the
    remaining non-conditional fork sites past the
    budget -- OP_IFDUP on an element of undecided
    truthiness, OP_SIZE of an affine or bounded
    element, and an OP_PICK / OP_ROLL index fork:
    each either fails there (an underflow the
    materialized elements stand for, an illegal
    index), the failure the reading claims either
    way, or leaves a top element the restart keeps
    -- the OP_IFDUP element itself, an affine form
    widened to its bounded value bounds; the
    non-negative OP_SIZE result as a bounded
    element; the picked or rolled element as
    unknown bytes -- over the simulated stack
    forgotten into the unknown base, an alt affine
    form widening to the bounded element a
    non-negative base leaves. Round 123 reads the
    last fork site past the budget, an undecided
    conditional: neither branch can be followed
    for the other, but a branch's only effects
    are on the two stacks, so the conditional
    either fails inside a branch -- the failure
    the reading claims either way -- or reaches
    its matching OP_ENDIF with some main and alt
    stacks, and forgetting both simulated stacks
    into their unknown bases (materialized
    elements unknown bytes, the depth base an
    unknown non-negative) widens every execution
    that reaches the code after it; that code is
    then followed as usual. A conditional with
    no matching OP_ENDIF, or a truncated push
    inside it, still claims nothing here.
    Round 124 reads an undefined opcode (0xBA and
    up, round 52) the same way round 81 reads the
    executed-failure forms: rounds 52/55 judge one
    only where execution is known from the bytes
    alone, so one inside a branch only the false
    result opens -- OP_NOTIF 0xBA OP_ENDIF,
    OP_IF OP_1 OP_ELSE 0xBB OP_ENDIF -- fell
    through this simulation unread, although
    executed it is a bad opcode in a scriptSig or
    a nested witnessScript (neither is a
    tapscript, so the OP_CHECKSIGADD / OP_SUCCESS
    readings never apply) and fails the false
    case either way. One in a branch only the
    true case opens, or dead in both, still
    claims nothing; the disabled and
    OP_VERIF / OP_VERNOTIF forms need no reading
    here, round 46 already refuses them by mere
    presence on both paths. Round 125 reads the
    branches round 123's abstraction steps over:
    forgetting the stacks widens every execution
    that reaches the matching OP_ENDIF, but when
    no execution reaches it the widening claims
    nothing it should -- an undecided conditional
    past the budget whose taken segments and
    not-taken segments (a repeated OP_ELSE
    toggles the level, round 81) each carry an
    executed-failure or undefined opcode at the
    conditional's own level fails whichever way
    the tested element falls, because every
    opcode before it in its segment either fails
    first or lets execution reach it, and no
    opcode skips the next. The abstraction scan
    now records that per segment parity and
    claims when both parities fail; a failure
    opcode only inside a nested conditional, a
    pushed failure byte, a surviving segment, or
    no OP_ELSE at all still claims nothing there.
    Round 126 reads a segment that necessarily
    fails for a stack reason, round 125's stated
    honest limit: the abstraction scan now also
    follows, per segment parity, the known
    constants a segment itself pushes (carried
    across that parity's repeated-OP_ELSE
    segments, the stack the execution actually
    keeps) over an unknown base, so a verifying
    opcode on a known false (OP_0 OP_VERIFY,
    OP_1 OP_2 OP_NUMEQUALVERIFY), a known
    negative or impossible OP_PICK / OP_ROLL
    index, an oversized known numeric operand,
    and a known-false OP_CHECKSIGVERIFY fail
    their parity exactly as an executed-failure
    opcode does. Anything the local reading does
    not model -- a nested conditional's effect,
    an unknown operand, an unmodelled opcode --
    resets that parity's known suffix to the
    unknown base, a widening, so a failure only
    inside a nested conditional or on an unknown
    element still claims nothing there.
    """
    # The two canonical results, true case first, each
    # seeding a simulated main stack; alt stacks start
    # empty in the simulation. Round 118: a consumer
    # reaching below either simulated stack materializes
    # the unknown elements there (see the docstring).
    # Round 81: each case also
    # carries its own conditional stack, as the
    # interpreter's vfExec; a case executes exactly when
    # every level on it is true. Round 83: each case is
    # also alive or dead -- the true case may fail at a
    # followed opcode while the false case runs on, and
    # only the false case's necessary failure claims.
    if _state is None:
        stacks = [[b"\x01"], [b""]]
        alts: list = [[], []]
        conds: list = [[], []]
        alive = [True, True]
    else:
        # Round 88: a forked simulation (below) resumes
        # from the cloned state at the fork point.
        stacks, alts, conds, alive = _state

    def _materialize(i, main_needed=0, alt_needed=0):
        # Round 118: bring unknown elements from below
        # the simulated stacks into the simulation.
        # Either they are not there and the opcode that
        # needed them underflows -- the failure the
        # reading claims either way -- or they are
        # unknown bytes, and following the opcode on
        # placeholders only widens the executions read.
        # Materializing main-stack elements shrinks the
        # unknown base the affine forms name, so each
        # form's offset grows by its coefficient's
        # magnitude per element (round 112's rewrite).
        missing = main_needed - len(stacks[i])
        if missing > 0:
            for pile in (stacks[i], alts[i]):
                for j, element in enumerate(pile):
                    if isinstance(element, tuple):
                        coefficient, _ = _affine_form(
                            element)
                        pile[j] = (
                            element[0],
                            element[1]
                            + abs(coefficient) * missing)
            stacks[i][:0] = [None] * missing
        missing_alt = alt_needed - len(alts[i])
        if missing_alt > 0:
            alts[i][:0] = [None] * missing_alt

    def _abstract_consumer(min_needed, verify_form):
        # Rounds 119-121: a multisig consumer in the
        # false case either fails there -- underflow,
        # an illegal count, a refused slot, a false
        # VERIFY result -- the failure the reading
        # claims either way, or pops at least
        # `min_needed` elements and leaves a canonical
        # unknown result (plain form; a known true at
        # zero signatures is one canonical value) or
        # nothing (VERIFY form, followed on assumed
        # passing). So the simulated main stack
        # restarts from that over the shrunk unknown
        # base, the simulated elements it may or may
        # not have popped forgotten into that base --
        # a widening, never a narrowing. An affine
        # form on the alt stack names the old base,
        # shrunk by at least the elements a surviving
        # consumer popped from below the simulation,
        # so it widens to the bounded element that
        # shrink leaves, losing its correlation with
        # a later OP_DEPTH but no value it can hold.
        # The true case, whose behaviour the claim
        # never needed (round 83), is left dead.
        shrink = max(0, min_needed - len(stacks[1]))
        _widen_alt(shrink)
        stacks[1] = ([] if verify_form
                     else [_CANONICAL_UNKNOWN])
        alive[0] = False

    def _widen_alt(shrink):
        # Rounds 119-122: an affine form on the alt
        # stack names the old unknown base, shrunk by
        # at least `shrink` elements in a surviving
        # execution (so the base held at least that
        # many), and widens to the bounded element
        # that leaves, losing its correlation with a
        # later OP_DEPTH but no value it can hold.
        for j, element in enumerate(alts[1]):
            if isinstance(element, tuple):
                coefficient, constant = _affine_form(
                    element)
                alts[1][j] = _Bounded(
                    constant + shrink * coefficient,
                    None) if coefficient > 0 else _Bounded(
                        None,
                        constant + shrink * coefficient)

    def _abstract_restart(top):
        # Round 122: a non-conditional fork site past
        # the budget -- OP_IFDUP, OP_SIZE, OP_PICK /
        # OP_ROLL -- either fails there, the failure
        # the reading claims either way, or leaves
        # `top` over the stack below it. Restarting
        # the simulated main stack from that top over
        # the unknown base forgets the simulated
        # elements below into that base -- a widening,
        # never a narrowing -- and an alt affine form
        # widens at no guaranteed shrink. The true
        # case, whose behaviour the claim never
        # needed (round 83), is left dead.
        _widen_alt(0)
        stacks[1] = [top]
        alive[0] = False

    while pos < len(script):
        if alive[1] and len(stacks[1]) + len(alts[1]) \
                > _MAX_STACK_SIZE:
            return True
        if len(stacks[0]) + len(alts[0]) > _MAX_STACK_SIZE:
            alive[0] = False
        opcode = script[pos]
        pos += 1
        executing = [alive[i] and all(conds[i])
                     for i in range(2)]
        if opcode in (_OP_IF, _OP_NOTIF):
            for i in range(2):
                if executing[i]:
                    _materialize(i, 1)
            # Round 88: a conditional testing an element
            # of undecided truthiness -- a canonical
            # unknown result (round 85), unknown bytes
            # (a digest of one), or a depth element at
            # offset 0, whose unknown base decides it
            # (round 82) -- branches either way, and
            # that branch is the only unknown: fork the
            # simulation over every assignment of the
            # undecided cases and claim only when every
            # fork necessarily fails the false case.
            # `_forks` budgets the total undecided cases
            # explored, so nested unknown conditionals
            # cannot make the verifier explore
            # exponentially many branches; past the
            # budget round 123 abstracts the branch
            # instead (below).
            undecided = [
                i for i in range(2)
                if executing[i] and (
                    (_unknown_element(stacks[i][-1])
                     and not _sentinel_nonzero(
                         stacks[i][-1]))
                    or (isinstance(stacks[i][-1], tuple)
                        and not _affine_never_zero(
                            stacks[i][-1])))]
            if undecided and 1 not in undecided:
                # Round 111: undecided only in the true
                # case, whose behaviour the claim never
                # needed (round 83); leave it dead and
                # follow the false case deterministically
                # below.
                alive[0] = False
                executing[0] = False
                undecided = []
            if undecided:
                # Round 111: only the false case forks,
                # for the same reason; forking the true
                # case too only multiplied the assignments
                # (and spent the budget a wide count fork
                # below needs). The true case is left dead
                # in each fork, its conditional level
                # recorded dead so nesting stays in step.
                if _forks < 1:
                    # Round 123: no budget to fork the
                    # conditional, but neither branch
                    # needs following for the other: a
                    # branch's only effects are on the
                    # main and alt stacks, so the
                    # conditional either fails inside a
                    # branch -- an underflow the
                    # materialized element stands for,
                    # a failure only the taken branch
                    # reaches -- the failure the
                    # reading claims either way, or it
                    # reaches its matching OP_ENDIF
                    # with some two stacks. Forgetting
                    # both simulated stacks into their
                    # unknown bases widens every such
                    # execution (round 118's
                    # materialized elements are unknown
                    # bytes, round 82's depth base an
                    # unknown non-negative, a saved
                    # result on the alt stack forgotten
                    # with the rest), and the code
                    # after the OP_ENDIF is followed
                    # on that widening. The scan steps
                    # over push payloads, so a pushed
                    # OP_ENDIF byte closes nothing, and
                    # counts nested conditionals; a
                    # conditional with no matching
                    # OP_ENDIF, or a truncated push
                    # inside it, claims nothing here
                    # (the unbalanced form is judged
                    # by round 47's check). The true
                    # case is left dead, as in the fork.
                    # Rounds 125-126: the scan also
                    # reads the branches it steps over,
                    # per segment parity -- an
                    # executed-failure or undefined
                    # opcode at this level, or a stack
                    # failure on constants the segment
                    # itself pushes (OP_0 OP_VERIFY and
                    # its kin). When both parities
                    # fail, no execution reaches the
                    # OP_ENDIF the abstraction widens
                    # over, and the false case fails
                    # either way.
                    scanned = \
                        _conditional_segment_parity_fails(
                            script, pos)
                    if scanned is None:
                        return False
                    scan, parity_fails = scanned
                    if all(parity_fails):
                        return True
                    stacks[1] = []
                    alts[1] = []
                    alive[0] = False
                    pos = scan
                    continue
                for truthy in (False, True):
                    fork_stacks = [list(s) for s in stacks]
                    fork_alts = [list(a) for a in alts]
                    fork_conds = [list(c) for c in conds]
                    fork_conds[0].append(False)
                    fork_stacks[1].pop()
                    taken = truthy
                    if opcode == _OP_NOTIF:
                        taken = not taken
                    fork_conds[1].append(taken)
                    if not _false_result_fails(
                            script, pos,
                            _state=(fork_stacks, fork_alts,
                                    fork_conds,
                                    [False, alive[1]]),
                            _forks=_forks - 1):
                        return False
                return True
            for i in range(2):
                if not executing[i]:
                    conds[i].append(False)
                    continue
                element = stacks[i].pop()
                taken = (True if isinstance(element, tuple)
                         or _sentinel_nonzero(element)
                         else _cast_to_bool(element))
                if opcode == _OP_NOTIF:
                    taken = not taken
                conds[i].append(taken)
            continue
        if opcode == _OP_ELSE:
            # Round 109: an OP_ELSE with no level opened
            # after the form closes a conditional opened
            # before it. That branch necessarily executed
            # (the caller reads this simulation only
            # there), so its OP_ELSE necessarily does
            # not: record the flipped outer level as a
            # level of its own, dead until its OP_ENDIF
            # pops it or a repeated OP_ELSE flips it
            # back, exactly as the interpreter's vfExec
            # toggles. Nested conditionals inside the
            # dead branch are tracked above the same
            # way, and data pushes there are stepped
            # over below without executing.
            if not conds[0]:
                for cond in conds:
                    cond.append(False)
                continue
            for cond in conds:
                cond[-1] = not cond[-1]
            continue
        if opcode == _OP_ENDIF:
            # Round 109: an OP_ENDIF with no level
            # opened after the form closes an outer
            # conditional whose branch necessarily
            # executed, so execution necessarily
            # continues past it, however many outer
            # levels close in turn.
            if not conds[0]:
                continue
            for cond in conds:
                cond.pop()
            continue
        if opcode in _EXECUTED_FAILURE_OPCODES \
                or opcode >= _FIRST_UNDEFINED_OPCODE:
            # Round 81: OP_RETURN / the reserved forms
            # fail only the case that executes them.
            # Round 83: the false case executing one
            # claims, whatever the true case does; the
            # true case executing one alone is dead.
            # Round 124: an undefined opcode (0xBA and
            # up) reads the same way -- executed, it
            # is a bad opcode here (neither position
            # is a tapscript, round 52), so one in a
            # branch only the false result opens
            # fails that case either way, while one
            # only the true case opens, or dead in
            # both, claims nothing.
            if executing[1]:
                return True
            if executing[0]:
                alive[0] = False
            continue
        if opcode in (0x61, 0xAB, 0xB0, 0xB3, 0xB4, 0xB5,
                      0xB6, 0xB7, 0xB8, 0xB9):
            # OP_NOP, OP_CODESEPARATOR, OP_NOP1 and
            # OP_NOP4..OP_NOP10 move nothing.
            continue
        if opcode in (0xB1, 0xB2):
            # Round 90: OP_CHECKLOCKTIMEVERIFY /
            # OP_CHECKSEQUENCEVERIFY only peek at the
            # top element. Enforced (BIP 65 / BIP 112)
            # each either fails the script outright --
            # empty stack, negative or oversized
            # argument, the comparison against the
            # transaction's locktime, sequence or
            # version -- or leaves the stack exactly
            # as it was; unenforced each is a NOP
            # (NOP2 / NOP3) that also leaves it. So
            # the simulation follows the passing case
            # with the stack untouched, and a later
            # opcode that necessarily fails the false
            # case claims either way: the false case
            # fails at the peek or at that opcode,
            # whatever the peeked argument is.
            continue
        if opcode == 0x00:
            constant = b""
        elif opcode == 0x4F:  # OP_1NEGATE
            constant = b"\x81"
        elif 0x51 <= opcode <= _OP_16:
            constant = bytes([opcode - 0x50])
        elif 0x01 <= opcode <= 0x4B:  # direct data push
            if pos + opcode > len(script):
                return False
            constant = script[pos:pos + opcode]
            pos += opcode
        elif opcode in (0x4C, 0x4D, 0x4E):  # PUSHDATA1/2/4
            width = {0x4C: 1, 0x4D: 2, 0x4E: 4}[opcode]
            if pos + width > len(script):
                return False
            size = int.from_bytes(
                script[pos:pos + width], "little")
            if pos + width + size > len(script):
                return False
            constant = script[pos + width:
                              pos + width + size]
            pos += width + size
        else:
            constant = None
        if constant is not None:
            for i in range(2):
                if executing[i]:
                    stacks[i].append(constant)
            continue
        if not any(executing):
            # Dead in both cases: a single-byte opcode
            # here changes nothing either case can see.
            continue
        if opcode == _OP_DEPTH:
            # Round 82: ("depth", offset) -- the value is
            # the unknown base below the simulated stack
            # plus this offset, the same base in both
            # cases; only readings exact for every base
            # are followed below.
            for i in range(2):
                if executing[i]:
                    stacks[i].append(
                        ("depth", len(stacks[i])))
            continue
        if opcode == _OP_VERIFY:
            for i in range(2):
                if executing[i]:
                    _materialize(i, 1)
            # Round 84: a placeholder top (unknown
            # signature result) may fail here or pass;
            # assumed to pass, so a later necessary
            # failure still claims either way. Round
            # 117: an affine form that can be zero is
            # the same undecided verifier -- it fails
            # at the base that zeroes it and passes
            # otherwise, so it is assumed to pass and
            # the following code is followed, exactly
            # as a possibly-zero bounded element
            # already was.
            passes = [not executing[i]
                      or _unknown_element(stacks[i][-1])
                      or isinstance(stacks[i][-1], tuple)
                      or _cast_to_bool(stacks[i][-1])
                      for i in range(2)]
            if executing[1] and not passes[1]:
                return True
            for i in range(2):
                if not executing[i]:
                    continue
                if passes[i]:
                    stacks[i].pop()
                else:
                    alive[i] = False
            continue
        if opcode in _UNARY_NUMERIC_OPCODES:
            for i in range(2):
                if executing[i]:
                    _materialize(i, 1)
            # Round 87: OP_ABS, OP_NOT and
                # OP_0NOTEQUAL of a canonical unknown
                # result (0 or 1) are canonical unknown
                # again; OP_1ADD, OP_1SUB and OP_NEGATE
                # leave {0, 1} and stayed unread until
                # round 115, which leaves the bounded
                # element their exact bounds name
                # (1..2, -1..0, -1..0). Round
                # 94: a depth element's value is the
                # unknown base (never negative) plus
                # its offset, so OP_1ADD / OP_1SUB
                # shift the offset (OP_1SUB only at
                # offset >= 1, where the result stays
                # a depth form; OP_1ADD only while
                # the offset stays <= 1000, so the
                # value stays within the two-byte
                # encoding round 92 relies on), OP_ABS
                # is the element itself, and OP_NOT /
                # OP_0NOTEQUAL are known at offset
                # >= 1 (necessarily positive) and
                # canonical unknown at offset 0 (the
                # base decides zero or positive).
                # Round 98: OP_NEGATE of a depth
                # element is ("negdepth", offset) --
                # the negated unknown base minus the
                # offset -- and negating it again
                # returns the depth form; OP_1ADD /
                # OP_1SUB shift a negated element's
                # offset down / up (OP_1ADD only at
                # offset >= 1, where the result stays
                # a negated form; OP_1SUB only while
                # the offset stays <= 1000), OP_ABS
                # of one is the depth form, and
                # OP_NOT / OP_0NOTEQUAL read it as
                # they read a depth element (known
                # non-zero at offset >= 1, canonical
                # unknown at offset 0). Round 99:
                # the doubled forms read the same
                # way by sign -- OP_NEGATE flips
                # depth2 / negdepth2, OP_ABS is the
                # positive doubled form, and the
                # shifts move the offset toward or
                # away from zero only while it stays
                # a doubled form at offset 0..1000.
                # Round 100: every affine coefficient
                # up to 31 reads the same way, the
                # flip and OP_ABS preserving it.
                # Round 102: the shift no longer stops
                # at offset 1,000 either (see the
                # affine-form note above). Round 103:
                # a shift crossing zero is the same
                # form at a negative offset and reads
                # the same way; OP_ABS there, whose
                # sign crosses with the base, was
                # unread until round 105 (below), and
                # OP_NOT / OP_0NOTEQUAL are known
                # exactly when the form never hits
                # zero. Round 105: that OP_ABS leaves
                # a sentinel -- non-negative, at most
                # five encoding bytes, known non-zero
                # exactly when the form never hits
                # zero; OP_1ADD of a sentinel is
                # known non-zero, OP_ABS of one is
                # itself, its OP_NOT / OP_0NOTEQUAL
                # follow the sentinel, and OP_1SUB /
                # OP_NEGATE of one stay unread. Round
                # 106: OP_1SUB of the known-non-zero
                # sentinel is at least 0 and can be
                # zero, the possibly-zero sentinel;
                # OP_1SUB of that one can cross below
                # zero and stays unread. Round 107:
                # OP_NEGATE of a sentinel is the
                # mirror sentinel, OP_1SUB of a mirror
                # is known non-zero, OP_1ADD of the
                # known-non-zero mirror is the
                # possibly-zero mirror, and OP_ABS /
                # a second OP_NEGATE return the
                # positive sentinel; OP_1ADD of the
                # possibly-zero mirror can cross above
                # zero and stays unread. Round 110:
                # those crossing shifts read too --
                # the sentinel is a bounded element
                # and its bounds shift, flip or fold
                # exactly (see the bounded-element
                # note above).
            # Round 104: a digest operand is 20 or 32
            # bytes, past the four-byte limit, and
            # fails the executing case the same way.
            if executing[1] and (
                    _digest_length(stacks[1][-1])
                    is not None
                    or (isinstance(stacks[1][-1], bytes)
                        and len(stacks[1][-1]) > 4)):
                return True
            if executing[0] and (
                    _digest_length(stacks[0][-1])
                    is not None
                    or (isinstance(stacks[0][-1], bytes)
                        and len(stacks[0][-1]) > 4)):
                alive[0] = False
                executing[0] = False
            # Round 116: unknown bytes read as the
            # bounded numeric operand they are.
            for i in range(2):
                if executing[i]:
                    stacks[i][-1] = _unknown_numeric(
                        stacks[i][-1])
            for i in range(2):
                if not executing[i]:
                    continue
                if stacks[i][-1] is _CANONICAL_UNKNOWN:
                    if opcode in (0x90, 0x91, 0x92):
                        continue  # stays canonical unknown
                    # Round 115: the shift or negation
                    # leaves {0, 1} for exact finite
                    # bounds, a bounded element.
                    stacks[i][-1] = {
                        0x8B: _Bounded(1, 2),
                        0x8C: _Bounded(-1, 0),
                        0x8F: _Bounded(-1, 0),
                    }[opcode]
                    continue
                if _sentinel_element(stacks[i][-1]):
                    # Round 110: the bounds shift, flip
                    # or fold exactly, crossing zero or
                    # not (OP_1SUB of the possibly-zero
                    # OP_ABS result is at least -1,
                    # OP_1ADD of its mirror at most 1).
                    element = stacks[i].pop()
                    lo, hi = element.lo, element.hi
                    nonzero = _sentinel_nonzero(element)
                    folded = None
                    if opcode == 0x90:  # OP_ABS folds
                        if lo is not None and lo >= 0:
                            folded = _Bounded(lo, hi)
                        elif hi is not None and hi <= 0:
                            folded = _Bounded(
                                -hi,
                                -lo if lo is not None
                                else None)
                        else:
                            folded = _Bounded(
                                0,
                                None if lo is None
                                or hi is None
                                else max(-lo, hi))
                    stacks[i].append({
                        0x8B: _Bounded(
                            lo + 1 if lo is not None
                            else None,
                            hi + 1 if hi is not None
                            else None),
                        0x8C: _Bounded(
                            lo - 1 if lo is not None
                            else None,
                            hi - 1 if hi is not None
                            else None),
                        0x8F: _Bounded(
                            -hi if hi is not None
                            else None,
                            -lo if lo is not None
                            else None),
                        0x90: folded,
                        0x91: b"\x01" if lo == hi == 0
                        else b"" if nonzero
                        else _CANONICAL_UNKNOWN,
                        0x92: b"" if lo == hi == 0
                        else b"\x01" if nonzero
                        else _CANONICAL_UNKNOWN,
                    }[opcode])
                    continue
                if isinstance(stacks[i][-1], tuple):
                    # Rounds 94/98: the depth and
                    # negated-depth readings above;
                    # the unread shifts never reach
                    # here.
                    kind, offset = stacks[i].pop()
                    positive = not kind.startswith("neg")
                    flipped = kind[len("neg"):] \
                        if not positive else "neg" + kind
                    stacks[i].append({
                        0x8B: (kind, offset + 1)
                        if positive else
                        (kind, offset - 1),
                        0x8C: (kind, offset - 1)
                        if positive else
                        (kind, offset + 1),
                        0x8F: (flipped, offset),
                        0x90: (_ABS_NONZERO
                               if _affine_never_zero(
                                   (kind, offset))
                               else _ABS_MAYBE_ZERO)
                        if offset < 0 else
                        (kind if positive
                         else kind[len("neg"):],
                         offset),
                        0x91: b"" if _affine_never_zero(
                            (kind, offset)) else
                        _CANONICAL_UNKNOWN,
                        0x92: b"\x01" if _affine_never_zero(
                            (kind, offset)) else
                        _CANONICAL_UNKNOWN,
                    }[opcode])
                    continue
                value = _script_num_decode(stacks[i].pop())
                stacks[i].append(_script_num_encode({
                    0x8B: value + 1, 0x8C: value - 1,
                    0x8F: -value, 0x90: abs(value),
                    0x91: int(value == 0),
                    0x92: int(value != 0),
                }[opcode]))
            continue
        if opcode in (_OP_EQUAL, _OP_EQUALVERIFY):
            for i in range(2):
                if executing[i]:
                    _materialize(i, 2)
            # Round 84: equality against a placeholder
            # is unknown -- OP_EQUAL leaves a
            # placeholder, OP_EQUALVERIFY may fail or
            # pass and is followed on assumed passing.
            # Round 87: a canonical unknown result is
            # b"\x01" or b"", so against any other known
            # bytes equality is a known false, not
            # unknown.
            def _equal_unknown(i):
                first, second = stacks[i][-2], stacks[i][-1]
                if first is None or second is None:
                    return True
                # Round 104: a digest's length is
                # exact, so equality is undecided
                # only against its own length -- a
                # constant that long or a digest of
                # the same length. A canonical result
                # (0 or 1 byte), an affine form (at
                # most five bytes in a surviving
                # execution) and the other digest
                # length are known unequal.
                first_len = _digest_length(first)
                second_len = _digest_length(second)
                if first_len is not None \
                        or second_len is not None:
                    if first_len is not None \
                            and second_len is not None:
                        return first_len == second_len
                    digest_len, other = (
                        (first_len, second)
                        if first_len is not None
                        else (second_len, first))
                    return isinstance(other, bytes) \
                        and len(other) == digest_len
                if isinstance(first, tuple) \
                        and isinstance(second, tuple):
                    # Rounds 98-100: bytewise equality
                    # of two affine forms is one
                    # equation in the shared base --
                    # a depth element and a negated
                    # one are equal only at offset 0
                    # with an empty base, a doubled
                    # form equals a single one only
                    # at the one base the offsets
                    # name. Equal for some base and
                    # unequal for another is unknown;
                    # equal for every base (same
                    # form) and for none are known.
                    a_coeff, a_const = _affine_form(first)
                    b_coeff, b_const = _affine_form(second)
                    coeff = a_coeff - b_coeff
                    const = a_const - b_const
                    if coeff == 0:
                        return False
                    # coeff * base + const == 0 has
                    # a non-negative integer solution
                    # exactly when const is a multiple
                    # of coeff of the opposite sign.
                    return const % coeff == 0 \
                        and -const // coeff >= 0
                if (isinstance(first, tuple)
                        and isinstance(second, bytes)) \
                        or (isinstance(second, tuple)
                            and isinstance(first, bytes)):
                    # Round 117: an affine form against
                    # a constant. The form's encoding
                    # is minimal (a depth push or an
                    # arithmetic result), so a
                    # non-minimal constant -- negative
                    # zero, a padded encoding, a longer
                    # one -- is never byte-equal to it,
                    # and neither is a minimal constant
                    # whose value the form's equation
                    # names for no non-negative base
                    # (a doubled form against an odd
                    # constant, a negated form against
                    # a positive one): a known false
                    # equality. A constant some base
                    # makes equal is undecided -- the
                    # either-way reading leaves a
                    # canonical unknown result, or
                    # assumes OP_EQUALVERIFY passes
                    # and follows the code after it.
                    form, constant = (first, second) \
                        if isinstance(first, tuple) \
                        else (second, first)
                    if len(constant) > 5:
                        return False
                    value = _script_num_decode(constant)
                    if _script_num_encode(value) != constant:
                        return False
                    coeff, const = _affine_form(form)
                    return (value - const) % coeff == 0 \
                        and (value - const) // coeff >= 0
                if _sentinel_element(first) \
                        or _sentinel_element(second):
                    # Round 105: a sentinel
                    # encodes in at most five bytes,
                    # so equality against a longer
                    # constant (a digest was settled
                    # above) is a known false; against
                    # a short constant, a canonical
                    # result, an affine form or
                    # another sentinel it is
                    # undecided. Round 110: the
                    # bounds decide more -- disjoint
                    # value ranges (against another
                    # bounded element, a canonical
                    # result, an affine form or a
                    # short constant) cannot encode
                    # equal bytes.
                    other = second \
                        if _sentinel_element(first) \
                        else first
                    if isinstance(other, bytes) \
                            and len(other) > 5:
                        return False
                    first_bounds = _element_bounds(first)
                    second_bounds = _element_bounds(second)
                    if first_bounds is None \
                            or second_bounds is None:
                        return True
                    (a_lo, a_hi), (b_lo, b_hi) = \
                        first_bounds, second_bounds
                    return not (
                        (a_hi is not None
                         and b_lo is not None
                         and a_hi < b_lo)
                        or (b_hi is not None
                            and a_lo is not None
                            and b_hi < a_lo))
                if first is _CANONICAL_UNKNOWN \
                        and second is _CANONICAL_UNKNOWN:
                    return True
                if first is _CANONICAL_UNKNOWN:
                    return isinstance(second, tuple) \
                        or second in (b"", b"\x01")
                if second is _CANONICAL_UNKNOWN:
                    return isinstance(first, tuple) \
                        or first in (b"", b"\x01")
                return False

            unknown_equal = [executing[i]
                             and _equal_unknown(i)
                             for i in range(2)]
            equal = [not executing[i]
                     or unknown_equal[i]
                     or stacks[i][-2] == stacks[i][-1]
                     for i in range(2)]
            if opcode == _OP_EQUALVERIFY:
                if executing[1] and not equal[1]:
                    return True
                for i in range(2):
                    if not executing[i]:
                        continue
                    if equal[i]:
                        del stacks[i][-2:]
                    else:
                        alive[i] = False
            else:
                for i in range(2):
                    if not executing[i]:
                        continue
                    del stacks[i][-2:]
                    stacks[i].append(
                        _CANONICAL_UNKNOWN if unknown_equal[i] else
                        b"\x01" if equal[i] else b"")
            continue
        if opcode in _BINARY_NUMERIC_OPCODES:
            for i in range(2):
                if executing[i]:
                    _materialize(i, 2)
            # Round 104: a digest operand (20 or 32
            # bytes) is oversized the same way.
            oversized = [executing[i] and (
                _digest_length(stacks[i][-2]) is not None
                or _digest_length(stacks[i][-1])
                is not None
                or (isinstance(stacks[i][-2], bytes)
                    and len(stacks[i][-2]) > 4)
                or (isinstance(stacks[i][-1], bytes)
                    and len(stacks[i][-1]) > 4))
                for i in range(2)]
            if oversized[1]:
                return True
            if oversized[0]:
                alive[0] = False
                executing[0] = False
            # Round 116: unknown bytes read as the
            # bounded numeric operand they are, so the
            # bounded branch below reads them against a
            # constant, a canonical unknown result, an
            # affine form or another unknown.
            for i in range(2):
                if executing[i]:
                    stacks[i][-2] = _unknown_numeric(
                        stacks[i][-2])
                    stacks[i][-1] = _unknown_numeric(
                        stacks[i][-1])
            if any(executing[i] and (
                    _sentinel_element(stacks[i][-2])
                    or _sentinel_element(stacks[i][-1]))
                   for i in range(2)):
                # Round 105: a binary consumer of an
                # OP_ABS sentinel. Its bounds are
                # exact -- at least 1 known-non-zero,
                # at least 0 possibly-zero, unbounded
                # above -- so comparisons and boolean
                # forms read off the bounds and the
                # truthiness, and OP_MIN / OP_MAX
                # keep the operand the bounds decide
                # or a sentinel of the same kind (the
                # minimum or maximum of non-negative
                # small forms is one, zero exactly
                # where the deciding operand is).
                # OP_ADD / OP_SUB on a sentinel, and
                # any form against unknown bytes,
                # stay unread. Round 106: arithmetic
                # keeping the result non-negative
                # leaves the same kind of sentinel
                # (see the sentinel note above); a
                # result that can cross below zero
                # stays unread. Round 107: the mirror
                # sentinel reads the same way with the
                # sign flipped -- bounds at most -1
                # known-non-zero, at most 0 possibly
                # zero, unbounded below. Round 110:
                # the bounded element carries both
                # bounds, so arithmetic crossing zero
                # and OP_MIN / OP_MAX against any
                # bounded-readable operand read the
                # same way.
                def _abs_binary(first, second):
                    if first is None or second is None:
                        return ("pass",) if opcode == 0x9D \
                            else ("unread",)
                    # Round 110: every operand here has
                    # exact value bounds (a bounded
                    # element, a canonical result, an
                    # affine form, a constant), so
                    # arithmetic, boolean forms,
                    # OP_MIN / OP_MAX and comparisons
                    # all read off the bounds, crossing
                    # zero or not. Treating a bounded
                    # element and an affine form as
                    # independent only widens the
                    # result range, never narrows it.
                    first_bounds = _element_bounds(first)
                    second_bounds = _element_bounds(second)
                    if first_bounds is None \
                            or second_bounds is None:
                        return ("unread",)
                    (a_lo, a_hi), (b_lo, b_hi) = \
                        first_bounds, second_bounds
                    if opcode in (0x93, 0x94):
                        if opcode == 0x93:  # OP_ADD
                            lo = None if a_lo is None \
                                or b_lo is None \
                                else a_lo + b_lo
                            hi = None if a_hi is None \
                                or b_hi is None \
                                else a_hi + b_hi
                        else:  # OP_SUB
                            lo = None if a_lo is None \
                                or b_hi is None \
                                else a_lo - b_hi
                            hi = None if a_hi is None \
                                or b_lo is None \
                                else a_hi - b_lo
                        return ("value", _Bounded(lo, hi))

                    def _truth(element, bounds):
                        lo, hi = bounds
                        if (lo is not None and lo > 0) \
                                or (hi is not None
                                    and hi < 0):
                            return True
                        if lo == hi == 0:
                            return False
                        if isinstance(element, tuple):
                            return True if \
                                _affine_never_zero(element) \
                                else None
                        if isinstance(element, bytes):
                            return _script_num_decode(
                                element) != 0
                        return None

                    if opcode in (0x9A, 0x9B):
                        a = _truth(first, first_bounds)
                        b = _truth(second, second_bounds)
                        if opcode == 0x9A:
                            if a is False or b is False:
                                return ("value", b"")
                            if a is True and b is True:
                                return ("value", b"\x01")
                        else:
                            if a is True or b is True:
                                return ("value", b"\x01")
                            if a is False and b is False:
                                return ("value", b"")
                        return ("value", _CANONICAL_UNKNOWN)
                    if opcode in (0xA3, 0xA4):
                        if a_hi is not None \
                                and b_lo is not None \
                                and a_hi <= b_lo:
                            return ("value", first) \
                                if opcode == 0xA3 else \
                                ("value", second)
                        if b_hi is not None \
                                and a_lo is not None \
                                and b_hi <= a_lo:
                            return ("value", second) \
                                if opcode == 0xA3 else \
                                ("value", first)
                        if opcode == 0xA3:  # OP_MIN
                            lo = None if a_lo is None \
                                or b_lo is None \
                                else min(a_lo, b_lo)
                            hi = b_hi if a_hi is None \
                                else a_hi if b_hi is None \
                                else min(a_hi, b_hi)
                        else:  # OP_MAX
                            lo = b_lo if a_lo is None \
                                else a_lo if b_lo is None \
                                else max(a_lo, b_lo)
                            hi = None if a_hi is None \
                                or b_hi is None \
                                else max(a_hi, b_hi)
                        return ("value", _Bounded(lo, hi))
                    always = {
                        # Round 110: open bounds on both
                        # sides are not a known value.
                        0x9C: a_lo is not None
                        and a_lo == a_hi == b_lo == b_hi,
                        0x9E: (a_hi is not None
                               and b_lo is not None
                               and a_hi < b_lo)
                        or (b_hi is not None
                            and a_lo is not None
                            and b_hi < a_lo),
                        0x9F: a_hi is not None
                        and b_lo is not None
                        and a_hi < b_lo,
                        0xA0: b_hi is not None
                        and a_lo is not None
                        and b_hi < a_lo,
                        0xA1: a_hi is not None
                        and b_lo is not None
                        and a_hi <= b_lo,
                        0xA2: b_hi is not None
                        and a_lo is not None
                        and b_hi <= a_lo,
                    }
                    never = {
                        0x9C: always[0x9E],
                        0x9E: always[0x9C],
                        0x9F: b_hi is not None
                        and a_lo is not None
                        and a_lo >= b_hi,
                        0xA0: a_hi is not None
                        and b_lo is not None
                        and b_lo >= a_hi,
                        0xA1: b_hi is not None
                        and a_lo is not None
                        and a_lo > b_hi,
                        0xA2: a_hi is not None
                        and b_lo is not None
                        and b_lo > a_hi,
                    }
                    if opcode == 0x9D:
                        return ("fail",) \
                            if always[0x9E] else ("pass",)
                    if always[opcode]:
                        return ("value", b"\x01")
                    if never[opcode]:
                        return ("value", b"")
                    return ("value", _CANONICAL_UNKNOWN)

                outcomes = [
                    _abs_binary(stacks[i][-2],
                                stacks[i][-1])
                    if executing[i] else None
                    for i in range(2)]
                if any(executing[i]
                       and outcomes[i] == ("unread",)
                       for i in range(2)):
                    return False
                if executing[1] \
                        and outcomes[1] == ("fail",):
                    return True
                for i in range(2):
                    if not executing[i]:
                        continue
                    del stacks[i][-2:]
                    if outcomes[i] == ("fail",):
                        alive[i] = False
                    elif outcomes[i][0] == "value":
                        stacks[i].append(outcomes[i][1])
                continue
            if any(executing[i] and (
                    isinstance(stacks[i][-2], tuple)
                    or isinstance(stacks[i][-1], tuple))
                   for i in range(2)):
                # Round 95: a binary numeric consumer
                # of a depth element. Its value is the
                # unknown base (never negative, the
                # same base for every depth element)
                # plus its offset, so: adding a
                # constant, or subtracting one, shifts
                # the offset while the result stays a
                # depth form at offset 0..1000 (the
                # two-byte encoding round 92 relies
                # on); subtracting one depth element
                # from another cancels the base and
                # leaves the known offset difference;
                # a comparison against a constant or a
                # canonical unknown result (0 or 1) is
                # known where the offset puts the
                # depth element past it and canonical
                # unknown otherwise, with
                # OP_NUMEQUALVERIFY failing outright
                # where equality is impossible and
                # followed on assumed passing
                # otherwise; OP_BOOLAND / OP_BOOLOR
                # follow truthiness (known at offset
                # >= 1, undecided at offset 0, and
                # correlated between two depth
                # elements sharing the base); OP_MIN /
                # OP_MAX keep whichever operand the
                # offset decides. OP_ADD of two depth
                # elements (twice the base), a constant
                # minus a depth element (a negative
                # value of unknown magnitude),
                # arithmetic against a canonical
                # unknown result, and a minimum or
                # maximum the offset does not decide
                # stay unread. Round 98: a negated
                # depth element (the negated base
                # minus its offset) reads by the same
                # affine arithmetic -- each operand is
                # a coefficient (+1 depth, -1 negated,
                # 0 constant) times the shared base
                # plus a constant, so a comparison is
                # decided by the difference's range
                # over a non-negative base, OP_ADD /
                # OP_SUB keep the form whose
                # coefficient survives (cancelling to
                # a known constant where the
                # coefficients cancel, a constant
                # minus a depth element leaving a
                # negated form), OP_BOOLAND / OP_BOOLOR
                # follow the same truthiness, and
                # OP_MIN / OP_MAX keep the operand
                # the sign decides (a negated element
                # never past a depth element or a
                # canonical unknown result); adding
                # two of the same kind (twice the
                # base, either sign) and arithmetic
                # against a canonical unknown result
                # stay unread. Round 99: twice the
                # base is a form of its own --
                # ("depth2", offset) and its
                # negation -- so a coefficient of
                # +-2 joins +-1 and 0 in every
                # reading below, and only a
                # coefficient of +-3 or more, or
                # arithmetic against a canonical
                # unknown result, stays unread.
                # Round 100: a coefficient of
                # magnitude up to 31 joins them (the
                # two-byte bound above); magnitude
                # 32 or more stays unread. Round
                # 101: every coefficient the
                # four-byte limit admits joins them
                # (magnitude up to 2,147,482).
                def _depth_binary(first, second):
                    def _bounded_result():
                        # Round 115: arithmetic or a
                        # minimum/maximum the exact form
                        # does not decide still leaves a
                        # value between exact bounds --
                        # both operands are
                        # bounded-readable (an affine
                        # form one side open, a canonical
                        # unknown result 0..1, a
                        # constant exact) -- so the
                        # result is the round-110 bounded
                        # element, whose consumers read
                        # it. The bounds only widen the
                        # values it can hold.
                        (a_lo, a_hi), (b_lo, b_hi) = (
                            _element_bounds(first),
                            _element_bounds(second))
                        if opcode == 0x93:  # OP_ADD
                            return ("value", _Bounded(
                                None if a_lo is None
                                or b_lo is None
                                else a_lo + b_lo,
                                None if a_hi is None
                                or b_hi is None
                                else a_hi + b_hi))
                        if opcode == 0x94:  # OP_SUB
                            return ("value", _Bounded(
                                None if a_lo is None
                                or b_hi is None
                                else a_lo - b_hi,
                                None if a_hi is None
                                or b_lo is None
                                else a_hi - b_lo))
                        if opcode == 0xA3:  # OP_MIN
                            return ("value", _Bounded(
                                None if a_lo is None
                                or b_lo is None
                                else min(a_lo, b_lo),
                                b_hi if a_hi is None
                                else a_hi if b_hi is None
                                else min(a_hi, b_hi)))
                        return ("value", _Bounded(  # OP_MAX
                            b_lo if a_lo is None
                            else a_lo if b_lo is None
                            else max(a_lo, b_lo),
                            None if a_hi is None
                            or b_hi is None
                            else max(a_hi, b_hi)))

                    if first is None or second is None:
                        # Round 84: only the verifying
                        # form on unknown bytes is
                        # followed, assumed passing.
                        return ("pass",) if opcode == 0x9D \
                            else ("unread",)
                    if opcode in (0x9C, 0x9D, 0x9E, 0x9F,
                                  0xA0, 0xA1, 0xA2):
                        if isinstance(first, tuple) \
                                and isinstance(second, tuple):
                            # Round 98: the difference
                            # is affine in the shared
                            # base -- a coefficient of
                            # -2, 0 or 2 times the base
                            # plus a constant -- so its
                            # range over a non-negative
                            # base decides the comparison
                            # where it lies wholly on
                            # one side.
                            a_coeff, a_const = \
                                _affine_form(first)
                            b_coeff, b_const = \
                                _affine_form(second)
                            coeff = a_coeff - b_coeff
                            const = a_const - b_const
                            lo = const if coeff >= 0 else None
                            hi = const if coeff <= 0 else None
                            always = {
                                0x9C: lo == hi == 0,
                                0x9E: (hi is not None
                                       and hi < 0)
                                or (lo is not None
                                    and lo > 0),
                                0x9F: hi is not None
                                and hi < 0,
                                0xA0: lo is not None
                                and lo > 0,
                                0xA1: hi is not None
                                and hi <= 0,
                                0xA2: lo is not None
                                and lo >= 0,
                            }
                            never = {
                                0x9C: always[0x9E],
                                0x9E: always[0x9C],
                                0x9F: lo is not None
                                and lo >= 0,
                                0xA0: hi is not None
                                and hi <= 0,
                                0xA1: lo is not None
                                and lo > 0,
                                0xA2: hi is not None
                                and hi < 0,
                            }
                            if opcode == 0x9D:
                                return ("fail",) \
                                    if always[0x9E] \
                                    else ("pass",)
                            if always[opcode]:
                                return ("value", b"\x01")
                            if never[opcode]:
                                return ("value", b"")
                            return ("value",
                                    _CANONICAL_UNKNOWN)
                        def _bounds(element):
                            if isinstance(element, tuple):
                                # Round 98: a depth
                                # element is bounded
                                # below by its offset, a
                                # negated one above by
                                # the negated offset.
                                return (element[1], None) \
                                    if not element[0] \
                                    .startswith("neg") \
                                    else (None, -element[1])
                            if element is _CANONICAL_UNKNOWN:
                                return 0, 1
                            value = _script_num_decode(
                                element)
                            return value, value

                        a_lo, a_hi = _bounds(first)
                        b_lo, b_hi = _bounds(second)
                        # None as a bound is unbounded
                        # on that side (a depth or
                        # negated depth element).
                        always = {
                            0x9C: a_lo == a_hi == b_lo == b_hi,
                            0x9E: (a_hi is not None
                                   and b_lo is not None
                                   and a_hi < b_lo)
                            or (b_hi is not None
                                and a_lo is not None
                                and b_hi < a_lo),
                            0x9F: a_hi is not None
                            and b_lo is not None
                            and a_hi < b_lo,
                            0xA0: b_hi is not None
                            and a_lo is not None
                            and b_hi < a_lo,
                            0xA1: a_hi is not None
                            and b_lo is not None
                            and a_hi <= b_lo,
                            0xA2: b_hi is not None
                            and a_lo is not None
                            and b_hi <= a_lo,
                        }
                        never = {
                            0x9C: always[0x9E],
                            0x9E: always[0x9C],
                            0x9F: b_hi is not None
                            and a_lo is not None
                            and a_lo >= b_hi,
                            0xA0: a_hi is not None
                            and b_lo is not None
                            and b_lo >= a_hi,
                            0xA1: b_hi is not None
                            and a_lo is not None
                            and a_lo > b_hi,
                            0xA2: a_hi is not None
                            and b_lo is not None
                            and b_lo > a_hi,
                        }
                        if opcode == 0x9D:
                            return ("fail",) \
                                if always[0x9E] else ("pass",)
                        if always[opcode]:
                            return ("value", b"\x01")
                        if never[opcode]:
                            return ("value", b"")
                        return ("value", _CANONICAL_UNKNOWN)
                    if opcode in (0x9A, 0x9B):
                        def _truth(element):
                            if isinstance(element, tuple):
                                return True \
                                    if _affine_never_zero(
                                        element) else None
                            if element is _CANONICAL_UNKNOWN:
                                return None
                            return _script_num_decode(
                                element) != 0

                        a, b = _truth(first), _truth(second)
                        if opcode == 0x9A:  # OP_BOOLAND
                            if a is False or b is False:
                                return ("value", b"")
                            if a is True and b is True:
                                return ("value", b"\x01")
                        else:  # OP_BOOLOR
                            if a is True or b is True:
                                return ("value", b"\x01")
                            if a is False and b is False:
                                return ("value", b"")
                        return ("value", _CANONICAL_UNKNOWN)
                    if opcode in (0x93, 0x94):
                        # Rounds 98-102: affine
                        # arithmetic in the shared
                        # base. A surviving
                        # coefficient is an affine
                        # form of that coefficient at
                        # any magnitude and offset
                        # (round 102: a base that
                        # would pass four bytes at
                        # this opcode fails execution
                        # here), 0 a known constant;
                        # round 103: a constant whose
                        # sign opposes the coefficient
                        # is the same form at a
                        # negative offset, and only
                        # arithmetic against a
                        # canonical unknown result
                        # stayed unread until round 115,
                        # which leaves its bounded
                        # element (the affine bounds
                        # shifted by 0..1).
                        if first is _CANONICAL_UNKNOWN \
                                or second is \
                                _CANONICAL_UNKNOWN:
                            return _bounded_result()

                        def _form(element):
                            if isinstance(element, tuple):
                                return _affine_form(element)
                            return (0, _script_num_decode(
                                element))

                        a_coeff, a_const = _form(first)
                        b_coeff, b_const = _form(second)
                        if opcode == 0x93:
                            coeff = a_coeff + b_coeff
                            const = a_const + b_const
                        else:
                            coeff = a_coeff - b_coeff
                            const = a_const - b_const
                        if coeff == 0:
                            return ("value",
                                    _script_num_encode(const))
                        return ("value",
                                (_affine_kind(coeff),
                                 const if coeff >= 1
                                 else -const))
                    # OP_MIN / OP_MAX. Round 115: a
                    # minimum or maximum the offset
                    # does not decide leaves the bounded
                    # element its exact bounds name,
                    # instead of staying unread.
                    if isinstance(first, tuple) \
                            and isinstance(second, tuple):
                        # Rounds 98-100: one affine
                        # form is always at or below
                        # the other exactly when the
                        # difference's coefficient and
                        # constant do not pull in
                        # opposite directions over a
                        # non-negative base (a negated
                        # form is never past a depth
                        # form; a doubled form at
                        # offset >= a single form's is
                        # never below it); where each
                        # is below the other for some
                        # base, the reading claims
                        # nothing.
                        a_coeff, a_const = \
                            _affine_form(first)
                        b_coeff, b_const = \
                            _affine_form(second)
                        first_below = a_coeff <= b_coeff \
                            and a_const <= b_const
                        second_below = b_coeff <= a_coeff \
                            and b_const <= a_const
                        if first_below and second_below:
                            # The same affine form.
                            return ("value", first)
                        if first_below:
                            return ("value", first) \
                                if opcode == 0xA3 else \
                                ("value", second)
                        if second_below:
                            return ("value", second) \
                                if opcode == 0xA3 else \
                                ("value", first)
                        return _bounded_result()
                    depth = first if isinstance(first, tuple) \
                        else second
                    other = second if depth is first else first
                    if other is _CANONICAL_UNKNOWN:
                        if depth[0].startswith("neg"):
                            # Round 98: a negated
                            # element is never past
                            # 0-or-1; round 103: at a
                            # negative offset it can
                            # pass 1 for a small base,
                            # and the reading claims
                            # nothing.
                            if depth[1] < 0:
                                return _bounded_result()
                            return ("value", depth) \
                                if opcode == 0xA3 else \
                                ("value",
                                 _CANONICAL_UNKNOWN)
                        if opcode == 0xA3:
                            # The minimum of a depth
                            # element and 0-or-1 is 0
                            # or 1, while it never goes
                            # negative (round 103: a
                            # negative offset can).
                            if depth[1] < 0:
                                return _bounded_result()
                            return ("value",
                                    _CANONICAL_UNKNOWN)
                        if depth[1] >= 1:
                            return ("value", depth)
                        return _bounded_result()
                    constant = _script_num_decode(other)
                    if depth[0].startswith("neg"):
                        # Round 98: a negated element
                        # at or below the constant is
                        # the minimum, the constant
                        # the maximum.
                        if -depth[1] <= constant:
                            return ("value", depth) \
                                if opcode == 0xA3 else \
                                ("value",
                                 _script_num_encode(
                                     constant))
                        return _bounded_result()
                    if depth[1] >= constant:
                        return ("value", depth) \
                            if opcode == 0xA4 else \
                            ("value",
                             _script_num_encode(constant))
                    return _bounded_result()

                outcomes = [
                    _depth_binary(stacks[i][-2],
                                  stacks[i][-1])
                    if executing[i] else None
                    for i in range(2)]
                if any(executing[i]
                       and outcomes[i] == ("unread",)
                       for i in range(2)):
                    return False
                if executing[1] \
                        and outcomes[1] == ("fail",):
                    return True
                for i in range(2):
                    if not executing[i]:
                        continue
                    del stacks[i][-2:]
                    if outcomes[i] == ("fail",):
                        alive[i] = False
                    elif outcomes[i][0] == "value":
                        stacks[i].append(outcomes[i][1])
                continue
            # Round 87: a canonical unknown operand is
            # 0 or 1, so the result is read over that
            # pair (a known operand is a singleton): a
            # singleton result is known, {0, 1} is
            # canonical unknown again, and a set leaving
            # {0, 1} stayed unread until round 115,
            # which leaves the bounded element between
            # the set's exact extremes. OP_NUMEQUALVERIFY
            # fails the case when no pair is equal and
            # is followed on assumed passing otherwise.
            def _values(element):
                if element is _CANONICAL_UNKNOWN:
                    return (0, 1)
                return (_script_num_decode(element),)

            result_sets = []
            for i in range(2):
                if not executing[i]:
                    result_sets.append(None)
                    continue
                result_sets.append({
                    {
                        0x93: a + b, 0x94: a - b,
                        0x9A: int(a != 0 and b != 0),
                        0x9B: int(a != 0 or b != 0),
                        0x9C: int(a == b),
                        0x9D: int(a == b),
                        0x9E: int(a != b),
                        0x9F: int(a < b), 0xA0: int(a > b),
                        0xA1: int(a <= b),
                        0xA2: int(a >= b),
                        0xA3: min(a, b), 0xA4: max(a, b),
                    }[opcode]
                    for a in _values(stacks[i][-2])
                    for b in _values(stacks[i][-1])})
            if opcode == 0x9D:  # OP_NUMEQUALVERIFY
                equal = [not executing[i]
                         or 1 in result_sets[i]
                         for i in range(2)]
                if executing[1] and not equal[1]:
                    return True
                for i in range(2):
                    if not executing[i]:
                        continue
                    if equal[i]:
                        del stacks[i][-2:]
                    else:
                        alive[i] = False
                continue
            results = [next(iter(result_sets[i]))
                       if executing[i]
                       and len(result_sets[i]) == 1 else 0
                       for i in range(2)]
            # Round 83: a result past the 4-byte
            # script-number limit stays on the simulated
            # stack; a later numeric opcode reading it
            # fails that case above.
            for i in range(2):
                if not executing[i]:
                    continue
                del stacks[i][-2:]
                stacks[i].append(
                    _CANONICAL_UNKNOWN
                    if result_sets[i] == {0, 1} else
                    _Bounded(min(result_sets[i]),
                             max(result_sets[i]))
                    if len(result_sets[i]) > 1 else
                    _script_num_encode(results[i]))
            continue
        if opcode == _OP_WITHIN:
            # Round 80: x min max -> min <= x < max, all
            # three operands simulated; round 83, an
            # operand past the 4-byte script-number
            # limit fails the executing case. Round 96:
            # a depth element among the operands is the
            # unknown base (never negative, the same
            # base for every depth element) plus its
            # offset, so each operand is affine in the
            # base -- depth (1, offset), constant or
            # canonical unknown result (0, value), the
            # canonical read over 0 and 1 (round 87) --
            # and min <= x < max, or its negation, is
            # possible exactly when the bounds they put
            # on the base admit a non-negative integer.
            # Correlated depth bounds therefore decide
            # (x at offset 1 is never in [offset 2,
            # offset 3), always in [0, offset 3)),
            # while an operand of unknown bytes still
            # claims nothing; an oversized known operand
            # fails its case whatever the others are.
            # Round 108: a sentinel among the operands
            # (rounds 105-107) is a variable on one side
            # of zero -- at least 1 or 0, at most -1 or
            # 0 -- independent of the base and of any
            # other sentinel (a duplicated sentinel read
            # as two variables only widens the outcomes,
            # never narrows them), so each operand is a
            # linear form over the base and the sentinel
            # variables and min <= x < max, or its
            # negation, is possible exactly when those
            # inequalities and the sentinel bounds admit
            # integers; a sentinel encoding past four
            # bytes fails at OP_WITHIN itself, the
            # failure the reading claims either way.
            for i in range(2):
                if executing[i]:
                    _materialize(i, 3)
            oversized = [executing[i] and any(
                _digest_length(e) is not None
                or (isinstance(e, bytes) and len(e) > 4)
                for e in stacks[i][-3:])
                for i in range(2)]
            if oversized[1]:
                return True
            if oversized[0]:
                alive[0] = False
                executing[0] = False
            # Round 116: an operand of unknown bytes is
            # the bounded numeric operand it is, a
            # variable between the script-number bounds
            # in the reading below.
            for i in range(2):
                if executing[i]:
                    stacks[i][-3:] = [
                        _unknown_numeric(e)
                        for e in stacks[i][-3:]]

            def _within_outcomes(elements):
                canonical = [j for j, e in enumerate(elements)
                             if e is _CANONICAL_UNKNOWN]
                outcomes = set()
                for mask in range(1 << len(canonical)):
                    # Each operand is a linear form
                    # (coefficients, constant) over the
                    # base and one variable per sentinel
                    # operand, whose one-sided bound is
                    # collected alongside (round 108).
                    operands = []
                    bounds = []
                    for j, element in enumerate(elements):
                        if isinstance(element, tuple):
                            coefficient, constant = \
                                _affine_form(element)
                            operands.append(
                                ({"base": coefficient},
                                 constant))
                        elif element is _CANONICAL_UNKNOWN:
                            operands.append(
                                ({}, mask
                                 >> canonical.index(j) & 1))
                        elif _sentinel_element(element):
                            # Round 110: a bounded
                            # element is a variable
                            # between its bounds, either
                            # side possibly open.
                            var = ("sentinel", j)
                            operands.append(({var: 1}, 0))
                            if element.lo is not None:
                                bounds.append(
                                    ({var: -1}, -element.lo))
                            if element.hi is not None:
                                bounds.append(
                                    ({var: 1}, element.hi))
                        else:
                            operands.append(
                                ({}, _script_num_decode(
                                    element)))
                    x, low, high = operands

                    def _difference(a, b, extra=0):
                        # The constraint a - b + extra
                        # <= 0 as (coefficients, rhs).
                        coeffs = dict(a[0])
                        for var, coeff in b[0].items():
                            coeffs[var] = coeffs.get(var, 0) \
                                - coeff
                        coeffs = {var: coeff for var, coeff
                                  in coeffs.items() if coeff}
                        return coeffs, b[1] - a[1] - extra

                    def _possible(constraints):
                        # Eliminate each sentinel variable
                        # (its coefficients are -1, 0 or 1,
                        # so combining the constraints on
                        # either side of it is exact over
                        # the integers), then read the
                        # bounds left on the base.
                        constraints = bounds + constraints
                        for j in range(3):
                            var = ("sentinel", j)
                            pos = [c for c in constraints
                                   if c[0].get(var, 0) > 0]
                            neg = [c for c in constraints
                                   if c[0].get(var, 0) < 0]
                            rest = [c for c in constraints
                                    if c[0].get(var, 0) == 0]
                            combined = []
                            for p_coeffs, p_rhs in pos:
                                for n_coeffs, n_rhs in neg:
                                    coeffs = {}
                                    for coeffs_in in (p_coeffs,
                                                      n_coeffs):
                                        for v, coeff in \
                                                coeffs_in.items():
                                            if v != var:
                                                coeffs[v] = \
                                                    coeffs.get(
                                                        v, 0) \
                                                    + coeff
                                    coeffs = {
                                        v: coeff for v, coeff
                                        in coeffs.items()
                                        if coeff}
                                    combined.append(
                                        (coeffs,
                                         p_rhs + n_rhs))
                            constraints = rest + combined
                        lower, upper = 0, None
                        for coeffs, rhs in constraints:
                            diff = coeffs.get("base", 0)
                            if diff == 0:
                                if rhs < 0:
                                    return False
                            elif diff > 0:
                                # diff * base <= rhs
                                bound = rhs // diff
                                upper = bound \
                                    if upper is None \
                                    else min(upper, bound)
                            else:
                                # diff * base <= rhs
                                # with diff negative
                                # bounds the base below.
                                bound = -((-rhs) // diff)
                                lower = max(lower, bound)
                        return upper is None or lower <= upper

                    if _possible([_difference(low, x),
                                  _difference(x, high, 1)]):
                        outcomes.add(1)
                    if _possible([_difference(x, low, 1)]) \
                            or _possible(
                                [_difference(high, x)]):
                        outcomes.add(0)
                return outcomes

            for i in range(2):
                if not executing[i]:
                    continue
                outcomes = _within_outcomes(stacks[i][-3:])
                del stacks[i][-3:]
                stacks[i].append(
                    _CANONICAL_UNKNOWN
                    if outcomes == {0, 1} else
                    b"\x01" if outcomes == {1} else b"")
            continue
        if opcode in _HASH_OPCODES:
            # Round 80: the digest of a known element is
            # known; an element past the 520-byte stack
            # element limit could not have been pushed,
            # so it claims nothing here. Round 97: the
            # digest of a depth element is unknown
            # bytes -- its encoding is at most two
            # bytes (round 92), so the hash always
            # runs, and the digest is a placeholder
            # exactly as a canonical unknown result's
            # digest is (round 85): dropped, or
            # verified on assumed passing, before a
            # later opcode that necessarily fails the
            # false case, it claims either way.
            for i in range(2):
                if executing[i]:
                    _materialize(i, 1)
            if any(executing[i] and (
                    not _unknown_element(stacks[i][-1])
                    and not isinstance(stacks[i][-1], tuple)
                    and len(stacks[i][-1]) > 520)
                   for i in range(2)):
                return False
            for i in range(2):
                if executing[i]:
                    element = stacks[i].pop()
                    # Round 84: the digest of a
                    # placeholder is a placeholder.
                    # Round 104: its length is exact
                    # (20 or 32 by opcode), so the
                    # placeholder carries it.
                    stacks[i].append(
                        (_DIGEST_20 if opcode in (
                            0xA6, 0xA7, 0xA9)
                         else _DIGEST_32)
                        if _unknown_element(element)
                        or isinstance(element, tuple) else
                        _hash_opcode_digest(opcode, element))
            continue
        # Round 79: stack moves, simulated exactly while
        # every element they touch is in the simulated
        # stack; round 118, reaching below it
        # materializes the unknown elements there.
        if opcode in (0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72,
                      _OP_IFDUP, _OP_DROP, _OP_DUP, 0x77,
                      0x78, _OP_PICK, _OP_ROLL, 0x7B, 0x7C,
                      0x7D, 0x82, _OP_TOALTSTACK,
                      _OP_FROMALTSTACK):
            needed = {
                0x6D: 2, 0x6E: 2, 0x6F: 3, 0x70: 4,
                0x71: 6, 0x72: 4, _OP_IFDUP: 1,
                _OP_DROP: 1, _OP_DUP: 1, 0x77: 2, 0x78: 2,
                _OP_PICK: 2, _OP_ROLL: 2, 0x7B: 3,
                0x7C: 2, 0x7D: 2, 0x82: 1,
                _OP_TOALTSTACK: 1, _OP_FROMALTSTACK: 0,
            }[opcode]
            for i in range(2):
                if executing[i]:
                    _materialize(
                        i, needed,
                        1 if opcode == _OP_FROMALTSTACK
                        else 0)
            if opcode == 0x82:
                # Round 87: OP_SIZE of a canonical
                # unknown result is 0 or 1, pushed as
                # b"" or b"\x01" -- canonical unknown
                # again, handled in the move below.
                # Round 97: OP_SIZE of a depth element
                # is read exactly by forking over the
                # sizes its encoding can have. The
                # value is the unknown base (never
                # negative) plus the offset, bounded
                # by the 1,000-element combined stack
                # limit (round 92), so the minimal
                # script-number encoding is 0 bytes
                # only at value 0, 1 byte at 1..127
                # and 2 bytes at 128..1000: at offset
                # 0 the size is 0, 1 or 2 as the base
                # decides, at offset 1..127 it is 1
                # or 2, and at offset >= 128 it is
                # known to be 2. The fork ranges over
                # the false case's sizes under the
                # round-88 budget and claims only
                # when every fork necessarily fails
                # the false case (round 114: the
                # true case no longer forks with it).
                # OP_SIZE of unknown
                # bytes pushes unknown bytes, handled
                # in the move below. Round 101: at a
                # coefficient past 31 the size fork
                # is the exact set _sizes reads off
                # the coefficient and offset.
                undecided = [
                    i for i in range(2)
                    if executing[i]
                    and (isinstance(stacks[i][-1], tuple)
                         or _sentinel_element(
                             stacks[i][-1]))]
                if undecided and 1 not in undecided:
                    # Round 114: undecided only in the
                    # true case, whose behaviour the
                    # claim never needed (round 83);
                    # leave it dead and follow the
                    # false case deterministically in
                    # the move below.
                    alive[0] = False
                    executing[0] = False
                    undecided = []
                if undecided:
                    # Round 114: only the false case
                    # forks, as round 111 made the
                    # conditional fork do; forking the
                    # true case too only multiplied
                    # the assignments and spent the
                    # budget twice for one unknown.
                    if _forks < 1:
                        # Round 122: no budget for the
                        # size fork, but OP_SIZE either
                        # underflows on the materialized
                        # element -- the failure the
                        # reading claims either way --
                        # or pushes a non-negative size,
                        # a bounded element, over the
                        # stack the restart forgets.
                        _abstract_restart(_Bounded(0, None))
                        continue

                    def _sizes(element):
                        # Round 105: a sentinel encodes
                        # in at most five bytes, at
                        # least one when known non-zero.
                        if _sentinel_element(element):
                            return (1, 2, 3, 4, 5) \
                                if _sentinel_nonzero(
                                    element) \
                                else (0, 1, 2, 3, 4, 5)
                        # Rounds 101-102: the exact
                        # sizes coefficient * base
                        # +/- offset encodes in over
                        # a base of 0..1,000 (the
                        # stack limit), by magnitude:
                        # 0 only at value 0, then one
                        # more byte past each
                        # 127 / 32,767 / 8,388,607 /
                        # ... threshold, past four
                        # bytes too (a size past five
                        # belongs only to a base
                        # whose building opcode
                        # already failed, so forking
                        # over it can only widen the
                        # assignments read). A large
                        # coefficient steps over the
                        # small sizes, so the set is
                        # read off the values, not
                        # the offset alone (rounds
                        # 97/100 read it off the
                        # offset, exact only within
                        # two bytes).
                        coefficient, constant = \
                            _affine_form(element)
                        return tuple(sorted({
                            0 if magnitude == 0 else
                            (magnitude.bit_length()
                             + 8) // 8
                            for base in range(1001)
                            for magnitude in (abs(
                                coefficient * base
                                + constant),)}))

                    for size in _sizes(stacks[1][-1]):
                        fork_stacks = [list(s_)
                                       for s_ in stacks]
                        fork_stacks[1].append(
                            _script_num_encode(size))
                        if not _false_result_fails(
                                script, pos,
                                _state=(fork_stacks,
                                        [list(a)
                                         for a in alts],
                                        [list(c)
                                         for c in conds],
                                        [False, alive[1]]),
                                _forks=_forks - 1):
                            return False
                    return True
            if opcode == _OP_IFDUP:
                # Round 89: OP_IFDUP on an element of
                # undecided truthiness (canonical
                # unknown, unknown bytes, depth at
                # offset 0) duplicates it or not, and
                # that is the only unknown: fork over
                # every assignment of the undecided
                # cases, under the round-88 budget, and
                # claim only when every fork necessarily
                # fails the false case. A canonical
                # unknown resolves exactly (b"\x01"
                # duplicated, b"" not); unknown bytes
                # duplicated stay unknown, and their
                # falsy form stays unread; a depth at
                # offset 0 is an unknown positive value
                # duplicated or the zero b"" not.
                undecided = [
                    i for i in range(2)
                    if executing[i] and (
                        (_unknown_element(stacks[i][-1])
                         and not _sentinel_nonzero(
                             stacks[i][-1]))
                        or (isinstance(stacks[i][-1], tuple)
                            and not _affine_never_zero(
                                stacks[i][-1])))]
                if undecided and 1 not in undecided:
                    # Round 114: undecided only in the
                    # true case (round 83); leave it
                    # dead and follow the false case
                    # deterministically in the move
                    # below.
                    alive[0] = False
                    executing[0] = False
                    undecided = []
                if undecided:
                    # Round 114: only the false case
                    # forks (round 111's principle);
                    # the true case is left dead in
                    # each fork instead of doubling
                    # the assignments and the budget.
                    if _forks < 1:
                        # Round 122: no budget for the
                        # OP_IFDUP fork, but it either
                        # underflows on the materialized
                        # element -- the failure the
                        # reading claims either way --
                        # or leaves that element on top,
                        # duplicated or not, over the
                        # stack the restart forgets; an
                        # affine form widens to its
                        # bounded value bounds, its
                        # correlation with the forgotten
                        # base lost.
                        element = stacks[1][-1]
                        _abstract_restart(
                            _Bounded(*_element_bounds(
                                element))
                            if isinstance(element, tuple)
                            else element)
                        continue
                    element = stacks[1][-1]
                    for truthy in (False, True):
                        fork_stacks = [list(s_)
                                       for s_ in stacks]
                        if element is _CANONICAL_UNKNOWN:
                            fork_stacks[1][-1] = (
                                b"\x01" if truthy
                                else b"")
                            if truthy:
                                fork_stacks[1].append(
                                    b"\x01")
                        elif isinstance(element, tuple):
                            fork_stacks[1][-1] = (
                                None if truthy else b"")
                            if truthy:
                                fork_stacks[1].append(
                                    None)
                        elif truthy:  # unknown bytes
                            # Round 104: a digest
                            # duplicated keeps its
                            # exact length (and in
                            # the falsy fork the
                            # all-zero digest left
                            # behind keeps it too).
                            fork_stacks[1].append(element)
                        if not _false_result_fails(
                                script, pos,
                                _state=(fork_stacks,
                                        [list(a)
                                         for a in alts],
                                        [list(c)
                                         for c in conds],
                                        [False, alive[1]]),
                                _forks=_forks - 1):
                            return False
                    return True
            if opcode in (_OP_PICK, _OP_ROLL):
                # Round 83: a known index past the
                # script-number limit, or a known
                # negative index, fails the executing
                # case whatever lies below; an index
                # reaching below the simulated stack
                # claims nothing. Rounds 98-100: a
                # negated affine depth form at
                # offset >= 1 is a
                # necessarily negative index and fails
                # the same way; at offset 0 it is zero
                # or negative and claims nothing.
                negative = [
                    executing[i]
                    and ((isinstance(stacks[i][-1], tuple)
                          and stacks[i][-1][0]
                          .startswith("neg")
                          and stacks[i][-1][1] >= 1)
                         # Round 107: a known-non-zero
                         # negated sentinel is a
                         # necessarily negative index.
                         # Round 110: a bounded index
                         # whose bounds lie wholly below
                         # zero, or at or past the
                         # 1,000-element stack limit,
                         # fails the same way.
                         or (_sentinel_element(
                                 stacks[i][-1])
                             and ((stacks[i][-1].hi
                                   is not None
                                   and stacks[i][-1].hi < 0)
                                  or (stacks[i][-1].lo
                                      is not None
                                      and stacks[i][-1].lo
                                      >= _MAX_STACK_SIZE))))
                    for i in range(2)]
                # Round 104: a digest index is 20 or
                # 32 bytes, past the script-number
                # limit, and fails the same way.
                digest_index = [
                    executing[i]
                    and _digest_length(stacks[i][-1])
                    is not None
                    for i in range(2)]
                if negative[1] or digest_index[1]:
                    return True
                if negative[0] or digest_index[0]:
                    alive[0] = False
                    executing[0] = False
                # Round 112: an unread false-case index
                # forks over the readings _index_options
                # enumerates -- each value landing in
                # the simulated stack, plus one landing
                # below it with unknown bytes picked or
                # rolled up -- under the round-88 budget
                # charged in bits, only the false case
                # forking (round 111). No surviving
                # reading at all fails at the opcode
                # itself. A roll landing below moves one
                # element out of the unknown base, so
                # the base the simulation names drops by
                # one and every affine form already on
                # either stack is rewritten against the
                # smaller base (its offset grows by the
                # coefficient's magnitude, either sign);
                # a pick below copies, leaving the base
                # as it was. An index unread only in
                # the true case leaves it dead instead
                # of blocking the false case.
                if executing[1]:
                    options = _index_options(
                        stacks[1][-1], len(stacks[1]) - 1)
                    if options is not None:
                        values, below_possible = options
                        readings = values + (
                            [None] if below_possible
                            else [])
                        if not readings:
                            return True
                        bits = (len(readings)
                                - 1).bit_length()
                        if bits > _forks:
                            # Round 122: the index fork
                            # passes the remaining
                            # budget, but the opcode
                            # either fails there -- an
                            # illegal index, the failure
                            # the reading claims either
                            # way -- or leaves the picked
                            # or rolled element, unknown
                            # bytes at this widening, over
                            # the stack the restart
                            # forgets.
                            _abstract_restart(None)
                            continue
                        for value in readings:
                            fork_stacks = [
                                list(s) for s in stacks]
                            fork_alts = [
                                list(a) for a in alts]
                            stack = fork_stacks[1]
                            stack.pop()  # the index
                            if value is None:
                                if opcode == _OP_ROLL:
                                    for pile in (
                                            fork_stacks[1],
                                            fork_alts[1]):
                                        for j, element \
                                                in enumerate(
                                                    pile):
                                            if isinstance(
                                                    element,
                                                    tuple):
                                                coeff, _ = \
                                                    _affine_form(
                                                        element)
                                                pile[j] = (
                                                    element[0],
                                                    element[1]
                                                    + abs(
                                                        coeff))
                                stack.append(None)
                            elif opcode == _OP_PICK:
                                stack.append(
                                    stack[-1 - value])
                            else:
                                stack.append(stack.pop(
                                    -1 - value))
                            if not _false_result_fails(
                                    script, pos,
                                    _state=(
                                        fork_stacks,
                                        fork_alts,
                                        [list(c)
                                         for c in conds],
                                        [False, alive[1]]),
                                    _forks=_forks - bits):
                                return False
                        return True
                if executing[0] and (
                        isinstance(stacks[0][-1], tuple)
                        or _unknown_element(stacks[0][-1])):
                    alive[0] = False
                    executing[0] = False
                bad_index = [executing[i] and (
                    len(stacks[i][-1]) > 4
                    or _script_num_decode(stacks[i][-1]) < 0)
                    for i in range(2)]
                if bad_index[1]:
                    return True
                if bad_index[0]:
                    alive[0] = False
                    executing[0] = False
                if executing[1]:
                    # Round 118: a known index reaching
                    # below materializes the elements it
                    # names; an index past the 998 that
                    # can lie below it under the stack
                    # limit (round 112) fails here itself.
                    index = _script_num_decode(stacks[1][-1])
                    if index > _MAX_STACK_SIZE - 2:
                        return True
                    _materialize(1, index + 2)
                if executing[0] and _script_num_decode(
                        stacks[0][-1]) \
                        >= len(stacks[0]) - 1:
                    # Round 112: reaching below only in
                    # the true case leaves it dead.
                    alive[0] = False
                    executing[0] = False
            for i in range(2):
                if not executing[i]:
                    continue
                stack, alt = stacks[i], alts[i]
                if opcode == 0x6D:  # OP_2DROP
                    del stack[-2:]
                elif opcode == 0x6E:  # OP_2DUP
                    stack += stack[-2:]
                elif opcode == 0x6F:  # OP_3DUP
                    stack += stack[-3:]
                elif opcode == 0x70:  # OP_2OVER
                    stack += stack[-4:-2]
                elif opcode == 0x71:  # OP_2ROT
                    stack[-6:] = stack[-4:] + stack[-6:-4]
                elif opcode == 0x72:  # OP_2SWAP
                    stack[-4:] = stack[-2:] + stack[-4:-2]
                elif opcode == _OP_IFDUP:
                    if isinstance(stack[-1], tuple) \
                            or _sentinel_nonzero(stack[-1]) \
                            or _cast_to_bool(stack[-1]):
                        stack.append(stack[-1])
                elif opcode == _OP_DROP:
                    stack.pop()
                elif opcode == _OP_DUP:
                    stack.append(stack[-1])
                elif opcode == 0x77:  # OP_NIP
                    del stack[-2]
                elif opcode == 0x78:  # OP_OVER
                    stack.append(stack[-2])
                elif opcode in (_OP_PICK, _OP_ROLL):
                    index = _script_num_decode(stack.pop())
                    if opcode == _OP_PICK:
                        stack.append(stack[-1 - index])
                    else:
                        stack.append(stack.pop(-1 - index))
                elif opcode == 0x7B:  # OP_ROT
                    stack[-3:] = stack[-2:] + stack[-3:-2]
                elif opcode == 0x7C:  # OP_SWAP
                    stack[-2:] = stack[-1:] + stack[-2:-1]
                elif opcode == 0x7D:  # OP_TUCK
                    stack.insert(-2, stack[-1])
                elif opcode == 0x82:  # OP_SIZE
                    # Round 97: the size of unknown
                    # bytes is unknown bytes; a depth
                    # element's size forked above and
                    # never reaches here executing.
                    stack.append(
                        _CANONICAL_UNKNOWN
                        if stack[-1] is _CANONICAL_UNKNOWN
                        else _script_num_encode(
                            _digest_length(stack[-1]))
                        if _digest_length(stack[-1])
                        is not None
                        else None if stack[-1] is None
                        or _sentinel_element(stack[-1])
                        else _script_num_encode(
                            len(stack[-1])))
                elif opcode == _OP_TOALTSTACK:
                    alt.append(stack.pop())
                else:  # OP_FROMALTSTACK
                    stack.append(alt.pop())
            continue
        if opcode in (_OP_CHECKSIG, _OP_CHECKSIGVERIFY):
            # Round 84: a signature-checking consumer
            # on simulated operands. A known non-empty
            # non-DER signature fails the encoding
            # check where BIP 66 is enforced (the only
            # reading this claim feeds); a check that
            # cannot pass from its bytes -- empty or
            # impossible signature, malformed key,
            # rounds 58-61 -- leaves a known false;
            # any other check leaves an unknown
            # canonical result (round 85), and its
            # VERIFY form may fail or pass, followed
            # on assumed passing like the other
            # placeholder verifiers. A chained check
            # reading such a result as its signature
            # or its key is a known false either way:
            # b"\x01" as a signature is refused by
            # the encoding check, b"" checks false,
            # and neither canonical form is a key
            # that can verify. Round 92: a depth
            # element as either operand reads the
            # same way -- a surviving form's encoding
            # is at most five bytes (round 102), still
            # neither key form and never strict DER:
            # as a key it can
            # never verify, and as a signature it
            # is empty (offset 0, empty base) or
            # non-empty non-DER the encoding check
            # refuses, known non-empty at offset
            # >= 1. Round 104: a digest as the key
            # is 20 or 32 bytes, neither key form,
            # and can never verify; as the
            # signature it can be strict DER, so
            # the check stays undecided there.
            for i in range(2):
                if executing[i]:
                    _materialize(i, 2)
            for i in range(2):
                if not executing[i]:
                    continue
                signature, public_key = (
                    stacks[i][-2], stacks[i][-1])
                del stacks[i][-2:]
                if (isinstance(signature, bytes)
                        and signature
                        and not _strict_der_signature(
                            signature)) or (
                        isinstance(signature, tuple)
                        and _affine_never_zero(signature)) \
                        or _sentinel_nonzero(signature):
                    if i == 1:
                        return True
                    alive[0] = False
                elif signature is _CANONICAL_UNKNOWN \
                        or public_key is _CANONICAL_UNKNOWN \
                        or isinstance(signature, tuple) \
                        or isinstance(public_key, tuple) \
                        or _sentinel_element(signature) \
                        or _sentinel_element(public_key) \
                        or _digest_length(public_key) \
                        is not None \
                        or _checksig_known_false(
                            None if _digest_length(
                                signature) is not None
                            else signature,
                            public_key):
                    if opcode == _OP_CHECKSIGVERIFY:
                        if i == 1:
                            return True
                        alive[0] = False
                    else:
                        stacks[i].append(b"")
                elif opcode == _OP_CHECKSIG:
                    stacks[i].append(_CANONICAL_UNKNOWN)
            continue
        if opcode in (_OP_CHECKMULTISIG,
                      _OP_CHECKMULTISIGVERIFY):
            # Round 119: a key count below the
            # simulated stack (the simulated main
            # stack empty at the consumer) is read by
            # abstraction: either the consumer fails
            # there -- underflow, an illegal count, a
            # refused slot, a false VERIFY result --
            # the failure the reading claims either
            # way, or it pops its 3..43 elements from
            # below the simulation and leaves a
            # canonical unknown result (plain form;
            # the known true at zero signatures is
            # one canonical value) or nothing (VERIFY
            # form, followed on assumed passing), so
            # the simulated main stack restarts from
            # that over the shrunk unknown base.
            # Forking both counts instead would spend
            # the budget on 231 layouts. An affine
            # form on the alt stack names the old
            # base, shrunk by the at least three
            # elements a surviving consumer popped,
            # so it widens to the bounded element
            # that shrink leaves. The true case,
            # whose behaviour the claim never needed
            # (round 83), is left dead.
            if executing[1] and not stacks[1]:
                _abstract_consumer(
                    3, opcode == _OP_CHECKMULTISIGVERIFY)
                continue
            if executing[0] and not stacks[0] \
                    and not executing[1]:
                alive[0] = False
                continue
            # Round 119: a signature count below the
            # simulated stack, under a known key
            # count, is located exactly by the
            # layout, so it materializes like round
            # 118's slots and the round-111 fork
            # below reads it over its legal values.
            for i in range(2):
                if executing[i] and stacks[i] \
                        and isinstance(stacks[i][-1],
                                       bytes) \
                        and len(stacks[i][-1]) <= 4:
                    keys = _script_num_decode(
                        stacks[i][-1])
                    if 0 <= keys <= _MAX_MULTISIG_KEYS \
                            and len(stacks[i]) \
                            < keys + 2:
                        _materialize(i, keys + 2)
            # Round 120: a key count simulated as
            # unknown bytes, a bounded element or an
            # affine form, with its layout below the
            # simulation, forked both counts (round
            # 111) and exhausted the budget at large
            # key counts -- five bits for the keys,
            # then up to five more for the signature
            # count its layout locates -- although
            # round 119's abstraction reads the same
            # consumer without forking either count.
            # Where the two forks together would pass
            # the budget, read it that way instead:
            # the consumer either fails there, the
            # failure the reading claims either way,
            # or pops its keys + signatures + 3
            # elements (at least the smallest legal
            # key count plus three) and leaves a
            # canonical unknown result (plain form)
            # or nothing (VERIFY form, followed on
            # assumed passing), so the simulated main
            # stack restarts from that over the
            # shrunk unknown base, the simulated
            # elements it may or may not have popped
            # forgotten into that base -- a widening,
            # never a narrowing. An affine form on
            # the alt stack widens to the bounded
            # element the at-least-that shrink
            # leaves, as in round 119. Where the
            # forks fit the budget they still run,
            # keeping their narrower reading, and
            # where every layout fails at the
            # signature count the fork still claims
            # that failure itself. The true case is
            # left dead (round 83).
            if executing[1] and stacks[1]:
                key_options = _count_options(
                    stacks[1][-1], _MAX_MULTISIG_KEYS)
                if key_options:
                    worst_sig_bits = 0
                    surviving_layout = False
                    for keys in key_options:
                        index = len(stacks[1]) - 2 - keys
                        if index < 0:
                            surviving_layout = True
                            worst_sig_bits = max(
                                worst_sig_bits,
                                keys.bit_length())
                            continue
                        sig_element = stacks[1][index]
                        if sig_element \
                                is _CANONICAL_UNKNOWN:
                            surviving_layout = True
                            worst_sig_bits = max(
                                worst_sig_bits, 1)
                            continue
                        sig_options = _count_options(
                            sig_element, keys)
                        if sig_options is None \
                                or sig_options:
                            surviving_layout = True
                        if sig_options:
                            worst_sig_bits = max(
                                worst_sig_bits,
                                (len(sig_options) - 1)
                                .bit_length())
                    key_bits = (len(key_options) - 1) \
                        .bit_length()
                    if surviving_layout and key_bits \
                            + worst_sig_bits > _forks:
                        _abstract_consumer(
                            min(key_options) + 3,
                            opcode
                            == _OP_CHECKMULTISIGVERIFY)
                        continue
            # Round 91: a count that is a canonical
            # unknown result is 0 or 1, and that is the
            # only unknown: fork over every assignment
            # of the undecided cases, under the round-88
            # budget, and claim only when every fork
            # necessarily fails the false case. The key
            # count (the top element) resolves first;
            # resuming at this opcode then locates the
            # signature count under the resolved layout
            # and forks it the same way, so both counts
            # canonical fork in turn. A count of unknown
            # bytes stays unread below; a depth-element
            # count is read there where its offset alone
            # puts it past the legal range (round 93).
            undecided = []
            for i in range(2):
                if not executing[i] or not stacks[i]:
                    continue
                if stacks[i][-1] is _CANONICAL_UNKNOWN:
                    undecided.append(
                        (i, len(stacks[i]) - 1))
                    continue
                keys_element = stacks[i][-1]
                if isinstance(keys_element, bytes) \
                        and len(keys_element) <= 4:
                    keys = _script_num_decode(
                        keys_element)
                    if 0 <= keys <= _MAX_MULTISIG_KEYS \
                            and len(stacks[i]) >= keys + 2:
                        index = len(stacks[i]) - 2 - keys
                        if stacks[i][index] \
                                is _CANONICAL_UNKNOWN:
                            undecided.append((i, index))
            # Round 114: only the false case forks
            # (round 111's principle, applied to the
            # three fork sites that still forked both
            # cases); a canonical count undecided only
            # in the true case falls through to the
            # outcome reading below, which leaves that
            # case dead, instead of spending budget on
            # assignments the claim never needed.
            false_undecided = [
                index for i, index in undecided if i == 1]
            if false_undecided:
                index = false_undecided[0]
                if _forks < 1:
                    # Round 121: no budget for the
                    # canonical fork, but the consumer
                    # is still read by abstraction
                    # (rounds 119-120) instead of
                    # claiming nothing: a canonical key
                    # count pops at least three elements
                    # surviving, a canonical signature
                    # count under a known key count at
                    # least keys + 3.
                    _abstract_consumer(
                        3 if index == len(stacks[1]) - 1
                        else _script_num_decode(
                            stacks[1][-1]) + 3,
                        opcode == _OP_CHECKMULTISIGVERIFY)
                    continue
                for value in (b"", b"\x01"):
                    fork_stacks = [list(s_)
                                   for s_ in stacks]
                    fork_stacks[1][index] = value
                    if not _false_result_fails(
                            script, pos - 1,
                            _state=(fork_stacks,
                                    [list(a) for a in alts],
                                    [list(c) for c in conds],
                                    [False, alive[1]]),
                            _forks=_forks - 1):
                        return False
                return True
            # Round 111: a false-case count that is
            # unknown bytes, bounded or affine, crossing
            # the legal values, forks over every legal
            # value it can hold (see _count_options);
            # values outside the legal range fail at
            # this opcode itself. The key count resolves
            # first; resuming at this opcode then locates
            # the signature count under the resolved
            # layout and forks it the same way. Only the
            # false case forks -- the claim is its
            # necessary failure (round 83), so the true
            # case is left dead in each fork rather than
            # multiplied through the assignments. The
            # round-88 budget is charged in bits, so a
            # 21-value key count spends five of the six.
            # Round 113: an empty option list is not no
            # fork but no surviving reading at all -- an
            # affine form stepping over the whole legal
            # range (32*base-1 as a key count) holds no
            # value this opcode survives, so it fails
            # here itself, at no budget cost, exactly as
            # round 112's index with no surviving
            # reading does.
            if executing[1] and stacks[1]:
                fork = None
                options = _count_options(
                    stacks[1][-1], _MAX_MULTISIG_KEYS)
                if options == []:
                    return True
                if options:
                    fork = (len(stacks[1]) - 1, options)
                elif options is None and isinstance(
                        stacks[1][-1], bytes) \
                        and len(stacks[1][-1]) <= 4:
                    keys = _script_num_decode(
                        stacks[1][-1])
                    if 0 <= keys <= _MAX_MULTISIG_KEYS \
                            and len(stacks[1]) >= keys + 2:
                        index = len(stacks[1]) - 2 - keys
                        options = _count_options(
                            stacks[1][index], keys)
                        if options == []:
                            return True
                        if options:
                            fork = (index, options)
                if fork is not None:
                    index, options = fork
                    bits = (len(options) - 1).bit_length()
                    if bits > _forks:
                        # Round 121: the count fork alone
                        # passes the remaining budget --
                        # a signature count below (or
                        # simulated as unknown bytes, a
                        # bounded element or an affine
                        # form) under a known large key
                        # count, after earlier forks spent
                        # part of it, round 120's stated
                        # limit -- but the consumer is
                        # still read by abstraction
                        # (rounds 119-120) instead of
                        # claiming nothing. A surviving
                        # consumer pops at least the
                        # smallest legal count's layout:
                        # min(options) + 3 for a key
                        # count, keys + min(options) + 3
                        # for a signature count under a
                        # known key count. Where the fork
                        # fits it still runs above,
                        # keeping its narrower reading.
                        _abstract_consumer(
                            min(options) + 3
                            if index == len(stacks[1]) - 1
                            else _script_num_decode(
                                stacks[1][-1])
                            + min(options) + 3,
                            opcode
                            == _OP_CHECKMULTISIGVERIFY)
                        continue
                    for value in options:
                        fork_stacks = [list(s_)
                                       for s_ in stacks]
                        fork_stacks[1][index] = \
                            _script_num_encode(value)
                        if not _false_result_fails(
                                script, pos - 1,
                                _state=(
                                    fork_stacks,
                                    [list(a) for a in alts],
                                    [list(c) for c in conds],
                                    [False, alive[1]]),
                                _forks=_forks - bits):
                            return False
                    return True
            # Round 86: a multisig consumer on simulated
            # operands, read per case like round 84's
            # check. Both counts simulated constants pop
            # exactly dummy + signatures + counts + keys;
            # a count that is unknown bytes, or operands
            # reaching below the simulated stack, claims
            # nothing. Round 93: a depth element as a
            # count is the unknown base (never negative)
            # plus its offset, so a key count at offset
            # >= 21 necessarily exceeds the 20-key limit
            # and a signature count at an offset past
            # the known key count necessarily exceeds
            # it; either fails execution whatever the
            # base, while an offset leaving a legal
            # value for some base stays unread.
            # Round 92: a depth element in
            # a signature or key slot is read like
            # the canonical unknown result -- at
            # most two bytes whatever the unknown
            # base (the 1,000-element stack limit),
            # so as a key it can never verify and
            # as a signature it is empty or
            # non-empty non-DER, known non-empty
            # at offset >= 1. A count past the 4-byte
            # script-number limit, a key count outside
            # 0..20, or a signature count outside
            # 0..keys fails the executing case. A
            # required signature that cannot match --
            # known impossible bytes, or a canonical
            # unknown result (b"\x01" refused by the
            # encoding check where reached, b"" unable
            # to match) -- or fewer possibly-matching
            # keys than signatures required (a canonical
            # result as a key can never verify) makes
            # the consumer's result a known false; a
            # known non-empty non-DER slot does the
            # same, and in the VERIFY form, or as the
            # plain form's first slot, it fails the
            # case outright: reached, the encoding
            # check refuses it; unreached, an earlier
            # signature failed to match, leaving the
            # false result the VERIFY form refuses.
            # Any other consumer leaves an unknown
            # canonical result (a known true when no
            # signatures are required), and its VERIFY
            # form may fail or pass, followed on
            # assumed passing like the other placeholder
            # verifiers.
            outcomes = []
            for i in range(2):
                if not executing[i]:
                    outcomes.append(None)
                    continue
                stack = stacks[i]
                if not stack:
                    outcomes.append("unread")
                    continue
                keys_element = stack[-1]
                if isinstance(keys_element, tuple):
                    # Rounds 98-100: a negated affine
                    # form at offset >= 1 is a
                    # necessarily negative count, and
                    # a positive affine form past the
                    # key limit at offset alone is
                    # over it whatever the base.
                    outcomes.append(
                        "fail" if (
                            not keys_element[0]
                            .startswith("neg")
                            and keys_element[1]
                            > _MAX_MULTISIG_KEYS)
                        or (keys_element[0]
                            .startswith("neg")
                            and keys_element[1] >= 1)
                        else "unread")
                    continue
                if _digest_length(keys_element) \
                        is not None:
                    # Round 104: a digest count is
                    # past the four-byte limit.
                    outcomes.append("fail")
                    continue
                if _sentinel_element(keys_element) and (
                        (keys_element.hi is not None
                         and keys_element.hi < 0)
                        or (keys_element.lo is not None
                            and keys_element.lo
                            > _MAX_MULTISIG_KEYS)):
                    # Round 107: a known-non-zero
                    # negated sentinel is a necessarily
                    # negative count. Round 110: a
                    # bounded count whose bounds lie
                    # wholly outside 0..20 fails the
                    # same way.
                    outcomes.append("fail")
                    continue
                if _unknown_element(keys_element):
                    outcomes.append("unread")
                    continue
                if len(keys_element) > 4:
                    outcomes.append("fail")
                    continue
                keys = _script_num_decode(keys_element)
                if keys < 0 or keys > _MAX_MULTISIG_KEYS:
                    outcomes.append("fail")
                    continue
                if len(stack) < keys + 2:
                    outcomes.append("unread")
                    continue
                sigs_element = stack[-2 - keys]
                if isinstance(sigs_element, tuple):
                    outcomes.append(
                        "fail" if (
                            not sigs_element[0]
                            .startswith("neg")
                            and sigs_element[1] > keys)
                        or (sigs_element[0]
                            .startswith("neg")
                            and sigs_element[1] >= 1)
                        else "unread")
                    continue
                if _digest_length(sigs_element) \
                        is not None:
                    outcomes.append("fail")
                    continue
                if _sentinel_element(sigs_element) and (
                        (sigs_element.hi is not None
                         and sigs_element.hi < 0)
                        or (sigs_element.lo is not None
                            and sigs_element.lo > keys)):
                    # Round 107: a known-non-zero
                    # negated sentinel is a necessarily
                    # negative count. Round 110: a
                    # bounded count whose bounds lie
                    # wholly outside 0..keys fails the
                    # same way.
                    outcomes.append("fail")
                    continue
                if _unknown_element(sigs_element):
                    outcomes.append("unread")
                    continue
                if len(sigs_element) > 4:
                    outcomes.append("fail")
                    continue
                sigs = _script_num_decode(sigs_element)
                if sigs < 0 or sigs > keys:
                    outcomes.append("fail")
                    continue
                needed = keys + sigs + 3
                if len(stack) < needed:
                    # Round 118: the dummy, signature
                    # and key slots below the simulated
                    # stack are unknown bytes; either
                    # they are not there and the opcode
                    # underflows, or the consumer runs
                    # on placeholders.
                    _materialize(i, needed)
                signatures = stack[-needed + 1:
                                   -needed + 1 + sigs]
                keys_elements = stack[-1 - keys:-1] \
                    if keys else []
                non_der = [
                    (isinstance(sig, bytes) and sig
                     and not _strict_der_signature(sig))
                    or (isinstance(sig, tuple)
                        and _affine_never_zero(sig))
                    or _sentinel_nonzero(sig)
                    for sig in signatures]
                known_false = sigs > 0 and (
                    any(non_der)
                    or any(sig is _CANONICAL_UNKNOWN
                           or isinstance(sig, tuple)
                           or _sentinel_element(sig)
                           or (_digest_length(sig)
                               is None
                               and not
                               _signature_form_possible(
                                   sig))
                           for sig in signatures)
                    or sum(element is None
                           or (isinstance(element, bytes)
                               and _pubkey_form_possible(
                                   element))
                           for element in keys_elements)
                    < sigs)
                if known_false and (
                        opcode == _OP_CHECKMULTISIGVERIFY
                        or non_der[:1] == [True]):
                    outcomes.append("fail")
                    continue
                outcomes.append((needed, sigs, known_false))
            if outcomes[1] == "fail":
                return True
            if outcomes[1] == "unread":
                return False
            if outcomes[0] == "unread":
                # Round 111: unread only in the true
                # case, whose behaviour the claim never
                # needed (round 83); leave it dead and
                # follow the false case on.
                alive[0] = False
                executing[0] = False
            for i in range(2):
                if not executing[i]:
                    continue
                if outcomes[i] == "fail":
                    alive[0] = False
                    continue
                needed, sigs, known_false = outcomes[i]
                del stacks[i][-needed:]
                if opcode == _OP_CHECKMULTISIG:
                    stacks[i].append(
                        b"\x01" if sigs == 0 else
                        b"" if known_false else
                        _CANONICAL_UNKNOWN)
            continue
        return False
    return False


def _known_stack_step(opcode: int, pushed, main: list,
                      alt: list,
                      nulldummy_enforced: bool = False,
                      dersig_enforced: bool = False,
                      cltv_enforced: bool = False,
                      csv_enforced: bool = False,
                      tx_version=None, tx_locktime=None,
                      input_sequence=None,
                      sighash_single_bug: bool = False,
                      false_result_fails=False):
    """Apply one necessarily-executed opcode to the known stacks.

    `main` / `alt` hold known elements as bytes and unknown
    results (signature, hash of an unknown) as None; their
    lengths are the exact depths. Returns
    (violation, still_known):
    a description when the known values make execution
    fail necessarily, and False once depth or values stop
    being decidable here (a CHECKMULTISIG form with an
    unknown count, OP_IFDUP on an unknown top;
    conditionals are the caller's round-55 execution-state
    tracking and never reach this step). Round 56: a
    CHECKMULTISIG form with both counts known pops
    exactly keys + signatures + 3, keeps the contents
    below, and pushes a known true when no signatures
    are required, an unknown placeholder otherwise (the
    VERIFY form pushes nothing). Round 57: a hash opcode
    on a known element leaves the known digest; only a
    hash of an unknown element is a placeholder. Round
    58: a signature check that cannot pass -- a known
    empty signature, or a known malformed public key --
    leaves a known false (its VERIFY form fails
    necessarily), and so does a known-count multisig
    form with a known empty required signature or too
    few possibly-matching keys. Round 59: a known
    off-curve public key (no such point) reads the
    same way. Round 60: so does a hybrid key whose
    header parity disagrees with its y coordinate.
    Round 61: a known signature that cannot verify
    from its own bytes -- shorter than 9 bytes, or
    strict-DER with r or s outside [1, n - 1] -- reads
    the same way, in the check and in a known-count
    multisig form's required signatures. Round 62:
    where `nulldummy_enforced` (BIP 147 read from
    the pinned chain and claimed height by the
    caller), a known-count form whose known dummy
    element is not the empty byte array fails
    execution immediately. Round 63: where
    `cltv_enforced` / `csv_enforced` (BIPs 65/112,
    read the same way), a timelock peek on an empty
    stack, or on a known argument longer than the
    5-byte script-number limit or negative, fails
    execution; the peek itself pops nothing. Round 64:
    the comparisons follow, against `tx_locktime` and
    `input_sequence` (CLTV: lock type, argument past
    nLockTime, final sequence -- the last binding an
    unknown top too) and `tx_version` and
    `input_sequence` (CSV: a disable-flagged argument
    checks nothing; otherwise version below 2, a
    disable-flagged sequence, a relative-type mismatch
    or a masked argument past the masked sequence
    fails). Round 65: where `dersig_enforced`
    (BIP 66, read the same way), a known non-empty
    signature that is not strict DER fails execution
    immediately -- a script error, not a recoverable
    known false -- in a signature check and as the
    first required signature of a known-count
    multisig form (later slots may never be reached
    by the matching loop, so in the plain form they
    stay placeholders); the empty signature is
    exempt and stays a known false. Round 74: in
    the CHECKMULTISIGVERIFY form every slot reads
    the same way, because a later non-DER slot is
    either reached and refused by the encoding
    check or unreached only because an earlier
    signature failed to match, leaving the false
    result the VERIFY refuses. Rounds 75-83: the
    plain form whose following bytes necessarily
    fail on its false result (`false_result_fails`,
    read by the
    caller off the next opcodes in the same
    necessarily-executed branch: an immediate
    OP_VERIFY, a unary run ending in OP_VERIFY, an
    exactly simulated consumer against a pushed
    small or data-pushed constant, or stack moves
    simulated on a known stack seeded with the
    result) reads the same
    way for the same either-way reason; a plain form
    whose result anything else consumes keeps the
    first-slot reading. Round 66: where `sighash_single_bug` (this
    input's index has no corresponding output, read
    by the caller from the anchor transaction), a
    known strict-DER SIGHASH_SINGLE signature against
    a known real-point key is decided exactly against
    the constant legacy sighash 1 -- a known true or
    a known false, not a placeholder -- and a
    known-count multisig form whose required
    signature is one that matches no known key (all
    keys known) is a known false.
    Assumes the caller's minimum-depth check already
    passed, so the minimum-depth forms find their elements
    except where OP_IFDUP on a known false top made the
    exact depth smaller.
    """
    if pushed is not None:
        main.append(pushed)
        return None, True
    if opcode == 0x00:
        main.append(b"")
    elif opcode == 0x4F:
        main.append(b"\x81")
    elif 0x51 <= opcode <= _OP_16:
        main.append(bytes([opcode - 0x50]))
    elif opcode in (_OP_IF, _OP_NOTIF):
        return None, False
    elif opcode == _OP_VERIFY:
        top = main.pop()
        if top is not None and not _cast_to_bool(top):
            return ("carries OP_VERIFY (0x69) on a known "
                    "false top element, which fails script "
                    "execution"), True
    elif opcode == _OP_TOALTSTACK:
        alt.append(main.pop())
    elif opcode == _OP_FROMALTSTACK:
        main.append(alt.pop())
    elif opcode == 0x6D:  # OP_2DROP
        del main[-2:]
    elif opcode == 0x6E:  # OP_2DUP
        main.extend(main[-2:])
    elif opcode == 0x6F:  # OP_3DUP
        main.extend(main[-3:])
    elif opcode == 0x70:  # OP_2OVER
        main.extend(main[-4:-2])
    elif opcode == 0x71:  # OP_2ROT
        main[-6:] = main[-4:] + main[-6:-4]
    elif opcode == 0x72:  # OP_2SWAP
        main[-4:] = main[-2:] + main[-4:-2]
    elif opcode == _OP_IFDUP:
        if main[-1] is None:
            return None, False
        if _cast_to_bool(main[-1]):
            main.append(main[-1])
    elif opcode == _OP_DEPTH:
        main.append(_script_num_encode(len(main)))
    elif opcode == _OP_DROP:
        main.pop()
    elif opcode == _OP_DUP:
        main.append(main[-1])
    elif opcode == 0x77:  # OP_NIP
        del main[-2]
    elif opcode == 0x78:  # OP_OVER
        main.append(main[-2])
    elif opcode in (_OP_PICK, _OP_ROLL):
        name = "OP_PICK" if opcode == _OP_PICK else "OP_ROLL"
        index_element = main.pop()
        violation = _numeric_operand_violation(
            name, opcode, index_element)
        if violation:
            return violation, True
        if index_element is None:
            # Depth stays exact; the copied/moved element
            # is unknown, and OP_ROLL removes one element
            # whose position is unknown, so only OP_PICK
            # keeps tracking.
            if opcode == _OP_PICK:
                main.append(None)
                return None, True
            return None, False
        index = _script_num_decode(index_element)
        if index < 0 or index >= len(main):
            return (f"carries {name} (0x{opcode:02x}) with a "
                    f"known index {index}, but only "
                    f"{len(main)} element"
                    f"{'s' if len(main) != 1 else ''} below "
                    "it, which fails script execution"), True
        if opcode == _OP_PICK:
            main.append(main[-1 - index])
        else:
            main.append(main.pop(-1 - index))
    elif opcode == 0x7B:  # OP_ROT
        main[-3:] = main[-2:] + main[-3:-2]
    elif opcode == 0x7C:  # OP_SWAP
        main[-2:] = main[-1:] + main[-2:-1]
    elif opcode == 0x7D:  # OP_TUCK
        main.insert(-2, main[-1])
    elif opcode == 0x82:  # OP_SIZE
        top = main[-1]
        main.append(None if top is None
                    else _script_num_encode(len(top)))
    elif opcode in (_OP_EQUAL, _OP_EQUALVERIFY):
        second, first = main.pop(), main.pop()
        name = ("OP_EQUAL" if opcode == _OP_EQUAL
                else "OP_EQUALVERIFY")
        if first is not None and second is not None:
            if opcode == _OP_EQUALVERIFY and first != second:
                return (f"carries {name} (0x{opcode:02x}) on "
                        "known unequal operands, which fails "
                        "script execution"), True
            if opcode == _OP_EQUAL:
                main.append(b"\x01" if first == second else b"")
        elif opcode == _OP_EQUAL:
            main.append(None)
    elif opcode in _UNARY_NUMERIC_OPCODES:
        name = _UNARY_NUMERIC_OPCODES[opcode]
        element = main.pop()
        violation = _numeric_operand_violation(
            name, opcode, element)
        if violation:
            return violation, True
        if element is None:
            main.append(None)
        else:
            value = _script_num_decode(element)
            result = {0x8B: value + 1, 0x8C: value - 1,
                      0x8F: -value, 0x90: abs(value),
                      0x91: int(value == 0),
                      0x92: int(value != 0)}[opcode]
            main.append(_script_num_encode(result))
    elif opcode in _BINARY_NUMERIC_OPCODES:
        name = _BINARY_NUMERIC_OPCODES[opcode]
        second, first = main.pop(), main.pop()
        for element in (first, second):
            violation = _numeric_operand_violation(
                name, opcode, element)
            if violation:
                return violation, True
        if first is None or second is None:
            if opcode != 0x9D:  # not OP_NUMEQUALVERIFY
                main.append(None)
        else:
            a = _script_num_decode(first)
            b = _script_num_decode(second)
            if opcode == 0x9D and a != b:
                return (f"carries {name} (0x{opcode:02x}) on "
                        f"known unequal operands {a} and {b}, "
                        "which fails script execution"), True
            if opcode != 0x9D:
                result = {
                    0x93: a + b, 0x94: a - b,
                    0x9A: int(a != 0 and b != 0),
                    0x9B: int(a != 0 or b != 0),
                    0x9C: int(a == b), 0x9E: int(a != b),
                    0x9F: int(a < b), 0xA0: int(a > b),
                    0xA1: int(a <= b), 0xA2: int(a >= b),
                    0xA3: min(a, b), 0xA4: max(a, b)}[opcode]
                main.append(_script_num_encode(result))
    elif opcode == _OP_WITHIN:
        maximum, minimum, value = (main.pop(), main.pop(),
                                   main.pop())
        for element in (value, minimum, maximum):
            violation = _numeric_operand_violation(
                "OP_WITHIN", opcode, element)
            if violation:
                return violation, True
        if None in (value, minimum, maximum):
            main.append(None)
        else:
            x = _script_num_decode(value)
            lo = _script_num_decode(minimum)
            hi = _script_num_decode(maximum)
            main.append(b"\x01" if lo <= x < hi else b"")
    elif opcode in _HASH_OPCODES:
        # Round 57: the digest of a known element is
        # known -- run the hash. Only a hash of an
        # unknown element stays a placeholder.
        if main[-1] is not None:
            main[-1] = _hash_opcode_digest(opcode, main[-1])
    elif opcode in (_OP_CHECKSIG, _OP_CHECKSIGVERIFY):
        # Rounds 58-61: a signature that cannot verify
        # from its own bytes, or a malformed, off-curve
        # or parity-mismatched hybrid public key,
        # cannot verify, so the result is a known false
        # and the VERIFY form fails here.
        signature, public_key = main[-2], main[-1]
        # Round 65: BIP 66 encoding is checked before
        # the key is even read, and failure is a
        # script error whatever follows.
        if (dersig_enforced and signature
                and not _strict_der_signature(signature)):
            name = ("OP_CHECKSIG"
                    if opcode == _OP_CHECKSIG
                    else "OP_CHECKSIGVERIFY")
            return (f"carries {name} (0x{opcode:02x}) "
                    "on a known non-empty signature "
                    "that is not strict DER, which the "
                    "strict-DER rule (BIP 66) refuses "
                    "where it is enforced, failing "
                    "script execution"), True
        del main[-2:]
        # Round 66: with no corresponding output the
        # legacy SIGHASH_SINGLE sighash is the constant
        # 1, so a known strict-DER such signature
        # against a known real-point key decides
        # exactly, true or false.
        single_result = (
            _single_bug_signature_result(signature,
                                         public_key)
            if sighash_single_bug else None)
        if _checksig_known_false(signature, public_key) \
                or single_result is False:
            if signature == b"":
                reason = "an empty signature"
            elif single_result is False:
                reason = ("a SIGHASH_SINGLE signature "
                          "with no corresponding output "
                          "that does not verify against "
                          "the known legacy sighash 1")
            elif not _signature_form_possible(signature):
                reason = ("a signature that cannot verify "
                          "in any era")
            else:
                reason = ("a malformed, off-curve or "
                          "parity-mismatched hybrid "
                          "public key")
            if opcode == _OP_CHECKSIGVERIFY:
                return ("carries OP_CHECKSIGVERIFY "
                        f"(0x{opcode:02x}) on {reason}, "
                        "which cannot verify and fails "
                        "script execution"), True
            main.append(b"")
        elif opcode == _OP_CHECKSIG:
            main.append(b"\x01" if single_result else None)
    elif opcode in (_OP_CHECKMULTISIG,
                    _OP_CHECKMULTISIGVERIFY):
        name = ("OP_CHECKMULTISIG"
                if opcode == _OP_CHECKMULTISIG
                else "OP_CHECKMULTISIGVERIFY")
        keys_element = main[-1]
        violation = _numeric_operand_violation(
            name, opcode, keys_element)
        if violation:
            return violation, True
        if keys_element is not None:
            keys = _script_num_decode(keys_element)
            if keys < 0 or keys > _MAX_MULTISIG_KEYS:
                return (f"carries {name} (0x{opcode:02x}) "
                        f"with a known key count {keys}, "
                        f"outside 0..{_MAX_MULTISIG_KEYS}, "
                        "which fails script execution"), True
            if len(main) < keys + 2:
                return (f"carries {name} (0x{opcode:02x}) "
                        f"with a known key count {keys}, "
                        f"needing at least {keys + 2} "
                        "elements for the keys and both "
                        f"counts, but exactly {len(main)} "
                        "can be there, a guaranteed stack "
                        "underflow that fails script "
                        "execution"), True
            sigs_element = main[-2 - keys]
            violation = _numeric_operand_violation(
                name, opcode, sigs_element)
            if violation:
                return violation, True
            if sigs_element is not None:
                sigs = _script_num_decode(sigs_element)
                if sigs < 0 or sigs > keys:
                    return (f"carries {name} "
                            f"(0x{opcode:02x}) with a known "
                            f"signature count {sigs} against "
                            f"a known key count {keys}, "
                            "which fails script "
                            "execution"), True
                needed = keys + sigs + 3
                if len(main) < needed:
                    return (f"carries {name} "
                            f"(0x{opcode:02x}) with known "
                            f"counts of {sigs} signature"
                            f"{'s' if sigs != 1 else ''} and "
                            f"{keys} key"
                            f"{'s' if keys != 1 else ''}, "
                            f"needing {needed} elements "
                            "including both counts and the "
                            f"dummy, but exactly {len(main)} "
                            "can be there, a guaranteed "
                            "stack underflow that fails "
                            "script execution"), True
                # Round 56: both counts known, so the pop
                # count is exact and the contents below
                # survive. No signatures required means
                # the matching loop never runs and the
                # result is a known true; otherwise it is
                # an unknown placeholder. The VERIFY form
                # pushes nothing -- if its check fails the
                # script fails there either way.
                # Rounds 58-61: a required signature
                # that cannot verify from its own bytes
                # (round 61; empty included) can never
                # match, and
                # neither can a malformed, off-curve or
                # parity-mismatched hybrid key, so with
                # an empty
                # required signature or fewer possibly-
                # matching keys than signatures required
                # the form's result is a known false and
                # its VERIFY form fails here.
                # Round 62: BIP 147 NULLDUMMY, where
                # enforced, requires the dummy element
                # -- the deepest of the needed
                # elements -- to be empty; a known
                # non-empty dummy fails immediately,
                # whatever the signatures and keys do.
                dummy = main[-needed]
                if (nulldummy_enforced
                        and dummy is not None and dummy):
                    return (f"carries {name} "
                            f"(0x{opcode:02x}) with a "
                            "known non-empty dummy "
                            "element, which the "
                            "NULLDUMMY rule (BIP 147) "
                            "refuses where it is "
                            "enforced, failing script "
                            "execution"), True
                signatures = main[-needed + 1:
                                  -needed + 1 + sigs]
                keys_elements = main[-1 - keys:-1]
                # Round 65: BIP 66 encoding-checks the
                # first required signature before any
                # matching; later slots are reached
                # only if the previous signature
                # matched, which is undecidable here.
                # Round 74: in the VERIFY form every
                # slot is decidable anyway. Rounds
                # 75-86: so is the plain form whose
                # following opcodes necessarily fail
                # on its false result -- they execute
                # in the same branch, so an unreached
                # later slot still leaves the false
                # result they refuse (round 83: the
                # true result need not succeed). A later
                # non-DER signature is either reached
                # -- every earlier signature matched,
                # so the encoding check runs and
                # refuses it -- or never reached
                # because an earlier signature failed
                # to match the remaining keys, so the
                # form's result is false and the
                # following code fails on it. Either
                # way the
                # script fails where BIP 66 is
                # enforced; the plain form keeps
                # round 65's first-slot reading,
                # because its false result can be
                # negated and the later slot may
                # never be encoding-checked.
                # Round 210: the lookahead may arrive as a
                # callable, and is asked only where its answer
                # can change a slot -- strict DER enforced and
                # a known non-empty non-DER signature past the
                # first.  It used to be simulated for every
                # plain multisig, 0-of-0 forms included, whose
                # slots no answer could widen.  Same slots,
                # same refusal, either way.
                dersig_slots = (
                    signatures
                    if opcode == _OP_CHECKMULTISIGVERIFY
                    or (dersig_enforced
                        and any(sig and not _strict_der_signature(sig)
                                for sig in signatures[1:])
                        and (false_result_fails()
                             if callable(false_result_fails)
                             else false_result_fails))
                    else signatures[:1])
                for slot, sig in enumerate(dersig_slots):
                    if (dersig_enforced and sig
                            and not _strict_der_signature(
                                sig)):
                        return (f"carries {name} "
                                f"(0x{opcode:02x}) whose "
                                "required signature in "
                                f"slot {slot + 1} is "
                                "known, non-empty and "
                                "not strict DER, which "
                                "the strict-DER rule "
                                "(BIP 66) refuses where "
                                "it is enforced"
                                + (" -- reached, the "
                                   "encoding check "
                                   "refuses it; unreached, "
                                   "an earlier signature "
                                   "failed to match and "
                                   "the following code "
                                   "necessarily fails on "
                                   "the false result"
                                   if slot else "")
                                + ", failing script "
                                "execution"), True
                # Round 66: a required SIGHASH_SINGLE
                # signature with no corresponding output
                # that matches no key -- every key known,
                # so none is left it could match -- can
                # never be matched by the loop.
                single_unmatched = (
                    sighash_single_bug
                    and all(key is not None
                            for key in keys_elements)
                    and any(
                        _is_single_bug_signature(sig)
                        and not any(
                            _single_bug_signature_result(
                                sig, key)
                            for key in keys_elements)
                        for sig in signatures)
                    if keys_elements else False)
                known_false = sigs > 0 and (
                    any(not _signature_form_possible(sig)
                        for sig in signatures)
                    or single_unmatched
                    or sum(_pubkey_form_possible(key)
                           for key in keys_elements)
                    < sigs)
                del main[-needed:]
                if known_false:
                    if opcode == _OP_CHECKMULTISIGVERIFY:
                        return (f"carries {name} "
                                f"(0x{opcode:02x}) that "
                                "cannot pass -- a required "
                                "signature that cannot "
                                "verify or too few possibly-"
                                "matching keys -- which "
                                "fails script execution"), True
                    main.append(b"")
                elif opcode == _OP_CHECKMULTISIG:
                    main.append(b"\x01" if sigs == 0
                                else None)
                return None, True
        return None, False
    elif opcode in (0xB1, 0xB2):
        # Rounds 63-64: the timelock peeks. Unenforced
        # they are NOP2 / NOP3 and read nothing; enforced
        # (BIP 65 / BIP 112, era read by the caller)
        # each fails on an empty stack or a known
        # argument past the 5-byte script-number limit
        # or negative, and then on the comparison
        # against the transaction fields the caller
        # threads in. The argument stays on the stack.
        enforced = (cltv_enforced if opcode == 0xB1
                    else csv_enforced)
        if enforced:
            name = ("OP_CHECKLOCKTIMEVERIFY"
                    if opcode == 0xB1
                    else "OP_CHECKSEQUENCEVERIFY")
            if not main:
                return (f"carries {name} "
                        f"(0x{opcode:02x}) on an empty "
                        "main stack, which fails script "
                        "execution"), True
            top = main[-1]
            if top is not None and len(top) > 5:
                return (f"carries {name} "
                        f"(0x{opcode:02x}) on a known "
                        f"{len(top)}-byte argument, past "
                        "the 5-byte script-number limit "
                        "for a timelock argument, which "
                        "fails script execution"), True
            value = (_script_num_decode(top)
                     if top is not None else None)
            if value is not None and value < 0:
                return (f"carries {name} "
                        f"(0x{opcode:02x}) on a known "
                        f"negative argument {value}, "
                        "which fails script "
                        "execution"), True
            if opcode == 0xB1:
                # BIP 65 against nLockTime and this
                # input's sequence. A final sequence
                # fails whatever the argument is, so
                # it binds an unknown top element too.
                if input_sequence == 0xFFFFFFFF:
                    return (f"carries {name} "
                            f"(0x{opcode:02x}) on an "
                            "input whose sequence is "
                            "final (0xffffffff), which "
                            "switches nLockTime off and "
                            "fails script execution"), True
                if value is not None \
                        and tx_locktime is not None:
                    if (value < _LOCKTIME_THRESHOLD) != \
                            (tx_locktime
                             < _LOCKTIME_THRESHOLD):
                        return (f"carries {name} "
                                f"(0x{opcode:02x}) on a "
                                f"known argument {value} "
                                "whose lock type "
                                "(height vs timestamp) "
                                "differs from the "
                                "transaction nLockTime "
                                f"{tx_locktime}, which "
                                "fails script "
                                "execution"), True
                    if value > tx_locktime:
                        return (f"carries {name} "
                                f"(0x{opcode:02x}) on a "
                                f"known argument {value} "
                                "past the transaction "
                                f"nLockTime {tx_locktime}, "
                                "which fails script "
                                "execution"), True
            elif value is not None and not (
                    value
                    & _SEQUENCE_LOCKTIME_DISABLE_FLAG):
                # BIPs 68/112 against the version and
                # this input's sequence. A known
                # argument with the disable flag set
                # checks nothing (handled by the
                # guard); an unknown one might carry
                # it, so it stays a placeholder.
                if tx_version is not None \
                        and tx_version < 2:
                    return (f"carries {name} "
                            f"(0x{opcode:02x}) on a known "
                            f"argument {value} in a "
                            f"version-{tx_version} "
                            "transaction, below the "
                            "version 2 BIP 68 requires, "
                            "which fails script "
                            "execution"), True
                if input_sequence is not None:
                    if input_sequence & \
                            _SEQUENCE_LOCKTIME_DISABLE_FLAG:
                        return (f"carries {name} "
                                f"(0x{opcode:02x}) on a "
                                f"known argument {value} "
                                "whose input sequence "
                                f"{input_sequence:#010x} "
                                "carries the BIP 68 "
                                "disable flag, which "
                                "fails script "
                                "execution"), True
                    mask = (_SEQUENCE_LOCKTIME_TYPE_FLAG
                            | _SEQUENCE_LOCKTIME_MASK)
                    if (value & mask) > \
                            (input_sequence & mask):
                        # One comparison covers the
                        # type mismatch too: a time
                        # argument masks at or above
                        # the type flag and a block
                        # sequence below it, and the
                        # mirror form is named by the
                        # type check below.
                        return (f"carries {name} "
                                f"(0x{opcode:02x}) on a "
                                f"known argument {value} "
                                "past the input sequence "
                                f"{input_sequence} under "
                                "the BIP 68 mask (type "
                                "flag plus low 16 bits), "
                                "which fails script "
                                "execution"), True
                    if bool(value
                            & _SEQUENCE_LOCKTIME_TYPE_FLAG) \
                            != bool(
                                input_sequence
                                & _SEQUENCE_LOCKTIME_TYPE_FLAG):
                        return (f"carries {name} "
                                f"(0x{opcode:02x}) on a "
                                f"known argument {value} "
                                "whose relative lock type "
                                "(blocks vs time) differs "
                                "from the input sequence "
                                f"{input_sequence}, which "
                                "fails script "
                                "execution"), True
    # Anything else here (the NOP forms, OP_CODESEPARATOR,
    # the unenforced timelock peeks) leaves the known
    # stacks unchanged.
    return None, True


def _legacy_sigop_count(script: bytes) -> int:
    """Legacy sigop count of one script (round 44).

    Walks opcodes, skipping push payloads (direct pushes and
    OP_PUSHDATA1/2/4); a truncated push ends the count there,
    as a script parser that cannot read further opcodes does.
    CHECKSIG/CHECKSIGVERIFY count 1, CHECKMULTISIG and its
    VERIFY form count the flat legacy 20.
    """
    count = 0
    pos = 0
    while pos < len(script):
        opcode = script[pos]
        pos += 1
        if 0x01 <= opcode <= 0x4B:  # direct push of `opcode` bytes
            pos += opcode
            if pos > len(script):
                break
        elif opcode in (0x4C, 0x4D, 0x4E):  # PUSHDATA1/2/4
            width = {0x4C: 1, 0x4D: 2, 0x4E: 4}[opcode]
            if pos + width > len(script):
                break
            pos += width + int.from_bytes(
                script[pos:pos + width], "little")
            if pos > len(script):
                break
        elif opcode in (_OP_CHECKSIG, _OP_CHECKSIGVERIFY):
            count += 1
        elif opcode in (_OP_CHECKMULTISIG, _OP_CHECKMULTISIGVERIFY):
            count += 20
    return count


def _accurate_sigop_count(script: bytes) -> int:
    """Accurate sigop count of one script (round 73).

    The P2SH-redeem / witnessScript reading (BIP 141):
    CHECKSIG forms count 1; CHECKMULTISIG forms count the
    number of the immediately preceding OP_1..OP_16 opcode,
    or 20 when the preceding opcode is anything else (a data
    push included). Push payloads are data, never opcodes,
    and a truncated push ends the count where a script
    parser stops reading.
    """
    count = 0
    pos = 0
    previous = None
    while pos < len(script):
        opcode = script[pos]
        pos += 1
        if 0x01 <= opcode <= 0x4B:  # direct push
            pos += opcode
            if pos > len(script):
                break
        elif opcode in (0x4C, 0x4D, 0x4E):  # PUSHDATA1/2/4
            width = {0x4C: 1, 0x4D: 2, 0x4E: 4}[opcode]
            if pos + width > len(script):
                break
            pos += width + int.from_bytes(
                script[pos:pos + width], "little")
            if pos > len(script):
                break
        elif opcode in (_OP_CHECKSIG, _OP_CHECKSIGVERIFY):
            count += 1
        elif opcode in (_OP_CHECKMULTISIG,
                        _OP_CHECKMULTISIGVERIFY):
            if previous is not None and 0x51 <= previous <= 0x60:
                count += previous - 0x50
            else:
                count += 20
        previous = opcode
    return count


def _nested_witness_sigop_count(txin: dict) -> int:
    """Round 73: the witness sigop term, where decidable.

    Round 44 counted only the legacy term, on the ground
    that the P2SH/witness terms read the spent outputs.
    The nested form rounds 67-72 read exposes them: a
    non-empty witness beside a scriptSig push of a
    version-0 witness program can only be a P2SH witness
    spend (any other spend must carry an empty witness),
    so BIP 141's witness term is in hand -- 1 for a
    20-byte program (P2WPKH), the accurate count of the
    witnessScript for a 32-byte program (P2WSH) whose
    SHA256 matches the program, each at cost 1, not the
    legacy 4. The native form exposes no program, a
    future version carries no such term here, an empty
    witness beside the same push may spend a non-P2SH
    output, and a hash-mismatched witnessScript is
    round 69's rejection, not a sigop charge: all count
    zero here rather than guessed.
    """
    if not txin["witness"]:
        return 0
    payload = _single_push_payload(txin["script_sig"])
    if payload is None or not _is_witness_program(payload):
        return 0
    if payload[0] != 0x00:
        return 0
    program = payload[2:]
    if len(program) == 20:
        return 1
    if len(program) == 32 and hashlib.sha256(
            txin["witness"][-1]).digest() == program:
        return _accurate_sigop_count(txin["witness"][-1])
    return 0


def _script_within_ops_cap(script: bytes) -> bytes:
    """The script up to its 202nd non-push operation (round 210).

    The main reading refuses that operation the moment it reaches
    it, but the false-result simulation a plain OP_CHECKMULTISIG
    triggers (`_false_result_fails`, rounds 75-86) followed the
    bytes after the form with no operation budget at all -- so
    every multisig before the cap re-simulated a tail no
    interpreter would ever execute, forks and all.  Measured: a
    7,550-byte scriptSig of 100 0-of-0 multisigs before 150
    unknown-result conditionals cost 6.3 s of CPU in that one
    input, and nine such inputs fit a transaction's sigop and
    weight budgets, near a minute of CPU for one presented anchor
    whose branch had not even been read yet.  The simulation now
    sees only the prefix the cap allows, counted exactly as the
    main reading counts (every opcode above OP_16, push payloads
    never, a truncated push ending the count where the main
    reading refuses it).

    No verdict moves.  A script inside the cap is handed over
    whole, byte for byte.  A script past it is refused by the
    main reading whatever the simulation says, and a prefix can
    only lose a false-result claim, never invent one: the
    simulation is deterministic, a fork that fails inside the
    prefix fails in the whole, and one that runs off the prefix
    claims nothing.  The one thing that can change is which
    refusal a script carrying two violations is refused with --
    the operation cap it certainly busts, rather than a signature
    slot read out of bytes past that cap.
    """
    ops = 0
    pos = 0
    while pos < len(script):
        opcode = script[pos]
        pos += 1
        if 0x01 <= opcode <= 0x4B:  # direct push
            pos += opcode
            if pos > len(script):
                break
        elif opcode in (0x4C, 0x4D, 0x4E):  # PUSHDATA1/2/4
            width = {0x4C: 1, 0x4D: 2, 0x4E: 4}[opcode]
            if pos + width > len(script):
                break
            pos += width + int.from_bytes(
                script[pos:pos + width], "little")
            if pos > len(script):
                break
        elif opcode > _OP_16:
            ops += 1
            if ops > _MAX_OPS_PER_SCRIPT:
                return script[:pos - 1]
    return script


def _script_sig_limit_violation(
        script: bytes,
        nulldummy_enforced: bool = False,
        dersig_enforced: bool = False,
        cltv_enforced: bool = False,
        csv_enforced: bool = False,
        tx_version=None, tx_locktime=None,
        input_sequence=None,
        sighash_single_bug: bool = False,
        initial_stack=(),
        require_single_true: bool = False) -> str | None:
    """Execution-limit violation in one input scriptSig (round 45).

    Returns a description, or None within the limits: script
    size, non-push operation count (opcodes above OP_16,
    push payloads never counted), pushed element size, and
    truncated pushes the interpreter cannot read. Round 46
    adds the opcodes that fail by presence alone -- the
    fifteen disabled forms and OP_VERIF / OP_VERNOTIF, in
    unexecuted branches too -- checked in interpreter order
    (operation count first, then the disabled refusal).
    Round 47 adds conditional balance: OP_IF / OP_NOTIF open
    a level even inside an unexecuted branch, OP_ELSE and
    OP_ENDIF need an open level (repeated OP_ELSE merely
    toggles it), and no level may still be open at the end.
    Round 48 adds the executed-only failure opcodes at
    conditional depth zero -- OP_RESERVED, OP_VER, OP_RETURN,
    OP_RESERVED1, OP_RESERVED2 -- where execution necessarily
    reaches them (or an earlier opcode already failed); at
    depth above zero they may be unexecuted and still pass.
    Round 49 adds the guaranteed combined stack depth: from
    the empty initial stack, depth-zero pushes and OP_DUP
    each guarantee one more element, OP_DROP one fewer, and
    OP_NOP / OP_TOALTSTACK / OP_FROMALTSTACK leave the
    combined main-plus-alt count unchanged, while any other
    depth-zero opcode and every conditional reset the
    guarantee to zero (unmodelled pops, unexecuted branches).
    Round 50 prices the remaining stack-manipulation opcodes
    by their fixed net effect (OP_2DUP / OP_3DUP / OP_2OVER /
    OP_OVER / OP_TUCK / OP_DEPTH / OP_SIZE grow the floor,
    the reorder forms and OP_PICK / OP_IFDUP never shrink
    it, OP_NIP / OP_ROLL / OP_2DROP shrink it) instead of
    resetting at them. Round 51 prices the arithmetic,
    logic, hash and signature forms the same way (unary and
    hash forms, OP_CODESEPARATOR, the NOP and timelock
    peeks unchanged; binary forms, OP_VERIFY and
    OP_CHECKSIG one fewer; the VERIFY pairs and OP_WITHIN
    two fewer), while OP_CHECKMULTISIG -- whose pop count
    is read off the stack -- still resets the guarantee.
    Round 52 adds the undefined opcodes at depth zero:
    0xBA (OP_CHECKSIGADD, tapscript-only), the unassigned
    0xBB..0xFE and 0xFF fail as bad opcodes when executed
    in a scriptSig, which is never a tapscript, so at
    depth zero -- where execution necessarily reaches
    them -- each rejects, while inside a conditional it
    may be unexecuted and still passes. Round 53 adds
    guaranteed stack underflow: from the empty initial
    stacks, the greatest main-stack depth reachable before
    the first conditional or OP_CHECKMULTISIG form is
    decidable (pushes and OP_DEPTH add one, OP_IFDUP at
    most one, fixed-effect forms move by their priced
    delta, alt-stack moves transfer one), so an opcode
    needing more elements than that ceiling -- or
    OP_FROMALTSTACK with an empty alt stack -- underflows
    necessarily; OP_CHECKMULTISIG needs at least the key
    count, signature count and dummy element. The
    timelock peeks are charged no minimum (no-ops where
    their check is not enabled). After a conditional or
    CHECKMULTISIG form the depth is undecidable here and
    no underflow is claimed. Round 54 adds the known stack
    contents: before the first conditional every element
    was pushed by the scriptSig itself, so literal pushes
    and the deterministic stack, arithmetic and logic
    forms give exact values (hash and signature results
    stay unknown placeholders at exact depth), and a
    failure following from those values alone -- OP_VERIFY
    on a known false top, a VERIFY comparison on known
    unequal operands, OP_PICK / OP_ROLL with a known index
    negative or past the elements below it, a numeric
    opcode on a known operand over the 4-byte
    script-number limit, OP_IFDUP on a known false top
    leaving the exact depth short, OP_CHECKMULTISIG with
    known counts out of range or needing more elements
    than are there -- rejects; tracking stops at a
    CHECKMULTISIG form or OP_IFDUP on an unknown top.
    Round 55 tracks each conditional level's execution
    state the way the interpreter does -- a level opened
    inside an unexecuted branch is unexecuted and pops
    nothing, OP_ELSE toggles its level, OP_ENDIF closes
    it, and a level is unknown only when the element it
    tests is unknown -- so inside a branch that
    necessarily executes, the executed-failure and
    undefined opcodes and the known-value failures reject
    as at depth zero and the exact known depth prices
    underflow, while a necessarily unexecuted or unknown
    branch claims nothing either way. Round 62:
    where `nulldummy_enforced`, a known-count
    CHECKMULTISIG form with a known non-empty
    dummy element rejects (BIP 147). Round 63:
    where `cltv_enforced` / `csv_enforced`, a
    timelock peek on an empty stack or a known
    argument past 5 bytes or negative rejects
    (BIPs 65/112); unenforced, the peeks are the
    NOP2 / NOP3 no-ops they replaced. Round 64 adds
    their comparisons against the transaction fields
    threaded in (`tx_locktime` / `input_sequence` for
    CLTV, `tx_version` / `input_sequence` for CSV).
    Round 65: where `dersig_enforced`, a known
    non-empty non-strict-DER signature in a check --
    or as a known-count multisig form's first
    required signature -- rejects (BIP 66); the
    empty signature stays a known false. Round 74
    extends the multisig reading to every slot of
    the CHECKMULTISIGVERIFY form, whose false
    result fails the VERIFY when a later slot is
    never reached. Rounds 75-79 extend it to the
    plain form whose following opcodes require its
    result true (an immediate OP_VERIFY, a unary
    run ending in OP_VERIFY, an exactly simulated
    consumer against a pushed small or data-pushed
    constant, or stack moves simulated on a known
    stack seeded with the result), read off the
    next bytes in the same necessarily-executed
    branch. Round 66:
    where `sighash_single_bug` (this input's index has
    no corresponding output in the anchor
    transaction), a known strict-DER SIGHASH_SINGLE
    signature against a known real-point key decides
    exactly against the constant legacy sighash 1,
    and a known-count multisig form requiring one
    that matches no known key is a known false.
    Round 56 carries
    the known contents through a CHECKMULTISIG form with
    both counts known: it pops exactly keys + signatures
    + 3, the contents below survive, and the result is a
    known true when no signatures are required, an
    unknown placeholder otherwise (the VERIFY form
    pushes nothing); an unknown count still ends
    decidability, where the pop count itself is unknown.
    A guaranteed depth past 1,000
    elements fails execution whatever output is spent;
    exactly 1,000 still passes. Round 72 runs the same
    reading over a nested P2WSH witnessScript, whose
    initial stack is the remaining witness items --
    known exactly, unlike a scriptSig's empty start --
    and, where `require_single_true`, whose execution
    must result in exactly a single TRUE on the stack
    (BIP 141): a fully tracked final stack of any
    other depth, or a single known false, rejects,
    while a final stack tracking could not follow
    (an unknown branch, an unknown multisig count)
    claims nothing.
    """
    if len(script) > _MAX_SCRIPT_SIZE:
        return (f"is {len(script)} bytes, past the "
                f"{_MAX_SCRIPT_SIZE}-byte script size limit")
    # Round 210: the false-result lookahead sees only the
    # prefix the operation cap allows (see the helper).
    simulated = _script_within_ops_cap(script)
    ops = 0
    conditional_depth = 0
    # Round 72: a witnessScript starts from the witness
    # stack items, known exactly; a scriptSig from empty.
    guaranteed_stack = len(initial_stack)
    # Round 53: greatest reachable main/alt depths, decidable
    # until the first conditional or CHECKMULTISIG form.
    main_stack_max = len(initial_stack)
    alt_stack_max = 0
    stack_depth_known = True
    # Round 54: exact known stack contents (bytes, or None
    # for a hash/signature result) until decidability ends.
    known_main: list | None = list(initial_stack)
    known_alt: list = []
    # Round 55: execution state per conditional level --
    # True / False when the branch necessarily executes /
    # does not, None when the tested element is unknown.
    exec_stack: list = []
    pos = 0
    while pos < len(script):
        opcode = script[pos]
        pos += 1
        depth_before = conditional_depth
        # Round 55: whether this opcode necessarily executes
        # (True), necessarily does not (False), or depends
        # on an unknown tested element (None).
        if any(level is False for level in exec_stack):
            state_before = False
        elif any(level is None for level in exec_stack):
            state_before = None
        else:
            state_before = True
        stack_delta = 0
        stack_reset = False
        pushed = None
        if 0x01 <= opcode <= 0x4B:  # direct push of `opcode` bytes
            element = opcode
            if pos + element > len(script):
                return "carries a truncated data push"
            pushed = script[pos:pos + element]
            pos += element
            if depth_before == 0:
                stack_delta = 1
        elif opcode in (0x4C, 0x4D, 0x4E):  # PUSHDATA1/2/4
            width = {0x4C: 1, 0x4D: 2, 0x4E: 4}[opcode]
            if pos + width > len(script):
                return "carries a truncated data push"
            element = int.from_bytes(script[pos:pos + width],
                                     "little")
            pos += width
            if pos + element > len(script):
                return "carries a truncated data push"
            pushed = script[pos:pos + element]
            pos += element
            if depth_before == 0:
                stack_delta = 1
        else:
            element = None
            if opcode > _OP_16:
                ops += 1
                if ops > _MAX_OPS_PER_SCRIPT:
                    return (f"carries more than "
                            f"{_MAX_OPS_PER_SCRIPT} non-push "
                            "operations")
            if opcode in _DISABLED_OPCODES:
                return (f"carries the disabled opcode "
                        f"{_DISABLED_OPCODES[opcode]} "
                        f"(0x{opcode:02x}), which fails script "
                        "execution even in an unexecuted branch")
            if opcode in _ALWAYS_FAILING_OPCODES:
                return (f"carries "
                        f"{_ALWAYS_FAILING_OPCODES[opcode]} "
                        f"(0x{opcode:02x}), which fails script "
                        "execution even in an unexecuted branch")
            # Rounds 48/52, extended by round 55 from depth
            # zero to any branch that necessarily executes.
            where = ("outside any conditional, where it is "
                     "necessarily executed"
                     if depth_before == 0 else
                     "inside a conditional branch that "
                     "necessarily executes")
            if (state_before is True
                    and opcode in _EXECUTED_FAILURE_OPCODES):
                return (f"carries "
                        f"{_EXECUTED_FAILURE_OPCODES[opcode]} "
                        f"(0x{opcode:02x}) {where} and fails "
                        "script execution")
            if (state_before is True
                    and opcode >= _FIRST_UNDEFINED_OPCODE):
                # Round 52: no legacy meaning at or above
                # 0xBA in a scriptSig (never a tapscript).
                name = {0xBA: "OP_CHECKSIGADD (tapscript-only)",
                        0xFF: "OP_INVALIDOPCODE"}.get(
                            opcode, "an unassigned opcode")
                return (f"carries {name} "
                        f"(0x{opcode:02x}) {where} and fails "
                        "script execution as an undefined "
                        "opcode")
            if opcode in (_OP_IF, _OP_NOTIF):
                conditional_depth += 1
                # Round 55: open the level the way the
                # interpreter does. Inside an unexecuted
                # branch the level is unexecuted and pops
                # nothing; inside an unknown branch, or
                # testing an unknown element, the level is
                # unknown; otherwise the known top decides.
                if state_before is False:
                    exec_stack.append(False)
                elif state_before is None or known_main is None:
                    exec_stack.append(None)
                elif not known_main:
                    name = ("OP_IF" if opcode == _OP_IF
                            else "OP_NOTIF")
                    return (f"carries {name} "
                            f"(0x{opcode:02x}) needing at "
                            "least 1 element on the main "
                            "stack, but exactly 0 can be "
                            "there, a guaranteed stack "
                            "underflow that fails script "
                            "execution")
                else:
                    top = known_main.pop()
                    if top is None:
                        exec_stack.append(None)
                        known_main = None
                    else:
                        branch = _cast_to_bool(top)
                        if opcode == _OP_NOTIF:
                            branch = not branch
                        exec_stack.append(branch)
            elif opcode in (_OP_ELSE, _OP_ENDIF):
                if conditional_depth == 0:
                    name = ("OP_ELSE" if opcode == _OP_ELSE
                            else "OP_ENDIF")
                    return (f"carries {name} "
                            f"(0x{opcode:02x}) with no open "
                            "OP_IF / OP_NOTIF, an unbalanced "
                            "conditional that fails script "
                            "execution")
                if opcode == _OP_ELSE:
                    if exec_stack[-1] is not None:
                        exec_stack[-1] = not exec_stack[-1]
                else:
                    conditional_depth -= 1
                    exec_stack.pop()
            if depth_before == 0:
                # Round 49: guaranteed combined stack depth.
                # OP_0 / OP_1NEGATE / OP_1..OP_16 push and
                # OP_DUP duplicates, each one more element
                # whenever execution succeeds; OP_DROP one
                # fewer; OP_NOP and the alt-stack moves leave
                # the combined count unchanged. Every other
                # depth-zero opcode -- OP_IF / OP_NOTIF
                # included -- resets the guarantee: it may
                # pop any number of elements, and no depth
                # is carried across a conditional.
                if (opcode == 0x00 or opcode == 0x4F
                        or 0x51 <= opcode <= _OP_16
                        or opcode == _OP_DUP):
                    stack_delta = 1
                elif opcode == _OP_DROP:
                    stack_delta = -1
                elif opcode in (_OP_NOP, _OP_TOALTSTACK,
                                _OP_FROMALTSTACK):
                    stack_delta = 0
                elif opcode in _STACK_OPCODE_DELTAS:
                    # Round 50: fixed net stack effect.
                    stack_delta = _STACK_OPCODE_DELTAS[opcode]
                elif opcode in _FIXED_EFFECT_OPCODE_DELTAS:
                    # Round 51: arithmetic, logic, hash and
                    # signature forms, fixed net effect too.
                    stack_delta = (
                        _FIXED_EFFECT_OPCODE_DELTAS[opcode])
                else:
                    stack_reset = True
        if stack_depth_known and depth_before == 0:
            # Round 53: guaranteed underflow against the
            # greatest depth reachable so far. OP_IFDUP adds
            # at most one; every other priced form moves the
            # ceiling by its fixed delta. A conditional or a
            # CHECKMULTISIG form ends decidability.
            if element is not None:
                main_stack_max += 1
            elif opcode == _OP_FROMALTSTACK:
                if alt_stack_max == 0:
                    return (f"carries "
                            f"{_OP_FROMALTSTACK_NAME} "
                            f"(0x{opcode:02x}) with an empty "
                            "alt stack, a guaranteed stack "
                            "underflow that fails script "
                            "execution")
                alt_stack_max -= 1
                main_stack_max += 1
            elif opcode in _OPCODE_MIN_MAIN_STACK:
                name, needed = _OPCODE_MIN_MAIN_STACK[opcode]
                if main_stack_max < needed:
                    return (f"carries {name} "
                            f"(0x{opcode:02x}) needing at "
                            f"least {needed} element"
                            f"{'s' if needed > 1 else ''} on "
                            "the main stack, but at most "
                            f"{main_stack_max} can be there, "
                            "a guaranteed stack underflow "
                            "that fails script execution")
                if opcode in (_OP_IF, _OP_NOTIF,
                              _OP_CHECKMULTISIG,
                              _OP_CHECKMULTISIGVERIFY):
                    stack_depth_known = False
                elif opcode == _OP_TOALTSTACK:
                    main_stack_max -= 1
                    alt_stack_max += 1
                elif opcode == _OP_IFDUP:
                    main_stack_max += 1  # at most one more
                else:
                    main_stack_max += stack_delta
            elif (opcode == 0x00 or opcode == 0x4F
                    or 0x51 <= opcode <= _OP_16
                    or opcode == _OP_DEPTH):
                main_stack_max += 1
            # Anything else here (the NOP forms,
            # OP_CODESEPARATOR, the timelock peeks) needs
            # nothing charged and moves no ceiling.
        if (known_main is not None
                and opcode not in (_OP_IF, _OP_NOTIF,
                                   _OP_ELSE, _OP_ENDIF)):
            # Rounds 54-55: exact known contents, applied
            # only where execution is necessary. A
            # necessarily unexecuted branch changes nothing;
            # an unknown branch ends decidability. The exact
            # depth can be below round 53's ceiling through
            # OP_IFDUP on a known false top or an OP_IF that
            # spent its tested element, so re-check the
            # minimum against it before applying the opcode.
            if state_before is None:
                known_main = None
            elif state_before is True:
                if opcode in _OPCODE_MIN_MAIN_STACK:
                    name, needed = _OPCODE_MIN_MAIN_STACK[opcode]
                    if len(known_main) < needed:
                        return (f"carries {name} "
                                f"(0x{opcode:02x}) needing at "
                                f"least {needed} element"
                                f"{'s' if needed > 1 else ''} "
                                "on the main stack, but "
                                f"exactly {len(known_main)} "
                                "can be there, a guaranteed "
                                "stack underflow that fails "
                                "script execution")
                if (opcode == _OP_FROMALTSTACK
                        and not known_alt):
                    return (f"carries "
                            f"{_OP_FROMALTSTACK_NAME} "
                            f"(0x{opcode:02x}) with an empty "
                            "alt stack, a guaranteed stack "
                            "underflow that fails script "
                            "execution")
                violation, still_known = _known_stack_step(
                    opcode, pushed, known_main, known_alt,
                    nulldummy_enforced=nulldummy_enforced,
                    dersig_enforced=dersig_enforced,
                    cltv_enforced=cltv_enforced,
                    csv_enforced=csv_enforced,
                    tx_version=tx_version,
                    tx_locktime=tx_locktime,
                    input_sequence=input_sequence,
                    sighash_single_bug=sighash_single_bug,
                    # Rounds 75-86: the bytes after a
                    # plain CHECKMULTISIG are its next
                    # opcodes, necessarily executed in
                    # this same branch; a following run
                    # that necessarily fails on the
                    # false result refuses the result
                    # an unreached later slot leaves.
                    false_result_fails=(
                        (lambda at=pos: _false_result_fails(
                            simulated, at))
                        if opcode == _OP_CHECKMULTISIG
                        else False))
                if violation:
                    return violation
                if not still_known:
                    known_main = None
        if element is not None and element > _MAX_SCRIPT_ELEMENT_SIZE:
            return (f"pushes a {element}-byte element, past "
                    f"the {_MAX_SCRIPT_ELEMENT_SIZE}-byte "
                    "element size limit")
        if stack_reset:
            guaranteed_stack = 0
        else:
            guaranteed_stack = max(
                0, guaranteed_stack + stack_delta)
            if guaranteed_stack > _MAX_STACK_SIZE:
                return (f"necessarily leaves at least "
                        f"{guaranteed_stack} elements on the "
                        "combined main and alt stacks, past "
                        f"the {_MAX_STACK_SIZE}-element stack "
                        "size limit")
    if conditional_depth:
        return (f"ends with {conditional_depth} conditional"
                f"{'s' if conditional_depth > 1 else ''} still "
                "open (OP_IF / OP_NOTIF without its OP_ENDIF), "
                "an unbalanced conditional that fails script "
                "execution")
    if require_single_true and known_main is not None:
        # Round 72: BIP 141 -- the witnessScript must not
        # fail and must result in exactly a single TRUE.
        # A tracked final stack decides that unless its
        # single element is an unknown placeholder (a
        # hash or signature result this reading cannot
        # evaluate without the spent output).
        if len(known_main) != 1:
            return (f"leaves {len(known_main)} element"
                    f"{'s' if len(known_main) != 1 else ''} "
                    "on the stack, not exactly a single "
                    "TRUE")
        if (known_main[0] is not None
                and not _cast_to_bool(known_main[0])):
            return ("leaves a single FALSE on the stack, "
                    "not exactly a single TRUE")
    return None


def _coinbase_min_scriptsig_len(height, chain_name=None) -> int:
    """Smallest coinbase scriptSig at `height` (rounds 41-43)."""
    if not _is_int(height):
        return 2  # the era-independent 2-byte minimum
    if chain_name != "signet" and height < _BIP34_ENFORCEMENT_HEIGHT:
        return 2  # mainnet before BIP 34 enforcement
    # BIP 34 height push: length byte + minimally encoded
    # little-endian CScript number, sign bit included. On Signet
    # (BIP 34 from genesis) heights 1-16 push a single OP_1..OP_16
    # byte, still under the 2-byte scriptSig minimum.
    number_bytes = (height.bit_length() + 8) // 8
    return max(2, 1 + number_bytes)


def _compact_size_width(value: int) -> int:
    """Canonical CompactSize width in bytes for `value`."""
    if value < 253:
        return 1
    if value <= 0xFFFF:
        return 3
    if value <= 0xFFFFFFFF:
        return 5
    return 9


def _min_block_overhead_wu(segwit: bool, height, index: int,
                           chain_name=None) -> int:
    """Minimum weight sharing the block with the anchor (rounds 42-43).

    Header (320) + transaction count (4 per CompactSize byte, for
    at least index + 1 transactions) + coinbase floor for the
    height, anchor form and pinned chain + 240 WU for each
    transaction between coinbase and anchor. The coinbase carries
    the witness commitment when the anchor is SegWit -- and on
    Signet always, legacy anchor or not (BIP 325).
    """
    scriptsig = _coinbase_min_scriptsig_len(height, chain_name)
    if segwit or chain_name == "signet":
        # Stripped coinbase carrying the 38-byte witness-commitment
        # output, plus marker/flag, stack count, item length and
        # the 32-byte witness reserved value: 4 x stripped + 36.
        coinbase = 4 * (98 + scriptsig) + 36
    else:
        coinbase = 4 * (60 + scriptsig)
    return (320 + 4 * _compact_size_width(index + 1) + coinbase
            + _MIN_TX_WEIGHT_WU * max(0, index - 1))


def _read_varint(raw: bytes, pos: int) -> tuple[int, int] | None:
    """Canonical Bitcoin varint at pos -> (value, next_pos) or None."""
    if pos >= len(raw):
        return None
    first = raw[pos]
    if first < 0xFD:
        return first, pos + 1
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    if pos + 1 + width > len(raw):
        return None
    value = int.from_bytes(raw[pos + 1:pos + 1 + width], "little")
    floor = {0xFD: 0xFD, 0xFE: 0x10000, 0xFF: 0x100000000}[first]
    if value < floor:  # non-canonical: a shorter encoding exists
        return None
    return value, pos + 1 + width


def parse_bitcoin_transaction(raw: bytes) -> dict | None:
    """Parse a raw Bitcoin transaction (legacy or SegWit), strictly.

    Returns {version, segwit, inputs, outputs, locktime, txid,
    wtxid, weight, is_coinbase} or None if the bytes are not exactly one
    well-formed version-1/2 transaction. Inputs carry prev_txid
    (internal byte order), vout, script_sig, sequence and witness
    (list of byte strings, empty for legacy); outputs carry value
    (satoshis) and script_pubkey. The txid is the double-SHA-256 of
    the stripped (non-witness) serialization; the wtxid of the full
    serialization. This checks serialization, not validity: no
    signatures, no UTXO existence — inclusion in a block (the
    Merkle branch) is what proves the network accepted it.
    """
    if not isinstance(raw, bytes) or not (10 <= len(raw) <= _MAX_TX_BYTES):
        return None
    version = int.from_bytes(raw[0:4], "little", signed=True)
    if version not in (1, 2):
        return None
    pos = 4
    segwit = raw[pos] == 0x00 and raw[pos + 1] != 0x00
    if segwit:
        if raw[pos + 1] != 0x01:  # BIP 144 flag; others are invalid
            return None
        pos += 2
    read = _read_varint(raw, pos)
    if read is None:
        return None
    input_count, pos = read
    if input_count == 0:
        return None
    inputs = []
    for _ in range(input_count):
        if pos + 36 > len(raw):
            return None
        prev_txid = raw[pos:pos + 32]
        vout = int.from_bytes(raw[pos + 32:pos + 36], "little")
        pos += 36
        read = _read_varint(raw, pos)
        if read is None:
            return None
        script_len, pos = read
        if pos + script_len + 4 > len(raw):
            return None
        script_sig = raw[pos:pos + script_len]
        pos += script_len
        sequence = int.from_bytes(raw[pos:pos + 4], "little")
        pos += 4
        inputs.append({"prev_txid": prev_txid, "vout": vout,
                       "script_sig": script_sig, "sequence": sequence,
                       "witness": []})
    read = _read_varint(raw, pos)
    if read is None:
        return None
    output_count, pos = read
    if output_count == 0:
        return None
    outputs = []
    for _ in range(output_count):
        if pos + 8 > len(raw):
            return None
        value = int.from_bytes(raw[pos:pos + 8], "little", signed=True)
        if not (0 <= value <= _MAX_MONEY_SAT):
            return None
        pos += 8
        read = _read_varint(raw, pos)
        if read is None:
            return None
        script_len, pos = read
        if pos + script_len > len(raw):
            return None
        outputs.append({"value": value,
                        "script_pubkey": raw[pos:pos + script_len]})
        pos += script_len
    witness_start = pos
    if segwit:
        for txin in inputs:
            read = _read_varint(raw, pos)
            if read is None:
                return None
            item_count, pos = read
            for _ in range(item_count):
                read = _read_varint(raw, pos)
                if read is None:
                    return None
                item_len, pos = read
                if pos + item_len > len(raw):
                    return None
                txin["witness"].append(raw[pos:pos + item_len])
                pos += item_len
        if all(not txin["witness"] for txin in inputs):
            return None  # SegWit serialization carrying no witness
    if pos + 4 != len(raw):  # locktime, then nothing: no trailing bytes
        return None
    locktime = int.from_bytes(raw[pos:pos + 4], "little")
    is_coinbase = (len(inputs) == 1 and inputs[0]["prev_txid"] == bytes(32)
                   and inputs[0]["vout"] == 0xFFFFFFFF)
    if is_coinbase and not (2 <= len(inputs[0]["script_sig"]) <= 100):
        return None
    stripped = (raw[:4] + raw[6:witness_start] + raw[pos:pos + 4]
                if segwit else raw)
    # BIP 141 weight: 3 * stripped size + total size (a legacy
    # transaction weighs 4x its byte length; witness bytes weigh 1x).
    weight = 3 * len(stripped) + len(raw)
    return {"version": version, "segwit": segwit, "inputs": inputs,
            "outputs": outputs, "locktime": locktime,
            "txid": _dsha256(stripped), "wtxid": _dsha256(raw),
            "weight": weight, "is_coinbase": is_coinbase}


def anchor_transaction_root(raw: bytes) -> bytes | None:
    """The root a real anchor transaction commits to, or None.

    Exactly one OP_RETURN output, value zero, script exactly
    OP_RETURN <direct push of 32 bytes> — the canonical form. A
    non-minimal push (OP_PUSHDATA1), a payload split over two
    pushes, a second OP_RETURN output, a nonzero value, or R
    sitting in the scriptSig/witness instead all return None: the
    commitment must be unambiguous to every verifier, not merely
    findable somewhere in the bytes. A coinbase transaction is
    never an anchor (its OP_RETURN space is the miner's, e.g. the
    witness commitment).
    """
    parsed = parse_bitcoin_transaction(raw)
    if parsed is None or parsed["is_coinbase"]:
        return None
    op_returns = [o for o in parsed["outputs"]
                  if o["script_pubkey"][:1] == b"\x6a"]
    if len(op_returns) != 1:
        return None
    output = op_returns[0]
    script = output["script_pubkey"]
    if output["value"] != 0 or len(script) != 34 or script[1] != 0x20:
        return None
    return script[2:]


def build_op_return_anchor_transaction(root: bytes, prev_txid: bytes,
                                       prev_vout: int = 0,
                                       sequence: int = 0xFFFFFFFD,
                                       locktime: int = 0,
                                       change_value: int = 0,
                                       change_script: bytes = b"") -> bytes:
    """Unsigned legacy anchor transaction carrying R in OP_RETURN.

    One input (empty scriptSig — signing is the wallet's job, and
    a SegWit input would move the signature into the witness
    without changing the txid or the OP_RETURN output), the
    OP_RETURN output first, and an optional change output. The
    result parses under parse_bitcoin_transaction and
    anchor_transaction_root returns root for it.
    """
    if len(root) != 32:
        raise ValueError("anchor root must be 32 bytes")
    if len(prev_txid) != 32 or prev_txid == bytes(32):
        raise ValueError("previous txid must be 32 nonzero bytes")
    if not _is_int(prev_vout) or not (0 <= prev_vout < 0xFFFFFFFF):
        raise ValueError("previous vout out of range")
    if not _is_int(sequence) or not (0 <= sequence <= 0xFFFFFFFF):
        raise ValueError("sequence out of range")
    if not _is_int(locktime) or not (0 <= locktime <= 0xFFFFFFFF):
        raise ValueError("locktime out of range")
    if change_value and not change_script:
        raise ValueError("change value needs a change script")
    if not (0 <= change_value <= _MAX_MONEY_SAT):
        raise ValueError("change value out of range")

    def varint(value: int) -> bytes:
        if value < 0xFD:
            return bytes([value])
        if value <= 0xFFFF:
            return b"\xfd" + value.to_bytes(2, "little")
        return b"\xfe" + value.to_bytes(4, "little")

    outputs = [(0, b"\x6a\x20" + root)]
    if change_script:
        outputs.append((change_value, change_script))
    raw = (2).to_bytes(4, "little")
    raw += varint(1) + prev_txid + prev_vout.to_bytes(4, "little")
    raw += varint(0) + sequence.to_bytes(4, "little")
    raw += varint(len(outputs))
    for value, script in outputs:
        raw += value.to_bytes(8, "little", signed=True)
        raw += varint(len(script)) + script
    raw += locktime.to_bytes(4, "little")
    return raw


_LOCKTIME_THRESHOLD = 500_000_000  # below: block height; at/above: Unix time
_SEQUENCE_FINAL = 0xFFFFFFFF


def _anchor_tx_final_at(parsed: dict, height: int,
                        chain: list[dict]) -> tuple[bool, str]:
    """Consensus finality of a real anchor tx in block `height` (round 38).

    A transaction whose locktime has not yet been reached, with at
    least one non-final input sequence, is not final and no node
    accepts it in that block -- however honest its Merkle branch is.
    Height locktimes compare against the block height; time
    locktimes compare against the median-time-past of the PREVIOUS
    block (BIP 113), not the anchor block's raw, miner-chosen stamp:
    a locktime between that median and the stamp is still not final.
    Locktime zero, a locktime already passed, and the all-final-
    sequences form are final. A time locktime whose median window
    was not supplied is uncheckable and rejects: in the full bundle
    the relied-on range (h_F - 10 .. h_A + K_A, gap >= 1) always
    covers the median window ending at h_A - 1, so an honest bundle
    can always show it.
    """
    locktime = parsed["locktime"]
    if locktime == 0 or all(
            txin["sequence"] == _SEQUENCE_FINAL
            for txin in parsed["inputs"]):
        return True, ""
    if locktime < _LOCKTIME_THRESHOLD:
        if locktime < height:
            return True, ""
        return False, (f"anchor transaction is not final in block "
                       f"{height}: its height locktime {locktime} "
                       "has not been reached and an input sequence "
                       "is non-final, so no consensus node accepts "
                       "it in that block")
    try:
        mtp_prev = median_time_past(chain, height - 1)
    except ValueError:
        return False, (f"anchor transaction carries a time locktime "
                       f"({locktime}) but the supplied headers do not "
                       f"cover the median-time-past window ending at "
                       f"h_A - 1 ({height - 1}), so its finality in "
                       "the claimed block is uncheckable")
    if locktime < mtp_prev:
        return True, ""
    return False, (f"anchor transaction is not final in block "
                   f"{height}: its time locktime {locktime} has not "
                   f"been reached by the median-time-past of the "
                   f"previous block ({mtp_prev}, BIP 113) and an "
                   "input sequence is non-final, so no consensus "
                   "node accepts it in that block")


# Round 67: the witness field's form is decidable too.
# BIP 141 gives a non-empty witness exactly two homes:
# a native witness program, whose scriptSig must be
# exactly empty, and a P2SH witness program, whose
# scriptSig must be exactly a push of the redeemScript
# and that redeemScript must itself be a witness
# program (a version byte OP_0/OP_1..OP_16, then a
# direct push of 2..40 bytes). A non-witness-program
# input must carry an empty witness field. So an input
# with a non-empty witness whose scriptSig is neither
# empty nor a single push of a witness-program-shaped
# payload spends no output type at all -- whatever the
# spent output is, validation fails -- yet the witness
# bytes were never read before this round: a witness
# beside an OP_1 scriptSig, beside two pushes, and
# beside a single push of a non-program each verified
# as included with an honest branch. Any single-push
# encoding of the program payload is accepted here;
# whether a non-canonical push encoding of it also
# fails is left unjudged rather than guessed.
def _is_witness_program(script: bytes) -> bool:
    return (4 <= len(script) <= 42
            and (script[0] == 0x00
                 or 0x51 <= script[0] <= 0x60)
            and 0x02 <= script[1] <= 0x28
            and len(script) == 2 + script[1])


def _single_push_payload(script: bytes):
    """The payload if `script` is exactly one data push."""
    if not script:
        return None
    opcode = script[0]
    if opcode < 0x4C:  # direct push (0x00 pushes empty)
        payload = script[1:]
        return payload if len(payload) == opcode else None
    if opcode == 0x4C and len(script) >= 2:
        payload = script[2:]
        return payload if len(payload) == script[1] else None
    if opcode == 0x4D and len(script) >= 3:
        payload = script[3:]
        size = int.from_bytes(script[1:3], "little")
        return payload if len(payload) == size else None
    if opcode == 0x4E and len(script) >= 5:
        payload = script[5:]
        size = int.from_bytes(script[1:5], "little")
        return payload if len(payload) == size else None
    return None


def _witness_form_violation(txin: dict,
                            dersig_enforced: bool = False,
                            nulldummy_enforced: bool = False,
                            cltv_enforced: bool = False,
                            csv_enforced: bool = False,
                            tx_version=None, tx_locktime=None):
    # Round 72 threads the pinned era and the
    # transaction fields in for the witnessScript
    # execution reading below.
    """Round 67: non-empty witness, impossible scriptSig."""
    if not txin["witness"]:
        return None
    script_sig = txin["script_sig"]
    if not script_sig:
        return None  # native witness program form
    payload = _single_push_payload(script_sig)
    if payload is not None and _is_witness_program(payload):
        # Round 68: the nested program is in hand, so its
        # version-0 length is decidable too. BIP 141: a
        # version-0 witness program is 20 bytes (P2WPKH)
        # or 32 bytes (P2WSH); any other length, the
        # script must fail. Versions 1..16 carry no such
        # length rule here (reserved / later rules need
        # their own era reading), and the native form
        # (empty scriptSig) exposes no program to judge.
        if payload[0] == 0x00 and payload[1] not in (20, 32):
            return ("carries a non-empty witness beside a "
                    "push of a version-0 witness program "
                    f"of {payload[1]} bytes, but a "
                    "version-0 witness program is 20 bytes "
                    "(P2WPKH) or 32 bytes (P2WSH) and any "
                    "other length must fail (BIP 141)")
        if payload[0] == 0x00:
            # Round 69: the nested program is in hand,
            # so the witness contents BIP 141 binds to
            # it are decidable too. A 20-byte program
            # (P2WPKH) requires exactly 2 witness items
            # (each at most 520 bytes), the HASH160 of
            # the second (the public key) matching the
            # program. A 32-byte program (P2WSH)
            # requires the last item to be a
            # witnessScript of at most 10,000 bytes
            # whose SHA256 matches the program, the
            # preceding stack items each at most 520
            # bytes. The native form exposes no program
            # to match against, and versions 1..16 carry
            # no such contents rule here.
            program = payload[2:]
            witness = txin["witness"]
            if len(program) == 20:
                if len(witness) != 2:
                    return ("carries a witness of "
                            f"{len(witness)} item(s) beside "
                            "a push of a 20-byte version-0 "
                            "witness program (P2WPKH), but "
                            "that witness must consist of "
                            "exactly 2 items, a signature "
                            "and a public key (BIP 141)")
                if any(len(item) > 520 for item in witness):
                    return ("carries a witness item over "
                            "520 bytes beside a push of a "
                            "20-byte version-0 witness "
                            "program (P2WPKH), but each of "
                            "its 2 witness items is at most "
                            "520 bytes (BIP 141)")
                if _ripemd160(hashlib.sha256(
                        witness[1]).digest()) != program:
                    return ("carries a witness whose "
                            "second item's HASH160 does not "
                            "match the 20-byte version-0 "
                            "witness program (P2WPKH) pushed "
                            "in its scriptSig (BIP 141)")
                # Round 70: matching the hash is not
                # enough -- BIP 141 then verifies the
                # first item as a signature against the
                # second as a public key with CHECKSIG,
                # and the result must be a single TRUE.
                # A signature that cannot verify from
                # its own bytes (round 61: empty, under
                # 9 bytes, or strict-DER with a zero or
                # out-of-range scalar) and a public key
                # naming no curve point (rounds 58-60:
                # malformed, off-curve, or a hybrid
                # header whose parity disagrees with
                # its y) make that check false in every
                # era, whatever the sighash -- yet a
                # program built from the hash of such a
                # key passed round 69. An uncompressed
                # or hybrid key naming a real point
                # still verifies: compressed-only in
                # version-0 programs is relay policy
                # (BIP 143), not consensus.
                if not _signature_form_possible(witness[0]):
                    return ("carries a witness whose "
                            "first item is a signature that "
                            "cannot verify in any era "
                            "(empty, under 9 bytes, or a "
                            "zero or out-of-range scalar), "
                            "beside a push of a 20-byte "
                            "version-0 witness program "
                            "(P2WPKH) whose CHECKSIG must "
                            "result in a single TRUE "
                            "(BIP 141)")
                if not _pubkey_form_possible(witness[1]):
                    return ("carries a witness whose "
                            "second item hashes to the "
                            "20-byte version-0 witness "
                            "program (P2WPKH) pushed in its "
                            "scriptSig but is no public key "
                            "naming a curve point "
                            "(malformed, off-curve, or a "
                            "parity-mismatched hybrid), so "
                            "its CHECKSIG cannot result in "
                            "a single TRUE (BIP 141)")
                # Round 71: the pinned era is plumbed
                # in, so the BIP 66 reading round 70
                # left open is decidable too. BIP 66
                # covers every signature ECDSA
                # verification is applied to, and the
                # P2WPKH CHECKSIG is one: where the
                # strict-DER rule is enforced (round
                # 65's gate: mainnet from 363,725 --
                # every height a witness program can
                # validly appear at is past SegWit's
                # 481,824 anyway -- Signet at every
                # height), a non-empty signature that
                # is not strict DER fails the script
                # immediately, before any sighash is
                # read. Unpinned, the era is unknown
                # and the encoding stays unread, as
                # in round 65. The sighash flag byte
                # is outside BIP 66's check, and
                # low-s is relay policy, so neither
                # is read here.
                if (dersig_enforced and witness[0]
                        and not _strict_der_signature(
                            witness[0])):
                    return ("carries a witness whose "
                            "first item is not a strict-DER "
                            "signature, beside a push of a "
                            "20-byte version-0 witness "
                            "program (P2WPKH) whose "
                            "CHECKSIG is subject to the "
                            "strict-DER rule at the pinned "
                            "chain and height (BIP 66)")
            else:  # 32-byte program (P2WSH)
                if len(witness[-1]) > 10_000:
                    return ("carries a witnessScript over "
                            "10,000 bytes beside a push of "
                            "a 32-byte version-0 witness "
                            "program (P2WSH), but the "
                            "witnessScript is at most 10,000 "
                            "bytes (BIP 141)")
                if any(len(item) > 520
                       for item in witness[:-1]):
                    return ("carries a witness stack item "
                            "over 520 bytes beside a push "
                            "of a 32-byte version-0 witness "
                            "program (P2WSH), but each stack "
                            "item before the witnessScript "
                            "is at most 520 bytes (BIP 141)")
                if hashlib.sha256(
                        witness[-1]).digest() != program:
                    return ("carries a witness whose last "
                            "item's SHA256 does not match "
                            "the 32-byte version-0 witness "
                            "program (P2WSH) pushed in its "
                            "scriptSig (BIP 141)")
                # Round 72: matching the hash is not
                # enough -- BIP 141 then executes the
                # witnessScript with the remaining
                # witness stack, and it must not fail
                # and must result in exactly a single
                # TRUE. Both the script and its initial
                # stack are in hand, so the decidable
                # prefix reading rounds 45-66 built for
                # scriptSigs applies whole: limits,
                # presence-failing and executed-failing
                # opcodes, conditional balance,
                # guaranteed underflow, known-value
                # failures (impossible signatures and
                # keys, strict DER and NULLDUMMY and
                # the timelock peeks where the pinned
                # era enforces them), and a tracked
                # final stack that is not a single
                # TRUE. The legacy SIGHASH_SINGLE bug
                # is not read here: the BIP 143 sighash
                # has no constant-1 case. A plausible
                # signature against a real-point key
                # still verifies unread -- its sighash
                # needs the spent output's value.
                violation = _script_sig_limit_violation(
                    witness[-1],
                    nulldummy_enforced=nulldummy_enforced,
                    dersig_enforced=dersig_enforced,
                    cltv_enforced=cltv_enforced,
                    csv_enforced=csv_enforced,
                    tx_version=tx_version,
                    tx_locktime=tx_locktime,
                    input_sequence=txin["sequence"],
                    initial_stack=witness[:-1],
                    require_single_true=True)
                if violation is not None:
                    return ("carries a witnessScript that "
                            f"{violation}, beside a push "
                            "of a 32-byte version-0 "
                            "witness program (P2WSH) "
                            "whose witnessScript is "
                            "executed with the remaining "
                            "witness stack and must not "
                            "fail and must result in "
                            "exactly a single TRUE "
                            "(BIP 141)")
        return None  # P2SH witness program form
    return ("carries a non-empty witness beside a scriptSig "
            "that is neither empty (the native witness "
            "program form) nor exactly a push of a witness "
            "program (the P2SH witness program form), so "
            "the input is no witness-program spend and a "
            "non-witness-program input must carry an empty "
            "witness field (BIP 141)")


def _anchor_tx_intrinsically_valid(parsed: dict, height=None,
                                   index: int = 1,
                                   chain_name=None) -> tuple[bool, str]:
    """Intrinsic (context-free) validity of a real anchor tx (round 39).

    Some consensus validity rules are decidable from the transaction
    bytes alone, with no UTXO set: no input may repeat another
    input's outpoint (the same coin spent twice in one transaction),
    the output values may not sum past the money cap (each output
    was already range-checked by the parser; their sum was not),
    and no input of a non-coinbase transaction may carry a null
    outpoint (zero previous txid, or vout 0xFFFFFFFF -- that form
    is the coinbase's alone, and an anchor is never a coinbase).
    Reproduced before the fix: each of these, embedded with an
    honest branch, verified as included in a block no consensus
    node accepts it in. Same class as rounds 34-38.

    Round 40 adds the block-weight cap: a whole block weighs at
    most 4,000,000 weight units (BIP 141) and must also contain a
    coinbase, so an anchor transaction weighing that much or more
    fits in no block at all. The parser bounded byte length at
    4,000,000, which a legacy transaction passes at a quarter of
    the weight it actually carries (legacy bytes weigh 4x) -- a
    1,000,108-byte legacy anchor, weight 4,000,432, verified as
    included before the fix.

    Round 41 closes round 40's stated remainder: the bound is now
    cap-minus-overhead. The block's base size includes the header
    and the transaction count, and the coinbase sharing the block
    has an absolute minimum weight (more, with the witness
    commitment, when the anchor itself is SegWit). Reproduced
    before the fix: a legacy anchor weighing 3,999,996 and a
    SegWit anchor weighing 3,999,984, each with an honest branch,
    verified as included although the smallest block that could
    contain either weighs past the cap.

    Round 42 makes the overhead height- and index-aware, closing
    round 41's remainder: from the BIP 34 enforcement height the
    coinbase scriptSig must start with the height push (4 bytes
    at modern heights, not the 2-byte era floor), an anchor at
    index i forces at least i + 1 transactions (a wider
    transaction-count CompactSize past 252, and at least 240 WU
    for each transaction between coinbase and anchor). Reproduced
    before the fix: a legacy anchor at exactly round 41's bound
    (3,999,428) at height 900,026, and one weighing 3,999,420 at
    index 252, verified as included in blocks that must weigh
    past the cap. An anchor exactly at the height/index-aware
    cap-minus-overhead still verifies.

    Round 43 makes the era rules chain-aware, read from the
    chain the verifier pinned (`chain_name` here is the
    verifier's `expected_chain`, or the constructor's own
    `chain_name` in embed_anchor -- never a bundle assertion):
    a SegWit anchor below mainnet's SegWit activation height
    (481,824) rejects, and on Signet the overhead carries the
    BIP 34 height push at every height plus the BIP 141 witness
    commitment BIP 325 requires in every block, legacy anchor or
    not. Reproduced before the fix: a SegWit anchor at mainnet
    height 481,823 and a legacy anchor weighing cap - 572 at
    Signet height 100,026 (overhead there is 768, not 572) each
    verified as included.

    Round 44 adds the block sigop budget: the anchor's legacy
    sigop term (CHECKSIG forms 1, CHECKMULTISIG forms a flat
    20, in its own scriptSigs/scriptPubKeys, costed x4) is a
    floor on the containing block's 80,000 sigop-cost cap --
    P2SH/witness terms, the coinbase and other transactions
    only add. Reproduced before the fix: anchors carrying
    20,001 OP_CHECKSIG or 1,001 OP_CHECKMULTISIG in a change
    script (legacy costs 80,004 / 80,080) verified as included
    although either alone busts the whole block's budget.
    Round 73
    adds the nested witness term to that floor: a
    non-empty witness beside a pushed version-0 program
    is necessarily a P2SH witness spend, so its charge
    (1 per P2WPKH input, the accurate count of a
    hash-matching P2WSH witnessScript, at cost 1) is
    decidable too -- 21 such inputs at 3,980 sigops
    each verified as included before the fix.

    Round 45 adds the scriptSig execution limits: an input
    scriptSig over 10,000 bytes, over 201 non-push operations,
    pushing an element over 520 bytes, or carrying a truncated
    push fails execution whatever output it spends (a witness
    spend only tightens the form), so no block contains it.
    Reproduced before the fix: scriptSigs of 202 OP_NOP, a
    521-byte push, 10,027 bytes of pushes and a truncated push
    each verified as included. Output scripts are not executed
    at creation and are not held to these limits.

    Round 46 adds the opcodes that fail a scriptSig by presence
    alone: the fifteen disabled forms and OP_VERIF /
    OP_VERNOTIF are refused even inside an unexecuted branch,
    so a scriptSig carrying one -- OP_CAT in the open or under
    OP_0 OP_IF, OP_VERIF, OP_VERNOTIF under OP_0 OP_IF,
    OP_LSHIFT, each reproduced as verifying before the fix --
    sits in no block. The merely reserved forms and OP_RETURN
    fail only when executed, so their presence is not rejected;
    neither are disabled bytes inside a push payload or in an
    output script, which is not executed at creation.

    Round 47 adds conditional balance in the scriptSig: the
    interpreter tracks OP_IF / OP_NOTIF on its conditional
    stack even inside an unexecuted branch, so a lone OP_ELSE
    or OP_ENDIF, an unclosed OP_IF / OP_NOTIF, a nested pair
    closed once, or an extra OP_ENDIF -- each reproduced as
    verifying before the fix -- is an unbalanced conditional
    in no block. Repeated OP_ELSE at one level only toggles
    it and still verifies, as do conditional bytes inside a
    push payload or in an output script.

    Round 48 adds the executed-only failure opcodes at
    conditional depth zero: OP_RESERVED, OP_VER, OP_RETURN,
    OP_RESERVED1 and OP_RESERVED2 fail only when executed
    (round 46), but outside every conditional execution
    necessarily reaches them -- or an earlier opcode already
    failed -- so each in the open, and OP_RETURN after a
    balanced conditional, reproduced as verifying before the
    fix, is in no block. Inside a conditional the same opcode
    may be unexecuted and still verifies, as do its bytes in
    a push payload or an output script.

    Round 49 adds the guaranteed combined stack depth: from
    the empty initial stack, depth-zero pushes and OP_DUP
    guarantee one more element each, OP_DROP one fewer, and
    OP_NOP / OP_TOALTSTACK / OP_FROMALTSTACK leave the
    combined main-plus-alt count unchanged, while any other
    depth-zero opcode and every conditional reset the
    guarantee. A guaranteed depth past 1,000 elements --
    1,001 pushes, or 1,000 pushes, an alt-stack move and one
    more push, each reproduced as verifying before the fix --
    fails execution whatever output is spent; exactly 1,000,
    pushes inside a conditional and pushes in an output
    script still verify. Round 50 prices the remaining
    stack-manipulation opcodes by fixed net effect instead
    of resetting at them, so 999 pushes then OP_2DUP, 998
    then OP_3DUP, 1,000 then OP_OVER / OP_DEPTH, and 1,000
    pushes, OP_SWAP and one more push -- each reproduced as
    verifying before the fix -- now reject too. Round 51
    prices the arithmetic, logic, hash and signature forms
    by fixed net effect in the same floor, so 1,000 pushes,
    OP_SHA256 and one more push, or 1,000 pushes, OP_ADD
    and two more -- each reproduced as verifying before
    the fix -- reject too; OP_CHECKMULTISIG still resets.
    Round 52 adds the undefined opcodes at conditional
    depth zero: 0xBA (OP_CHECKSIGADD, tapscript-only), the
    unassigned 0xBB..0xFE and 0xFF have no meaning in a
    scriptSig, which is never a tapscript, and fail as bad
    opcodes when executed -- necessarily, outside every
    conditional -- so each in the open, and 0xBA after a
    balanced conditional, reproduced as verifying before
    the fix, is in no block. Inside a conditional the same
    byte may be unexecuted and still verifies, as do its
    bytes in a push payload or an output script. Round 53
    adds guaranteed stack underflow: a scriptSig starts on
    empty stacks, and before the first conditional or
    OP_CHECKMULTISIG form the greatest reachable main-stack
    depth is decidable, so an opcode needing more than
    that ceiling -- OP_DROP alone, OP_1 OP_ADD, OP_IF on an
    empty stack, five pushes then OP_2ROT, two pushes then
    OP_CHECKMULTISIG (which always pops a dummy element
    beside both counts), each reproduced as verifying
    before the fix -- or OP_FROMALTSTACK with an empty alt
    stack is in no block. After a conditional or
    CHECKMULTISIG form no underflow is claimed, and the
    timelock peeks are charged no minimum. Round 54 adds
    the known stack contents before the first conditional:
    every element was pushed by the scriptSig itself, so
    OP_VERIFY on a known false top, a VERIFY comparison on
    known unequal operands, OP_PICK / OP_ROLL with a known
    index negative or past the elements below it, a
    numeric opcode on a known operand over the 4-byte
    script-number limit, OP_IFDUP on a known false top
    leaving the exact depth short, and OP_CHECKMULTISIG
    with known counts out of range or needing more
    elements than are there -- each reproduced as
    verifying before the fix -- are in no block either.
    Hash and signature results stay unknown placeholders,
    and tracking stops at the first conditional or
    CHECKMULTISIG form.
    What stays unchecked needs context
    this verifier does not have: input existence and value,
    signatures, relative locktimes (BIP 68), coinbase maturity,
    script validity, Signet's block-signing solution.
    """
    if chain_name == "bitcoin" and parsed.get("segwit"):
        if not _is_int(height):
            return False, ("SegWit anchor transaction claimed on "
                           "the pinned mainnet without an integer "
                           "block height, so whether it sits at or "
                           "after SegWit activation is uncheckable")
        if height < _SEGWIT_ACTIVATION_HEIGHT:
            return False, (f"SegWit anchor transaction claimed in "
                           f"mainnet block {height}, before SegWit "
                           f"activation at height "
                           f"{_SEGWIT_ACTIVATION_HEIGHT} (BIPs "
                           "141/143/144): no node of that era "
                           "accepts the marker/flag form in that "
                           "block")
    seen = set()
    for txin in parsed["inputs"]:
        outpoint = (txin["prev_txid"], txin["vout"])
        if txin["prev_txid"] == bytes(32) or txin["vout"] == 0xFFFFFFFF:
            return False, ("anchor transaction carries a null "
                           "outpoint input, a form only a coinbase "
                           "may carry, and an anchor is never a "
                           "coinbase: no consensus node accepts it "
                           "in any block")
        if outpoint in seen:
            return False, ("anchor transaction spends the same "
                           "outpoint twice (duplicate input), so no "
                           "consensus node accepts it in any block")
        seen.add(outpoint)
    weight = parsed.get("weight")
    if not _is_int(index) or index < 1:
        return False, ("anchor transaction index is not a positive "
                       "integer, so the block overhead it must "
                       "share the weight cap with is uncheckable")
    overhead = _min_block_overhead_wu(bool(parsed.get("segwit")),
                                      height, index,
                                      chain_name=chain_name)
    if not _is_int(weight) or weight > _MAX_BLOCK_WEIGHT - overhead:
        return False, (f"anchor transaction weighs {weight} weight "
                       f"units; a whole block is at most "
                       f"{_MAX_BLOCK_WEIGHT} (BIP 141) and at "
                       f"height {height}, index {index} must also "
                       f"carry at least {overhead} weight units of "
                       "header, transaction count, coinbase"
                       + (" with its witness commitment"
                          if parsed.get("segwit")
                          or chain_name == "signet" else "")
                       + (" and the transactions before the anchor"
                          if index > 1 else "")
                       + ", so no consensus node accepts it in "
                       "that block")
    total = sum(output["value"] for output in parsed["outputs"])
    if total > _MAX_MONEY_SAT:
        return False, (f"anchor transaction outputs sum to {total} "
                       f"satoshis, past the money cap "
                       f"({_MAX_MONEY_SAT}), so no consensus node "
                       "accepts it in any block")
    # Round 44: the block sigop budget. The legacy term alone --
    # CHECKSIG forms at 1 and CHECKMULTISIG forms at a flat 20
    # in the anchor's own scriptSigs and scriptPubKeys, costed
    # x4 -- is a floor on the containing block's cost (P2SH,
    # witness, coinbase and other transactions only add), so an
    # anchor whose legacy term alone passes 80,000 fits in no
    # block, however light it weighs.
    legacy_sigops = (
        sum(_legacy_sigop_count(txin["script_sig"])
            for txin in parsed["inputs"])
        + sum(_legacy_sigop_count(output["script_pubkey"])
              for output in parsed["outputs"]))
    # Round 73: the nested witness term joins the floor.
    # A non-empty witness beside a pushed version-0
    # program is necessarily a P2SH witness spend, so
    # its BIP 141 sigop charge (1 per P2WPKH input, the
    # accurate witnessScript count per P2WSH input, at
    # cost 1) is decidable from the anchor's own bytes.
    # Reproduced before the fix: 21 inputs each carrying
    # a hash-matching witnessScript of 199 CHECKMULTISIG
    # in an unexecuted branch (3,980 sigops each, 83,580
    # in all) verified as included, although that term
    # alone passes the whole-block cap.
    witness_sigops = sum(
        _nested_witness_sigop_count(txin)
        for txin in parsed["inputs"])
    sigop_cost = 4 * legacy_sigops + witness_sigops
    if sigop_cost > _MAX_BLOCK_SIGOPS_COST:
        return False, (f"anchor transaction carries "
                       f"{legacy_sigops} legacy signature "
                       f"operations in its own scripts and "
                       f"{witness_sigops} witness signature "
                       f"operations in its nested witness "
                       f"programs, a sigop cost of "
                       f"{sigop_cost} past the whole-block "
                       f"cap of {_MAX_BLOCK_SIGOPS_COST} "
                       "before the coinbase, the other "
                       "transactions or any native/P2SH "
                       "term is counted, so no consensus "
                       "node accepts it in any block")
    # Round 45: the scriptSig execution limits. Each input
    # scriptSig is executed at block validation, so size, op
    # count, element size and truncated pushes are decidable
    # from the bytes alone; output scripts, not executed at
    # creation, are deliberately not held to them. Round 46
    # joins them: disabled opcodes and OP_VERIF / OP_VERNOTIF
    # fail by presence, unexecuted branches included. Round 47
    # joins them too: an unbalanced conditional (lone OP_ELSE
    # / OP_ENDIF, unclosed OP_IF / OP_NOTIF) fails whatever
    # the stack holds; repeated OP_ELSE only toggles a level.
    # Round 48 joins them too: the reserved forms and
    # OP_RETURN fail only when executed, but at conditional
    # depth zero execution necessarily reaches them. Round 49
    # joins them too: a guaranteed combined main-plus-alt
    # stack depth past 1,000 elements fails execution, priced
    # from depth-zero pushes / OP_DUP / OP_DROP / alt-stack
    # moves alone, with every conditional and unmodelled
    # opcode resetting the guarantee. Round 50 joins them
    # too: the remaining stack-manipulation opcodes are
    # priced by fixed net effect, not reset at. Round 62
    # joins them: BIP 147 NULLDUMMY, read from the
    # pinned chain and claimed height (mainnet at or
    # after SegWit activation, Signet at every height;
    # unpinned or before activation the dummy stays
    # uninspected), refuses a known-count
    # CHECKMULTISIG form whose known dummy element is
    # not empty. Round 63 joins them: the timelock
    # peeks, era read the same way (CLTV from mainnet
    # 388,381, CSV from 419,328, both from height 1 on
    # Signet; unpinned or before activation they are
    # NOP2 / NOP3 no-ops), refuse an empty stack and a
    # known argument past 5 bytes or negative. Round 64
    # joins them: the peeks' comparisons against this
    # transaction's own nLockTime, version and the
    # input's sequence, threaded in per input. Round
    # 65 joins them: BIP 66 strict DER, era read the
    # same way (mainnet from 363,725, Signet at every
    # height; unpinned or before activation a
    # non-strict encoding stays a placeholder or
    # round 61's known false), refuses a known
    # non-empty non-DER signature in a check and as a
    # known-count multisig form's first required
    # signature -- a script error, not a recoverable
    # false; the empty signature is exempt. Round 74
    # joins them: every slot of a
    # CHECKMULTISIGVERIFY form reads the same way,
    # since a later non-DER slot is either reached
    # and refused or unreached only on the false
    # result the VERIFY refuses. Round 66
    # joins them: an input whose index has no
    # corresponding output signs, under legacy
    # SIGHASH_SINGLE, the constant hash 1, so a known
    # strict-DER such signature against a known
    # real-point key in that input's scriptSig decides
    # exactly (the check opcode can only be executing
    # in a legacy spend: a witness scriptSig is empty
    # and a P2SH scriptSig is push-only), and a
    # known-count multisig form there requiring one
    # that matches no known key is a known false.
    # Round 67 joins them: a non-empty witness field
    # is read too -- beside a scriptSig neither empty
    # (native witness program) nor exactly a push of
    # a witness program (P2SH witness program) it is
    # no spend type at all (BIP 141).
    # Round 68 joins them: a nested version-0
    # witness program of a length other than 20 or
    # 32 bytes must fail (BIP 141). Round 69 joins
    # them: the witness contents bound to a nested
    # version-0 program -- exactly 2 items with a
    # HASH160-matching public key (P2WPKH), or a
    # SHA256-matching witnessScript (P2WSH), with
    # BIP 141's item size caps -- are read too.
    # Round 70 joins them: the CHECKSIG inside a
    # nested P2WPKH witness, whose era-free
    # impossible signature/key forms reject. Round
    # 71 joins them: BIP 66 strict DER inside that
    # same witness, era read as in round 65. Round
    # 72 joins them: the execution of a matching
    # nested P2WSH witnessScript from its known
    # initial stack, single-TRUE result included.
    nulldummy_enforced = (
        chain_name == "signet"
        or (chain_name == "bitcoin" and _is_int(height)
            and height >= _SEGWIT_ACTIVATION_HEIGHT))
    dersig_enforced = (
        chain_name == "signet"
        or (chain_name == "bitcoin" and _is_int(height)
            and height >= _DERSIG_ACTIVATION_HEIGHT))
    cltv_enforced = (
        chain_name == "signet"
        or (chain_name == "bitcoin" and _is_int(height)
            and height >= _CLTV_ACTIVATION_HEIGHT))
    csv_enforced = (
        chain_name == "signet"
        or (chain_name == "bitcoin" and _is_int(height)
            and height >= _CSV_ACTIVATION_HEIGHT))
    for input_index, txin in enumerate(parsed["inputs"]):
        # Round 67: a non-empty witness beside a
        # scriptSig that is neither empty nor exactly
        # a push of a witness program is no spend type
        # at all (BIP 141).
        witness_violation = _witness_form_violation(
            txin, dersig_enforced=dersig_enforced,
            nulldummy_enforced=nulldummy_enforced,
            cltv_enforced=cltv_enforced,
            csv_enforced=csv_enforced,
            tx_version=parsed["version"],
            tx_locktime=parsed["locktime"])
        if witness_violation is not None:
            return False, (f"anchor transaction input "
                           f"{witness_violation}, so no "
                           "consensus node accepts it in "
                           "any block")
        violation = _script_sig_limit_violation(
            txin["script_sig"],
            nulldummy_enforced=nulldummy_enforced,
            dersig_enforced=dersig_enforced,
            cltv_enforced=cltv_enforced,
            csv_enforced=csv_enforced,
            tx_version=parsed["version"],
            tx_locktime=parsed["locktime"],
            input_sequence=txin["sequence"],
            sighash_single_bug=(
                input_index >= len(parsed["outputs"])))
        if violation is not None:
            return False, (f"anchor transaction input scriptSig "
                           f"{violation}, so script execution "
                           "fails and no consensus node accepts "
                           "it in any block")
    return True, ""


def tx_merkle_root(txids: list[bytes]) -> bytes:
    """Bitcoin block tx Merkle root: dSHA-256 pairs, odd duplicated."""
    if not txids:
        raise ValueError("empty txid set")
    level = list(txids)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_dsha256(level[i] + level[i + 1])
                 for i in range(0, len(level), 2)]
    return level[0]


def tx_merkle_branch(txids: list[bytes], index: int) -> list[dict]:
    """Inclusion branch for txids[index]: [{sibling, is_left}, ...]."""
    if not (0 <= index < len(txids)):
        raise IndexError("tx index out of range")
    level = list(txids)
    idx = index
    branch = []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling_idx = idx ^ 1
        branch.append({"sibling": level[sibling_idx],
                       "is_left": sibling_idx < idx})
        level = [_dsha256(level[i] + level[i + 1])
                 for i in range(0, len(level), 2)]
        idx //= 2
    return branch


def verify_tx_branch(txid: bytes, branch: list[dict],
                     header_merkle_root: bytes) -> bool:
    if (not isinstance(txid, bytes) or len(txid) != 32
            or not isinstance(header_merkle_root, bytes)
            or len(header_merkle_root) != 32
            or not isinstance(branch, list)):
        return False
    h = txid
    for step in branch:
        if not isinstance(step, dict):
            return False
        sibling = step.get("sibling")
        if not isinstance(sibling, bytes) or len(sibling) != 32:
            return False
        if not isinstance(step.get("is_left"), bool):
            return False
        h = _dsha256(sibling + h) if step["is_left"] else _dsha256(h + sibling)
    return hmac.compare_digest(h, header_merkle_root)


def embed_anchor(chain: list[dict], height: int, root: bytes,
                 other_txids: list[bytes] | None = None, index: int = 1,
                 chain_name: str = "bitcoin", external: bool = True,
                 tx_bytes: bytes | None = None) -> dict:
    """Mine the anchor transaction into the simulated block `height`.

    Sets that header's Merkle root to the root of a tx tree holding
    the anchor transaction (at `index`, after a simulated coinbase
    and any `other_txids`), then re-chains header hashes from
    `height` on — the simulation of the block that actually got
    mined. Returns the anchor record with the inclusion proof
    attached: {root, block_time, block_height, confirmations, chain,
    external, inclusion: {tx, txid, index, branch}} (hex-encoded).

    Embedding at or before h_F changes B_F itself (the header hash
    commits to the Merkle root), so an honest issuance can never
    anchor in the freshness block: the earliest anchor is h_F + 1.
    The gap lower bound in §8.3 is therefore 1, not 0 (round 19).
    """
    header = header_at(chain, height)
    if header is None:
        raise ValueError(f"height {height} not in chain")
    coinbase = _dsha256(b"sim-coinbase" + height.to_bytes(8, "big"))
    others = [coinbase] + list(other_txids or [])
    # Round 37: index 0 is the coinbase slot. The first transaction
    # in a block is always the coinbase, and an anchor transaction
    # is never a coinbase (anchor_transaction_root rejects one), so
    # an honest anchor sits at index >= 1; constructing one at
    # index 0 models a block no consensus node accepts. Validated
    # before the transaction checks: round 42's overhead bound is
    # index-aware and needs a real index to price.
    if not _is_int(index) or not (1 <= index <= len(others)):
        raise ValueError("anchor tx index out of range (index 0 is "
                         "the coinbase slot)")
    if tx_bytes is None:
        tx = anchor_transaction(root)
        anchor_txid = tx_id(tx)
    else:
        # A real raw transaction (round 23): it must carry root in
        # the canonical OP_RETURN form, and the tree commits to its
        # txid — stripped serialization for SegWit, never the wtxid.
        tx = tx_bytes
        if anchor_transaction_root(tx) != root:
            raise ValueError("anchor transaction does not carry the "
                             "root in exactly one canonical OP_RETURN "
                             "output")
        parsed_tx = parse_bitcoin_transaction(tx)
        anchor_txid = parsed_tx["txid"]
        # Rounds 39-66: nor a block containing an
        # intrinsically invalid transaction (duplicate input,
        # output sum past the money cap, null outpoint, weight
        # leaving no room under the whole-block cap for the
        # height/index/chain-aware overhead: header, count,
        # coinbase, transactions before the anchor; SegWit
        # before mainnet activation; legacy sigop cost past
        # the whole-block cap; scriptSig past the execution
        # limits, carrying an opcode that fails by presence,
        # an unbalanced conditional, a reserved form /
        # OP_RETURN or an undefined opcode (0xBA and above)
        # outside any conditional or inside a branch that
        # necessarily executes (round 55),
        # or a guaranteed combined stack depth past 1,000
        # elements).
        # The constructor's own
        # chain_name is the era-rule source here.
        valid, why = _anchor_tx_intrinsically_valid(
            parsed_tx, height=height, index=index,
            chain_name=chain_name)
        if not valid:
            raise ValueError(why)
        # Round 38: the honest constructor does not model a block
        # containing a transaction that is not final there.
        final, why = _anchor_tx_final_at(parsed_tx, height, chain)
        if not final:
            raise ValueError(why)
    txids = others[:index] + [anchor_txid] + others[index:]
    header["merkle_root"] = tx_merkle_root(txids)
    idx = next(i for i, h in enumerate(chain) if h["height"] == height)
    prev = (chain[idx - 1]["hash"] if idx
            else hashlib.sha256(b"genesis" + b"crono").digest())
    for j in range(idx, len(chain)):
        h = chain[j]
        h["prev_hash"] = prev
        h["hash"] = _header_hash(prev, h["height"], h["time"],
                                 h.get("merkle_root", bytes(32)))
        h.pop("header_bytes", None)  # round 34: see restamp_block
        prev = h["hash"]
    anchor = anchor_root(root, block_time=header["time"],
                         block_height=height, chain=chain_name,
                         external=external)
    anchor["inclusion"] = {
        "tx": tx.hex(),
        "txid": anchor_txid.hex(),
        "index": index,
        "branch": [{"sibling": step["sibling"].hex(),
                    "is_left": step["is_left"]}
                   for step in tx_merkle_branch(txids, index)],
    }
    return anchor


def _verify_anchor_inclusion_detail(anchor: dict, chain: list[dict],
                                    require_real_tx: bool = False,
                                    expected_chain: str | None = None
                                    ) -> tuple[bool, str, bool]:
    """verify_anchor_inclusion, plus whether a real tx was checked.

    `expected_chain` is the verifier-pinned chain name (round
    24); round 43's era rules (mainnet SegWit activation, Signet
    coinbase floors) are read from it, never from the name the
    bundle asserts. Unpinned, only era-independent rules apply.
    """
    if expected_chain is not None and (
            not isinstance(expected_chain, str)
            or not expected_chain):
        raise ValueError("expected chain must be a non-empty string")
    if not isinstance(anchor, dict) or not _is_int(anchor.get("block_height")):
        return False, "anchor record is malformed (no integer block height)", False
    h_a = anchor["block_height"]
    header = header_at(chain, h_a)
    if header is None:
        return False, f"anchor block {h_a} is not in the supplied headers", False
    if anchor.get("block_time") != header["time"]:
        return False, ("anchor block time in the bundle does not match "
                       "the header at h_A on the supplied chain"), False
    inclusion = anchor.get("inclusion")
    if not inclusion:
        return False, ("anchor record carries no transaction inclusion "
                       "proof; the root and height are unchecked bundle "
                       "assertions"), False
    if not isinstance(inclusion, dict):
        return False, "anchor inclusion proof is malformed", False
    try:
        tx = bytes.fromhex(inclusion["tx"])
        root = bytes.fromhex(anchor["root"])
        if not isinstance(inclusion["branch"], list) or any(
                not isinstance(step, dict)
                or not isinstance(step.get("is_left"), bool)
                for step in inclusion["branch"]):
            return False, "anchor inclusion proof is malformed", False
        branch = [{"sibling": bytes.fromhex(step["sibling"]),
                   "is_left": step["is_left"]}
                  for step in inclusion["branch"]]
        claimed_txid = bytes.fromhex(inclusion["txid"])
    except (KeyError, TypeError, ValueError):
        return False, "anchor inclusion proof is malformed", False
    if len(root) != 32 or len(claimed_txid) != 32:
        return False, "anchor inclusion proof is malformed", False
    # The stated index must be the position the branch describes:
    # bit i of the index says whether the sibling at level i sits
    # on the left. An index the branch does not describe is a
    # bundle assertion about where in the block the anchor sits
    # (index 0 would claim the coinbase slot) that nothing checked.
    index = inclusion.get("index")
    if (not _is_int(index) or index < 0
            or index >> len(branch)
            or any(step["is_left"] != bool(index >> level & 1)
                   for level, step in enumerate(branch))):
        return False, ("anchor inclusion index does not match the "
                       "Merkle branch"), False
    # Round 37: a matching branch is not enough -- the position
    # itself must be one an anchor can occupy. Index 0 is the
    # coinbase slot: the first transaction in every block is the
    # coinbase, and this verifier already refuses a coinbase as
    # the anchor transaction (round 23), so an anchor claimed at
    # index 0 -- including the single-transaction block, empty
    # branch, header Merkle root equal to the anchor txid -- is a
    # block with no coinbase, which no consensus node accepts.
    # Reproduced before the fix: an anchor embedded at index 0
    # with an honest branch verified as included. The earlier
    # index check caught only an index the branch did not
    # describe (a lie about position); a truthful claim to an
    # impossible position passed. Same class as rounds 34-36:
    # evidence shaped like a chain/block no node would accept
    # must not verify, however internally consistent it is.
    if index == 0:
        return False, ("anchor transaction claims index 0, the "
                       "coinbase slot: the first transaction in a "
                       "block is always the coinbase and an anchor "
                       "is never a coinbase, so this is a block no "
                       "consensus node accepts"), False
    if tx == anchor_transaction(root):
        if require_real_tx:
            return False, ("anchor transaction is the simulated "
                           "stand-in, not a real transaction carrying "
                           "the root in an OP_RETURN output"), False
        computed_txid, real_tx = tx_id(tx), False
    else:
        # A real raw transaction (round 23): parse it strictly and
        # require the root in exactly one canonical OP_RETURN
        # output. R anywhere else in the bytes — scriptSig,
        # witness, a second OP_RETURN — is a decoy, not a
        # commitment; and the txid is over the stripped
        # serialization, so a SegWit anchor's wtxid never verifies
        # against the header's transaction Merkle root.
        parsed = parse_bitcoin_transaction(tx)
        if parsed is None:
            return False, ("anchor transaction does not commit to "
                           "the anchored root: not a well-formed "
                           "Bitcoin transaction"), False
        carried = anchor_transaction_root(tx)
        if carried is None or not hmac.compare_digest(carried, root):
            return False, ("anchor transaction does not carry the "
                           "anchored root in exactly one canonical "
                           "OP_RETURN output"), False
        # Rounds 39-66: inclusion is not intrinsic
        # validity either. Duplicate inputs, an output sum past
        # the money cap, a null outpoint, a weight leaving no
        # room under the whole-block cap for the
        # height/index/chain-aware overhead (header, transaction
        # count, coinbase, transactions before the anchor) and
        # a SegWit form before the pinned mainnet's activation
        # and a legacy sigop cost past the whole-block cap
        # and a scriptSig past the execution limits, carrying
        # an opcode that fails by presence, carrying an
        # unbalanced conditional, carrying a reserved form
        # / OP_RETURN or an undefined opcode (0xBA and
        # above) outside any conditional or inside a branch
        # that necessarily executes (round 55), or
        # necessarily leaving more than
        # 1,000 elements on the combined
        # main and alt stacks
        # are decidable from the bytes, the claimed height/index
        # and the verifier-pinned chain, and each verified as
        # included before its fix.
        valid, why = _anchor_tx_intrinsically_valid(
            parsed, height=h_a, index=index,
            chain_name=expected_chain)
        if not valid:
            return False, why, False
        # Round 38: inclusion is not finality. Reproduced before
        # the fix, a real anchor transaction with a future height
        # or time locktime (non-final sequence) embedded with an
        # honest branch verified as included in a block no node
        # could accept it in. Same class as rounds 34-37: evidence
        # shaped like a block no node accepts must not verify.
        final, why = _anchor_tx_final_at(parsed, h_a, chain)
        if not final:
            return False, why, False
        computed_txid, real_tx = parsed["txid"], True
    if not hmac.compare_digest(computed_txid, claimed_txid):
        return False, "anchor txid does not match the anchor transaction", False
    header_root = header.get("merkle_root")
    if header_root is None:
        return False, ("supplied header at h_A carries no transaction "
                       "Merkle root to check the branch against"), False
    # Round 131 (regtest lab): byte-order convention. A header carrying
    # raw 80-byte header_bytes states merkle_root in display order
    # (parse_block_header, round 34 field binding), while the tx
    # Merkle branch walks internal-order txids to the internal-order
    # root. Simulated headers (no header_bytes, embed_anchor) state
    # the internal root directly. Comparing display against internal
    # rejected every real-chain anchor inclusion -- reproduced by the
    # regtest lab's first end-to-end run; the Signet lab's fetch had
    # compensated by stating the internal root, which then failed the
    # round-34 field binding instead. One convention now: dict fields
    # are display order whenever header_bytes is present.
    branch_root = (header_root[::-1] if "header_bytes" in header
                   else header_root)
    if not verify_tx_branch(claimed_txid, branch, branch_root):
        return False, ("anchor transaction is not in the claimed block: "
                       "Merkle branch does not lead to the header's "
                       "Merkle root at h_A"), False
    return True, "anchor transaction included in block h_A", real_tx


def verify_anchor_inclusion(anchor: dict, chain: list[dict],
                            require_real_tx: bool = False,
                            expected_chain: str | None = None
                            ) -> tuple[bool, str]:
    """Check the anchor root really sits in the claimed block.

    Every value is recomputed or read from the headers: the anchor
    transaction must commit to the anchor's root, its txid must
    match, the Merkle branch must lead to the Merkle root committed
    in the header at h_A, and the stated block time must equal that
    header's time. Returns (ok, reason).

    The transaction may be the simulated stand-in
    (anchor_transaction) or a real raw Bitcoin transaction, which
    is parsed strictly and must carry the root in exactly one
    canonical OP_RETURN output (round 23). With
    `require_real_tx=True` — the production setting — the
    stand-in rejects: a tagged byte string is not an anchor anyone
    mined. Without it the stand-in still verifies, for the
    simulated chain's measurements, exactly as
    `require_anchor_inclusion=False` and an unset `pow_max_target`
    keep their simulated meanings; a production verifier sets all
    three.

    Round 37: the anchor must not claim index 0. That slot is the
    coinbase's in every block, and an anchor transaction is never
    a coinbase, so a branch honestly describing index 0 (or an
    empty branch for a single-transaction block) describes a
    block no consensus node accepts; it rejects however well the
    branch leads to the header's Merkle root. The same check
    covers the receipt anchor, which shares this inclusion path.

    Round 38: a real anchor transaction must also be FINAL in the
    claimed block -- locktime zero or already passed (height
    locktimes against h_A, time locktimes against the
    median-time-past of h_A - 1 per BIP 113, never the raw stamp),
    or every input sequence final. A future-locked anchor with an
    honest branch previously verified as included in a block that
    cannot contain it.

    Round 39: a real anchor transaction must also be intrinsically
    valid -- no duplicate input outpoint, output values summing no
    further than the money cap, no null outpoint input. Each is
    decidable from the bytes alone and each previously verified as
    included with an honest branch.

    Round 40: intrinsic validity includes the block-weight cap --
    an anchor weighing 4,000,000 weight units or more (BIP 141)
    fits in no block, which must also contain a coinbase. Byte
    length is not weight: legacy bytes weigh 4x, witness bytes 1x.

    Rounds 41-42: the bound is cap-minus-overhead, and the
    overhead is height- and index-aware -- header, transaction
    count (wider past 252 transactions), coinbase (BIP 34 height
    push from height 227,931; witness commitment when the anchor
    is SegWit) and at least 240 weight units per transaction
    between coinbase and anchor. An anchor leaving no room for
    that overhead rejects however honest its branch is.

    Round 43: era rules are chain-aware, read from the
    verifier-pinned `expected_chain` (never the bundle's own
    chain name): a SegWit anchor below mainnet's activation
    height 481,824 rejects, and on Signet the coinbase floor
    carries the BIP 34 height push at every height plus the
    BIP 141 witness commitment BIP 325 requires in every block.
    Unpinned, only the era-independent rules apply -- identity
    unchecked means era unchecked, reported as such upstream.

    Round 44: intrinsic validity includes the block sigop
    budget -- the anchor's legacy sigop term (its own scripts,
    CHECKMULTISIG forms a flat 20, costed x4) is a floor on
    the containing block's 80,000 cap, so an anchor busting it
    alone fits in no block, however light it weighs.

    Round 45: intrinsic validity includes the scriptSig
    execution limits -- 10,000 bytes, 201 non-push operations,
    520 bytes per pushed element, no truncated push -- because
    each input scriptSig is executed at block validation
    whatever output it spends. Output scripts are not executed
    at creation and are not held to these limits.

    Round 46: intrinsic validity also refuses a scriptSig
    carrying a disabled opcode or OP_VERIF / OP_VERNOTIF,
    which fail script execution by presence alone, unexecuted
    branches included; reserved forms and OP_RETURN, which
    fail only when executed, are not refused on presence.

    Round 47: intrinsic validity also requires the
    scriptSig's conditionals to balance -- a lone OP_ELSE /
    OP_ENDIF or a conditional still open at the end is an
    unbalanced conditional in no block; repeated OP_ELSE at
    one level only toggles it and still verifies.

    Round 48: intrinsic validity also refuses the reserved
    forms and OP_RETURN at conditional depth zero in the
    scriptSig, where execution necessarily reaches them;
    inside a conditional they may be unexecuted and still
    verify.

    Round 49: intrinsic validity also refuses a scriptSig
    whose guaranteed combined main-plus-alt stack depth --
    priced from depth-zero pushes, OP_DUP, OP_DROP and
    alt-stack moves, reset by conditionals and unmodelled
    opcodes -- passes 1,000 elements; exactly 1,000 and
    pushes inside a conditional still verify. Round 50
    prices the remaining stack-manipulation opcodes by
    fixed net effect in that floor, and round 51 the
    arithmetic, logic, hash and signature forms too.
    Round 52: intrinsic validity also refuses an undefined
    opcode (0xBA and above -- OP_CHECKSIGADD is
    tapscript-only, 0xBB..0xFE unassigned, 0xFF invalid)
    at conditional depth zero in the scriptSig, where
    execution necessarily reaches it; inside a conditional
    it may be unexecuted and still verifies. Round 53:
    intrinsic validity also refuses a scriptSig whose
    opcode needs more main-stack elements than can have
    been pushed before the first conditional or
    CHECKMULTISIG form -- a guaranteed underflow from the
    empty initial stack -- or OP_FROMALTSTACK with an
    empty alt stack; after a conditional or CHECKMULTISIG
    form no underflow is claimed. Round 54: intrinsic
    validity also refuses a scriptSig that fails on its
    known stack contents before the first conditional --
    OP_VERIFY on a known false top, known unequal VERIFY
    operands, a known OP_PICK / OP_ROLL index out of
    range, a numeric opcode on a known operand over the
    4-byte script-number limit, or OP_CHECKMULTISIG with
    known counts out of range or short of elements.
    """
    ok, why, _ = _verify_anchor_inclusion_detail(
        anchor, chain, require_real_tx=require_real_tx,
        expected_chain=expected_chain)
    return ok, why



def freshness_record(chain: list[dict], height: int,
                     g_max: int = G_MAX_REFERENCE,
                     chain_name: str = "bitcoin") -> dict:
    """Read the freshness commitment from the chain at height h_F.

    Returns the record the issuer publishes with the bundle:
    the block hash B_F, its height, the freshness time F (MTP at
    h_F — the conservative lower bound), the raw block time (for
    display only; never used as F), the chain name, and the
    published maximum anchor gap G_max, fixed before issuance.

    `chain_name` names the chain the record was read from ("bitcoin"
    by default; "signet" for the Signet lab chain — the freshness
    and anchor records must name the same chain or verification
    rejects the bundle).
    """
    header = header_at(chain, height)
    if header is None:
        raise ValueError(f"height {height} not in chain")
    return {
        "block_hash": header["hash"].hex(),
        "height": height,
        "time": median_time_past(chain, height),
        "block_time": header["time"],
        "chain": chain_name,
        "g_max": g_max,
    }


def _normalize_checkpoint(checkpoint) -> tuple[int, bytes]:
    """Validate verifier-configured checkpoint; raise on nonsense.

    A checkpoint is (height, block hash) the verifier knows from its
    own source — its node's tip, a hardcoded genesis/checkpoint, an
    independently fetched header — never from the bundle. The hash
    may be 32 bytes or its 64-char hex form. Configuration errors
    raise (round 21): a silently ignored checkpoint would read as
    chain identity checked when nothing was.
    """
    if (not isinstance(checkpoint, (tuple, list))
            or len(checkpoint) != 2):
        raise ValueError("checkpoint must be a (height, block hash) pair")
    height, block_hash = checkpoint
    if not _is_int(height) or height < 0:
        raise ValueError("checkpoint height must be an integer >= 0")
    if isinstance(block_hash, str):
        try:
            block_hash = bytes.fromhex(block_hash)
        except ValueError:
            raise ValueError(
                "checkpoint block hash is not valid hex") from None
    if not isinstance(block_hash, bytes) or len(block_hash) != 32:
        raise ValueError("checkpoint block hash must be 32 bytes")
    return height, block_hash


def verify_issuance_window(claimed_send_time: int, freshness: dict,
                           anchor: dict, chain: list[dict] | None = None,
                           k_a: int = K_A_REFERENCE,
                           published_g_max: int = G_MAX_REFERENCE,
                           pow_max_target: int | None = None,
                           checkpoint=None,
                           expected_chain: str | None = None,
                           require_difficulty_schedule: bool = False,
                           pow_limit_bits: int = BITCOIN_POW_LIMIT_BITS
                           ) -> dict:
    """Verify the CronoHash issuance window for a claimed send time S.

    Returns {"ok", "window", "gap_blocks", "reason",
    "freshness_checked_against_chain", "anchor_checked_against_chain",
    "header_chain_checked", "header_pow_checked",
    "difficulty_schedule_checked", "checkpoint_checked",
    "chain_name_checked", "anchor_time_delayed", "window_width",
    "window_width_cap", "window_width_cap_checked"}. This is the
    window arithmetic given
    h_A; whether the root really sits in block h_A is the inclusion
    check in verify_issued_message (round 19), which is the full
    bundle verifier. Checks, in order:
      1. Headers are supplied, they form one internally consistent
         chain (verify_header_chain, round 20: consecutive heights,
         prev_hash linkage, BIP 113 — a tampered, gapped or
         reordered header list previously verified like an honest
         one; internal consistency is not proof-of-work or chain
         identity, which remain the verifier's own source/checkpoint),
         and B_F is a real block hash at height
         h_F on the chain, and the bundle's freshness time equals
         the median-time-past at h_F recomputed from those headers
         (round 18: the bundle's "time" field is never trusted —
         lying about it backdated a claim by up to the width cap
         with no miner skew at all). Without headers the issuance
         claim does NOT verify: a freshness record the verifier
         cannot check against the chain is exactly the intermediary
         §8.4 rejects, and ok=True with a "not checked" flag still
         reads as a pass to any binary downstream. The claimed
         window is still reported, unchecked.
      2. Freshness and anchor are on the same chain, and the anchor
         is on an external public chain.
      3. 1 <= h_A - h_F <= G_max (gap 0, a same-block anchor, is
         not issuable — §8.3, round 19; the verifier previously
         still accepted it when the freshness record was taken
         after the anchor was embedded, round 20), where the
         enforced G_max is the
         smaller of the bundle's value and `published_g_max`, the
         per-chain value the verifier knows independently of the
         bundle (reference 6). Round 18: trusting the bundle's
         G_max alone let an issuer commit today to an old block
         hash and inflate G_max to match — unbounded backdating,
         and the width cap could not catch it because W_max grows
         with the gap. A bundle may publish a stricter G_max than
         the chain's; it may not widen it.
      4. F <= S <= A, where F is the freshness time (MTP at h_F,
         recomputed per check 1) and A is the confirmation-delayed
         anchor time (MTP at h_A + k_a, reference K_A = 6) —
         never the anchor block's raw, miner-chosen timestamp (see
         anchor_time). If the supplied headers do not reach
         h_A + k_a, verification fails with a reason saying the
         verifier must wait for k_a confirmations past the anchor;
         the basic timestamp (S <= A_raw) may still hold.
      5. A - F <= W_max = 10800 + 600 * gap seconds, the published
         maximum window width adopted 2026-12-12 (round 17). This
         is what rejects the combined skew's widened window, which
         G_max (blocks, not seconds) cannot.
    A bundle that fails here may still verify as a basic timestamp
    (S <= A); the issuance-window claim is what is rejected.

    Round 22: with `pow_max_target` set (the verifier's configured
    target ceiling for this chain), the relied-on headers must also
    carry their 80-byte headers and meet proof-of-work under that
    ceiling (verify_header_pow) — internal consistency alone let a
    fabricated list pass, and a target taken from the header's own
    nBits alone would let an easy-bits fabrication mine itself.
    Without it, PoW is reported unchecked
    (`header_pow_checked` False), never silently assumed: the
    simulated chain has no work to check, and a production verifier
    must set the ceiling for the chain it means to check.

    Round 21: the bundle is untrusted input, so malformed fields
    reject with a reason instead of raising — a verifier that
    crashes on `g_max: "999"` or a missing height has no defined
    verdict for exactly the bundles an attacker controls. Heights,
    times and G_max must be integers (not bool/float/str, which
    Python equality would silently coerce), and `external` must be
    the boolean True, not a truthy string. Verifier configuration
    (`k_a`, `published_g_max`) still raises on nonsense: that is
    the verifier's own error, not the bundle's.

    Round 24: chain identity can be pinned instead of asserted.
    Rounds 20-23 made a supplied header list internally consistent,
    worked and anchored — but a wholly fabricated, self-consistent
    chain set in 2010 still verified, because nothing tied the list
    to the chain the verifier meant, and the bundle's chain name
    was only checked against itself (freshness vs anchor), so a
    bundle could relabel the chain freely. `checkpoint` is a
    (height, block hash) pair from the verifier's own source: the
    supplied headers must cover the whole span from the checkpoint
    to the relied-on range (or from the relied-on range to a later
    checkpoint, e.g. a known tip) as one consecutive linked chain,
    and the header at the checkpoint height must hash to the
    checkpoint hash — so the relied-on headers are ancestors or
    descendants of a block the verifier already trusts, not a list
    invented wholesale. `expected_chain` pins the chain name both
    records must carry. Without them, identity is reported
    unchecked (`checkpoint_checked` / `chain_name_checked` False),
    never assumed — the same discipline as `header_pow_checked`
    and `anchor_real_tx_checked`. A checkpoint still does not prove
    most-work: it proves continuity with one known block, which is
    exactly what a verifier reading headers from its own node gets
    for free and a verifier handed a list must demand explicitly.

    Round 35: `require_difficulty_schedule=True` (the production
    setting alongside the PoW ceiling) additionally checks that
    nBits follows the chain's difficulty schedule
    (verify_difficulty_schedule): constant within a period, exact
    retarget at a boundary, canonical encoding at or below the
    verifier-configured pow limit (`pow_limit_bits`). A ceiling
    alone let headers change difficulty at every block mid-period
    and still meet proof-of-work -- a spliced list no consensus
    node accepts. Without it the schedule is reported unchecked
    (`difficulty_schedule_checked` False), never assumed: the
    simulated chain has no nBits to check.

    Round 36: when a checkpoint is configured, the PoW ceiling and
    the difficulty schedule cover the whole checkpoint span, not
    only the relied-on range. Before, both stopped at h_F - 10, so
    reproduced this round, a list whose bridge from the checkpoint
    to the relied-on range was simulated headers carrying no work
    at all -- only the relied-on tail mined, at easy bits under
    the ceiling -- verified with checkpoint, PoW and schedule all
    reported checked. Continuity with a trusted block is evidence
    only if every header carrying that continuity is worked; an
    unworked bridge is a fork the presenter invented between the
    checkpoint and the window, however honest the tail is.
    """
    if not _is_int(k_a) or k_a < 0:
        raise ValueError("confirmation delay K_A must be an integer >= 0")
    if not _is_int(published_g_max) or published_g_max < 0:
        raise ValueError("published G_max must be an integer >= 0")
    if pow_max_target is not None and (not _is_int(pow_max_target)
                                       or pow_max_target <= 0):
        raise ValueError("PoW target ceiling must be a positive integer")
    checkpoint_pair = (_normalize_checkpoint(checkpoint)
                       if checkpoint is not None else None)
    if expected_chain is not None and (not isinstance(expected_chain, str)
                                       or not expected_chain):
        raise ValueError("expected chain must be a non-empty string")
    if not isinstance(require_difficulty_schedule, bool):
        raise ValueError("require_difficulty_schedule must be a boolean")
    if compact_target(pow_limit_bits) is None:
        raise ValueError("pow limit bits is not a valid target encoding")
    result = {"ok": False, "window": None, "gap_blocks": None, "reason": "",
              "freshness_checked_against_chain": False,
              "anchor_checked_against_chain": False,
              "anchor_real_tx_checked": False,
              "header_chain_checked": False,
              "header_pow_checked": False,
              "difficulty_schedule_checked": False,
              "checkpoint_checked": False,
              "chain_name_checked": False,
              "anchor_time_delayed": False,
              "window_width": None, "window_width_cap": None,
              "window_width_cap_checked": False}
    malformed = None
    if not _is_int(claimed_send_time):
        malformed = "claimed send time is not an integer"
    elif not isinstance(freshness, dict) or not isinstance(anchor, dict):
        malformed = "freshness and anchor records must be objects"
    elif not _is_int(freshness.get("height")):
        malformed = "freshness height is not an integer"
    elif not _is_int(freshness.get("time")):
        malformed = "freshness time is not an integer"
    elif ("block_time" in freshness
            and not _is_int(freshness["block_time"])):
        malformed = "freshness block time is not an integer"
    elif ("g_max" in freshness and not _is_int(freshness["g_max"])):
        malformed = "bundle G_max is not an integer"
    elif not _is_int(anchor.get("block_height")):
        malformed = "anchor block height is not an integer"
    elif not _is_int(anchor.get("block_time")):
        malformed = "anchor block time is not an integer"
    elif chain is not None and not isinstance(chain, list):
        malformed = "supplied headers are not a list"
    if malformed:
        result["reason"] = f"malformed bundle: {malformed}"
        return result
    h_f = freshness["height"]
    # The bundle may publish a stricter G_max, never a wider one
    # than the chain's published value the verifier already knows.
    g_max = min(freshness.get("g_max", G_MAX_REFERENCE), published_g_max)

    if chain is not None:
        # Only the headers the window is read from are evidence:
        # h_F - 10 (freshness median) through h_A + K_A (anchor
        # median). Check exactly those as one chain (round 20).
        relied_through = max(h_f, anchor.get("block_height", 0) + k_a)
        chain_ok, chain_why = verify_header_chain(
            chain, from_height=h_f - 10, through_height=relied_through)
        if not chain_ok:
            result["reason"] = ("supplied headers are not one valid "
                                f"chain: {chain_why}")
            return result
        result["header_chain_checked"] = True
        # Round 36: a configured checkpoint makes the whole span
        # between it and the relied-on range evidence, so the work
        # checks cover that span too (see docstring).
        work_from, work_through = h_f - 10, relied_through
        if checkpoint_pair is not None:
            work_from = min(checkpoint_pair[0], work_from)
            work_through = max(checkpoint_pair[0], work_through)
        if pow_max_target is not None:
            pow_ok, pow_why = verify_header_pow(
                chain, pow_max_target, from_height=work_from,
                through_height=work_through)
            if not pow_ok:
                result["reason"] = (f"proof-of-work check failed: "
                                    f"{pow_why}")
                return result
            result["header_pow_checked"] = True
        if require_difficulty_schedule:
            sched_ok, sched_why = verify_difficulty_schedule(
                chain, from_height=work_from,
                through_height=work_through,
                pow_limit_bits=pow_limit_bits)
            if not sched_ok:
                result["reason"] = (f"difficulty schedule check "
                                    f"failed: {sched_why}")
                return result
            result["difficulty_schedule_checked"] = True
        if checkpoint_pair is not None:
            # Round 24: continuity with a block the verifier already
            # trusts. The supplied list must cover the entire span
            # between the checkpoint and the relied-on range as one
            # consecutive linked chain — a checkpoint the list does
            # not reach, a gap between checkpoint and relied-on
            # headers, or a different hash at the checkpoint height
            # all reject. Without this, a fabricated self-consistent
            # list (rounds 20-23 check consistency, work and anchor,
            # not identity) verifies as any chain at any date.
            cp_height, cp_hash = checkpoint_pair
            span_from = min(cp_height, h_f - 10)
            span_through = max(cp_height, relied_through)
            if (header_at(chain, span_from) is None
                    or header_at(chain, span_through) is None):
                result["reason"] = (
                    f"supplied headers do not cover the span from "
                    f"the verifier checkpoint at height {cp_height} "
                    f"to the relied-on headers ({span_from}.."
                    f"{span_through}); chain identity is unproven")
                return result
            span_ok, span_why = verify_header_chain(
                chain, from_height=span_from,
                through_height=span_through)
            if not span_ok:
                result["reason"] = (
                    "supplied headers are not one chain from the "
                    f"verifier checkpoint: {span_why}")
                return result
            cp_header = header_at(chain, cp_height)
            if not hmac.compare_digest(cp_header["hash"], cp_hash):
                result["reason"] = (
                    f"header at the verifier checkpoint height "
                    f"{cp_height} does not hash to the checkpoint "
                    "hash; the supplied headers are not the chain "
                    "the verifier meant to check")
                return result
            result["checkpoint_checked"] = True
        header = header_at(chain, h_f)
        if header is None or header["hash"].hex() != freshness.get("block_hash"):
            result["reason"] = ("freshness block hash is not a real block hash "
                                f"at height {h_f} on the supplied chain")
            return result
        # F comes from the headers, never from the bundle: a bundle
        # that states a different freshness time (or raw block time)
        # than the chain shows is rejected, not silently corrected,
        # so the discrepancy is visible to whoever reads the result.
        if freshness.get("time") != median_time_past(chain, h_f):
            result["reason"] = ("freshness time in the bundle does not match "
                                "the median-time-past at h_F recomputed "
                                "from the supplied headers")
            return result
        if freshness.get("block_time", header["time"]) != header["time"]:
            result["reason"] = ("freshness block time in the bundle does not "
                                "match the header at h_F on the supplied "
                                "chain")
            return result
        result["freshness_checked_against_chain"] = True

    if freshness.get("chain") != anchor.get("chain"):
        result["reason"] = "freshness and anchor are on different chains"
        return result
    if expected_chain is not None:
        # Round 24: matching each other is not matching the chain
        # the verifier meant — both records can be relabelled
        # together. Pin the name from verifier configuration.
        if freshness.get("chain") != expected_chain:
            result["reason"] = (
                f"bundle names chain {freshness.get('chain')!r}, "
                f"not the chain the verifier expected "
                f"({expected_chain!r})")
            return result
        result["chain_name_checked"] = True
    if anchor.get("external") is not True:
        result["reason"] = "anchor is not on an external public chain"
        return result

    h_a = anchor["block_height"]
    gap = h_a - h_f
    result["gap_blocks"] = gap
    if gap < 0:
        result["reason"] = "anchor block precedes the freshness block"
        return result
    if gap == 0:
        result["reason"] = ("anchor block is the freshness block "
                            "(gap 0): a same-block anchor is not "
                            "issuable, because the anchor transaction "
                            "in block h_F would change that block's "
                            "Merkle root and therefore B_F itself "
                            "(§8.3); the earliest anchor is h_F + 1")
        return result
    if gap > g_max:
        result["reason"] = (f"anchor gap {gap} blocks exceeds the enforced "
                            f"G_max of {g_max} blocks (the smaller of the "
                            "bundle's value and the chain's published "
                            f"G_max of {published_g_max})")
        return result
    if chain is not None:
        # The stated anchor block time is a bundle assertion too
        # (round 19): it must equal the header's time at h_A.
        anchor_header = header_at(chain, h_a)
        if anchor_header is None:
            result["reason"] = (f"anchor block {h_a} is not in the "
                                "supplied headers")
            return result
        if anchor.get("block_time") != anchor_header["time"]:
            result["reason"] = ("anchor block time in the bundle does "
                                "not match the header at h_A on the "
                                "supplied chain")
            return result

    f_time = freshness["time"]
    if chain is not None:
        try:
            a_time = anchor_time(chain, h_a, k_a)
        except ValueError:
            result["reason"] = (f"chain headers do not reach h_A + K_A "
                                f"({h_a} + {k_a}); the verifier "
                                "must wait for K_A confirmations past the "
                                "anchor before the issuance window can be "
                                "checked")
            return result
        result["anchor_time_delayed"] = True
    else:
        a_time = anchor["block_time"]
    result["window"] = (f_time, a_time)
    result["window_width"] = a_time - f_time
    result["window_width_cap"] = window_width_cap(gap)
    if claimed_send_time < f_time:
        result["reason"] = "claimed send time precedes the freshness time F"
        return result
    if claimed_send_time > a_time:
        result["reason"] = "claimed send time is after the anchor time A"
        return result
    if require_difficulty_schedule \
            and not result["difficulty_schedule_checked"]:
        result["reason"] = ("the difficulty schedule check was "
                            "configured but no chain headers were "
                            "supplied to check it against")
        return result
    if checkpoint_pair is not None and not result["checkpoint_checked"]:
        # A checkpoint was configured but no headers were supplied
        # to check it against: identity was demanded and not proven.
        result["reason"] = ("a verifier checkpoint was configured but "
                            "no chain headers were supplied to check "
                            "continuity against it")
        return result
    if not result["anchor_time_delayed"]:
        # No headers: B_F, F and the delayed A are all unchecked, so
        # the issuance claim cannot verify — only the basic
        # timestamp (S <= A_raw) may hold. The claimed window above
        # is reported for inspection, not endorsed.
        result["reason"] = ("chain headers are required to verify an "
                            "issuance claim; without them the freshness "
                            "record and anchor time are unchecked bundle "
                            "assertions (the basic timestamp S <= A may "
                            "still hold)")
        return result
    result["window_width_cap_checked"] = True
    if result["window_width"] > result["window_width_cap"]:
        result["reason"] = (
            f"issuance window width {result['window_width']} s "
            f"exceeds the published maximum W_max of "
            f"{result['window_width_cap']} s for a gap of "
            f"{gap} blocks")
        return result
    result["ok"] = True
    result["reason"] = "issuance verified inside [F, A]"
    return result


def verify_issued_message(leaf: bytes, proof: list[dict], anchor: dict,
                          freshness: dict, claimed_send_time: int,
                          chain: list[dict] | None = None,
                          k_a: int = K_A_REFERENCE,
                          published_g_max: int = G_MAX_REFERENCE,
                          require_anchor_inclusion: bool = True,
                          pow_max_target: int | None = None,
                          require_real_anchor_tx: bool = False,
                          checkpoint=None,
                          expected_chain: str | None = None,
                          require_difficulty_schedule: bool = False,
                          pow_limit_bits: int = BITCOIN_POW_LIMIT_BITS
                          ) -> dict:
    """Anchored-leaf + issuance-window verification.

    This is NOT the full bundle verifier (round 29): the leaf is
    taken as given, so any anchored leaf — a random leaf, another
    message's leaf, a leaf signed by an attacker's key — verifies
    here if the window does, because nothing in this function
    recomputes H from the claimed content or checks the author
    signature. Callers verifying a claimed message must use
    verify_issued_bundle, which composes those checks fail-closed;
    this function remains the leaf/window layer beneath it (and
    the measurement path for fictional anchors).

    The Merkle proof must place the signature-bound leaf in the
    anchored batch, the anchor transaction must provably sit in
    block h_A on the supplied headers (round 19: tx committing to
    the root + Merkle branch to the header's Merkle root — without
    it, an invented root and height backdated a fabrication without
    limit), and the claimed send time must lie inside the issuance
    window [F, A]. Any part failing rejects the bundle as an
    issuance (the basic timestamp may still hold).

    `require_anchor_inclusion=False` exists only for measurements
    whose anchor is fictional by construction (the frozen real-header
    windows: the timestamps are real, but no anchor transaction was
    ever mined into those blocks, and embedding one would change
    their hashes). It must never be used on a real bundle: with it,
    h_A and the root are bundle assertions again.
    `require_real_anchor_tx=True` is the production setting for the
    anchor transaction itself (round 23): the simulated stand-in
    rejects and only a real raw transaction carrying the root in
    exactly one canonical OP_RETURN output verifies, reported as
    `anchor_real_tx_checked`. Combining it with
    `require_anchor_inclusion=False` is contradictory verifier
    configuration and raises (round 24): before that, the
    production setting was silently ignored on exactly the path
    where the anchor is unchecked. `checkpoint` / `expected_chain`
    pin chain identity (round 24, see verify_issuance_window).
    """
    if require_real_anchor_tx and not require_anchor_inclusion:
        raise ValueError(
            "require_real_anchor_tx cannot be combined with "
            "require_anchor_inclusion=False: the real-transaction "
            "check would silently not run")
    base = {"ok": False, "window": None, "gap_blocks": None, "reason": "",
            "freshness_checked_against_chain": False,
            "anchor_checked_against_chain": False,
            "anchor_real_tx_checked": False,
            "header_chain_checked": False,
            "header_pow_checked": False,
            "difficulty_schedule_checked": False,
            "checkpoint_checked": False,
            "chain_name_checked": False,
            "anchor_time_delayed": False,
            "window_width": None, "window_width_cap": None,
            "window_width_cap_checked": False}
    if not verify_anchored_message(leaf, proof, anchor):
        base["reason"] = "message is not in the anchored batch"
        return base
    if require_anchor_inclusion and chain is not None:
        included, why, real_tx = _verify_anchor_inclusion_detail(
            anchor, chain, require_real_tx=require_real_anchor_tx,
            expected_chain=expected_chain)
        if not included:
            base["reason"] = why
            return base
        result = verify_issuance_window(
            claimed_send_time, freshness, anchor, chain, k_a=k_a,
            published_g_max=published_g_max,
            pow_max_target=pow_max_target, checkpoint=checkpoint,
            expected_chain=expected_chain,
            require_difficulty_schedule=require_difficulty_schedule,
            pow_limit_bits=pow_limit_bits)
        result["anchor_checked_against_chain"] = True
        result["anchor_real_tx_checked"] = real_tx
        return result
    return verify_issuance_window(claimed_send_time, freshness, anchor,
                                  chain, k_a=k_a,
                                  published_g_max=published_g_max,
                                  pow_max_target=pow_max_target,
                                  checkpoint=checkpoint,
                                  expected_chain=expected_chain,
                                  require_difficulty_schedule=(
                                      require_difficulty_schedule),
                                  pow_limit_bits=pow_limit_bits)


def verify_issued_bundle(body, headers, attachments, salt,
                         author_public_key, author_signature, proof,
                         anchor, freshness, claimed_send_time,
                         chain: list[dict] | None = None, *,
                         receipt=None, recipient_public_key=None,
                         expected_recipient: str | None = None,
                         expected_receipt_status: str = "delivered",
                         expected_signer_role: str | None = None,
                         receipt_proof=None, receipt_anchor=None,
                         max_receipt_anchor_delay_seconds: int = (
                             RECEIPT_ANCHOR_DELAY_MAX_REFERENCE),
                         max_server_receipt_anchor_delay_seconds: int = (
                             SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE),
                         k_a: int = K_A_REFERENCE,
                         published_g_max: int = G_MAX_REFERENCE,
                         pow_max_target: int | None = None,
                         require_real_anchor_tx: bool = False,
                         checkpoint=None,
                         expected_chain: str | None = None,
                         require_difficulty_schedule: bool = False,
                         pow_limit_bits: int = BITCOIN_POW_LIMIT_BITS
                         ) -> dict:
    """Verify a claimed issued message end to end (round 29).

    Until this round the PoC had every check but no composition:
    verify_issued_message takes the leaf as given, so reproduced
    this round, a batch of purely random leaves — no content, no
    author, no signature anywhere — verified as "issuance verified
    inside [F, A]", and so did a leaf signed by an attacker's key.
    Each pillar was sound; the bundle verdict was whatever the
    caller remembered to check before calling, and the demo's own
    §8 flow never verified the author signature at all. A verdict
    that depends on the caller not forgetting a step is the
    composition version of every earlier round's trap: the artifact
    does not say what it attests, so it is read as attesting the
    most.

    This verifier therefore recomputes everything from the claim:
    H from body/headers/attachments, the 32-byte salt and B_F read
    from the freshness record (canonical hex only); the author
    signature under `author_public_key`, which the verifier pins
    from its own source — a key carried in the bundle would prove
    nothing about whose key it is, the round-26 receipt lesson
    applied to Pillar A; the signature-bound leaf from H and the
    signature bytes; then the anchored-leaf/window layer
    (verify_issued_message) with anchor inclusion always required
    — the measurement-only require_anchor_inclusion=False escape
    hatch is deliberately not exposed here. Malformed bundle
    fields reject with a reason, never raise (round 21); verifier
    configuration errors (a malformed pinned key, an unknown
    expected status/role) raise, as in verify_issuance_window.

    Delivery (Pillar C) is claimed only when `receipt` is given,
    and then it must be pinned whole: recipient public key,
    expected recipient and expected signer role are all required,
    because an unpinned receipt proves delivery to whoever it
    names, signed by whichever key it carries. Without a receipt
    the result reports receipt_checked=False — issuance verified,
    delivery not claimed — never a silent pass. The result adds
    author_signature_checked, receipt_checked, message_hash and
    author_leaf (hex) to the verify_issued_message fields, so a
    later receipt can be bound to exactly this authored form.
    Identity binding of the pinned keys to people remains
    deployment, as everywhere in this PoC.

    Round 30: a receipt's `claimed_received_at` is the signer's
    clock assertion — signing it does not make it true (round 26
    said so; the bundle verdict then ignored it, and even reported
    "issuance and delivery verified inside [F, A]" for a receipt
    claiming receipt in 2010, or a decade in the future, signed at
    any later date with no anchor at all). A presented receipt
    that claims a receipt time must therefore anchor it:
    `receipt_proof` + `receipt_anchor` place `receipt_hash` (the
    signed payload and signature bytes) in a batch whose anchor
    transaction is included in a block after h_F on the same
    chain, with the header chain checked through the receipt
    anchor's confirmation-delayed bound, and the claimed time
    must lie between the claimed send time and that bound
    (median-time-past at h_R + K_A, the same delayed reading as
    A). An unanchored receipt with no claimed time still verifies
    as what it is — a signed status statement, reported with
    receipt_anchor_checked=False — and the verdict no longer
    reads as delivery inside [F, A]: delivery can honestly happen
    after A, and only the anchor bounds when the signed receipt
    existed.

    Round 31: that bound must also be prompt. Round 30 capped
    nothing, so reproduced this round, a receipt signed and
    anchored about a year after sending, claiming receipt ten
    minutes after the claimed send, verified as "claimed receipt
    time bounded by its anchor" -- true, and worthless: the
    signer kept a year of backdating room. A claimed receipt time
    now counts only if the confirmation-delayed anchor bound
    minus the claimed time is at most
    `max_receipt_anchor_delay_seconds`, the verifier's published
    D_max (reference 7 days; a server receipt normally anchors
    within hours, a client receipt may wait for a device, and
    congestion may defer anchoring for days). Past the cap the
    bundle rejects, as an unanchored claimed time does: the
    presenter claimed a time the artifacts do not credit, and
    returning ok with a not-checked flag is the round-18 trap.
    A receipt claiming no time is unaffected -- it may anchor
    whenever, as a signed status statement -- and a genuinely
    late delivery anchored promptly after its claimed receipt
    still verifies: the cap is on anchor delay after the claimed
    receipt, not on delivery delay after sending. The measured
    delay and the cap are reported
    (`receipt_anchor_delay_seconds`,
    `receipt_anchor_delay_cap_checked`) so the backdating room a
    passing claim kept is stated, not implied to be zero.

    Round 32: that cap is role-aware. The 7-day reference is
    sized for a client receipt waiting for a device, but it
    applied to server receipts too -- reproduced, a server
    receipt anchored about 3 days after its claimed receipt
    verified by default, so always-on infrastructure kept a
    week of backdating room it never needs: a server receipt
    enters the next batch (reference 10 minutes, Tier-3 cap 60)
    and its honest measured delay is hours. A server receipt is
    now also held to
    `max_server_receipt_anchor_delay_seconds` (reference 24
    hours, absorbing a day of congestion/outage retry and the
    up-to-7200 s maximum-future stamp inflation). The generic
    cap is the overall ceiling and the server cap a tighter
    sub-cap, the effective cap being the smaller of the two:
    widening the generic cap alone never widens a server
    receipt, and crediting a server delay past the generic
    ceiling takes publishing both wider. The effective cap is
    reported
    (`receipt_anchor_delay_cap_seconds`). The role is the
    verifier-pinned expected role the receipt was just checked
    against, never a role read from the bundle at face value.
    """
    if not isinstance(author_public_key, bytes) \
            or len(author_public_key) != 32:
        raise ValueError("pinned author public key must be 32 bytes")
    if recipient_public_key is not None and (
            not isinstance(recipient_public_key, bytes)
            or len(recipient_public_key) != 32):
        raise ValueError("pinned recipient public key must be 32 bytes")
    if expected_receipt_status not in RECEIPT_STATUSES:
        raise ValueError(
            f"unknown expected receipt status: {expected_receipt_status!r}")
    if expected_signer_role is not None \
            and expected_signer_role not in RECEIPT_SIGNER_ROLES:
        raise ValueError(
            f"unknown expected signer role: {expected_signer_role!r}")
    if not _is_int(max_receipt_anchor_delay_seconds) \
            or max_receipt_anchor_delay_seconds < 0:
        raise ValueError(
            "published receipt-anchor delay cap must be an "
            "integer number of seconds >= 0")
    if not _is_int(max_server_receipt_anchor_delay_seconds) \
            or max_server_receipt_anchor_delay_seconds < 0:
        raise ValueError(
            "published server receipt-anchor delay cap must be "
            "an integer number of seconds >= 0")
    result = {"ok": False, "window": None, "gap_blocks": None, "reason": "",
              "freshness_checked_against_chain": False,
              "anchor_checked_against_chain": False,
              "anchor_real_tx_checked": False,
              "header_chain_checked": False,
              "header_pow_checked": False,
              "difficulty_schedule_checked": False,
              "checkpoint_checked": False,
              "chain_name_checked": False,
              "anchor_time_delayed": False,
              "window_width": None, "window_width_cap": None,
              "window_width_cap_checked": False,
              "author_signature_checked": False,
              "receipt_checked": False,
              "receipt_anchor_checked": False,
              "receipt_claimed_time_checked": False,
              "receipt_anchor_height": None,
              "receipt_anchor_delay_seconds": None,
              "receipt_anchor_delay_cap_checked": False,
              "receipt_anchor_delay_cap_seconds": None,
              "receipt_status": None, "receipt_signer_role": None,
              "receipt_leaf": None,
              "receipt_anchor_real_tx_checked": False,
              "receipt_checkpoint_checked": False,
              "receipt_anchor_time_bound": None,
              "message_hash": None, "author_leaf": None}
    malformed = None
    if not isinstance(body, str):
        malformed = "body is not a string"
    elif not isinstance(headers, dict) or not all(
            isinstance(name, str) and name
            and isinstance(value, str)
            for name, value in headers.items()):
        malformed = "covered headers are not a string-to-string object"
    elif not isinstance(attachments, list) or not all(
            isinstance(item, bytes) for item in attachments):
        malformed = "attachments are not a list of byte strings"
    elif not isinstance(salt, bytes) or len(salt) != 32:
        malformed = "salt is not the published 32 bytes"
    elif not isinstance(author_signature, bytes) \
            or len(author_signature) != 64:
        malformed = "author signature is not 64 bytes"
    elif not isinstance(freshness, dict) \
            or _canonical_hex(freshness.get("block_hash"), 32) is None:
        malformed = "freshness block hash is not canonical 32-byte hex"
    if malformed:
        result["reason"] = f"malformed bundle: {malformed}"
        return result
    try:
        digest = message_hash(body, headers, attachments, salt,
                              _canonical_hex(freshness["block_hash"], 32))
    except ValueError as exc:
        # Round 33: a covered-header name that is not an RFC 5322
        # field name (or a case-variant duplicate, or a control
        # character in a value) is malformed bundle input, not a
        # verifier crash -- and never a hash the author could have
        # meant, since the old encoding let such a name forge
        # whole covered fields.
        result["reason"] = f"malformed bundle: {exc}"
        return result
    leaf = bind_signature(digest, author_signature)
    result["message_hash"] = digest.hex()
    result["author_leaf"] = leaf.hex()
    if not author_verify_ed25519(author_public_key, digest,
                                 author_signature):
        result["reason"] = ("author signature does not verify over "
                            "the recomputed message hash under the "
                            "verifier-pinned author key")
        return result
    result["author_signature_checked"] = True
    issued = verify_issued_message(
        leaf, proof, anchor, freshness, claimed_send_time, chain,
        k_a=k_a, published_g_max=published_g_max,
        require_anchor_inclusion=True, pow_max_target=pow_max_target,
        require_real_anchor_tx=require_real_anchor_tx,
        checkpoint=checkpoint, expected_chain=expected_chain,
        require_difficulty_schedule=require_difficulty_schedule,
        pow_limit_bits=pow_limit_bits)
    issued.update({key: result[key] for key in
                   ("author_signature_checked", "receipt_checked",
                    "receipt_anchor_checked",
                    "receipt_claimed_time_checked",
                    "receipt_anchor_height",
                    "receipt_anchor_delay_seconds",
                    "receipt_anchor_delay_cap_checked",
                    "receipt_anchor_delay_cap_seconds",
                    "receipt_status", "receipt_signer_role",
                    "receipt_leaf", "receipt_anchor_real_tx_checked",
                    "receipt_checkpoint_checked",
                    "receipt_anchor_time_bound",
                    "message_hash", "author_leaf")})
    if not issued["ok"] or receipt is None:
        return issued
    # Round 202: the receipt composition below used to live here,
    # coupled to the FE3 triple this function recomputes, so the
    # FE4 production bundle could have no receipt without a second
    # copy of rounds 29-32 waiting to drift.  It is one function
    # now, over the digest and author leaf the caller recomputed --
    # FE3 here, FE4 in production_verifier -- because the
    # FE-RECEIPT-3 payload binds exactly those 32 bytes each, and
    # the digest tag is already inside the digest.
    return verify_receipt_against_issued(
        issued, digest=digest, author_leaf=leaf,
        claimed_send_time=claimed_send_time, freshness=freshness,
        issuance_anchor=anchor, chain=chain, receipt=receipt,
        recipient_public_key=recipient_public_key,
        expected_recipient=expected_recipient,
        expected_receipt_status=expected_receipt_status,
        expected_signer_role=expected_signer_role,
        receipt_proof=receipt_proof, receipt_anchor=receipt_anchor,
        max_receipt_anchor_delay_seconds=(
            max_receipt_anchor_delay_seconds),
        max_server_receipt_anchor_delay_seconds=(
            max_server_receipt_anchor_delay_seconds),
        k_a=k_a, pow_max_target=pow_max_target,
        require_real_anchor_tx=require_real_anchor_tx,
        checkpoint=checkpoint, expected_chain=expected_chain,
        require_difficulty_schedule=require_difficulty_schedule,
        pow_limit_bits=pow_limit_bits)


def verify_receipt_against_issued(
        issued, *, digest, author_leaf, claimed_send_time, freshness,
        issuance_anchor, chain, receipt, recipient_public_key=None,
        expected_recipient: str | None = None,
        expected_receipt_status: str | None = "delivered",
        expected_signer_role: str | None = None,
        receipt_proof=None, receipt_anchor=None,
        max_receipt_anchor_delay_seconds: int = (
            RECEIPT_ANCHOR_DELAY_MAX_REFERENCE),
        max_server_receipt_anchor_delay_seconds: int = (
            SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE),
        k_a: int = K_A_REFERENCE,
        pow_max_target: int | None = None,
        require_real_anchor_tx: bool = False,
        checkpoint=None,
        expected_chain: str | None = None,
        require_difficulty_schedule: bool = False,
        pow_limit_bits: int = BITCOIN_POW_LIMIT_BITS) -> dict:
    """Rounds 29-32 receipt composition, over a recomputed digest.

    ``issued`` is a passing issuance result (``verify_issued_message``
    or the bundle verifier around it); a failing one returns
    unchanged, because a receipt over an issuance that did not
    verify attests to nothing this function may credit.  ``digest``
    and ``author_leaf`` are the caller's recomputation, never read
    from the receipt: that is what binds the attestation to this
    message in this authored form, in whichever digest format
    recomputed it -- the FE3/FE4 tag is inside the digest, so a
    receipt over one format's digest is a receipt over no other
    format's message.  The rules are the rounds', unchanged: the
    receipt is pinned whole (key, recipient, signer role, all from
    the verifier's own source; an unpinned receipt rejects), a
    claimed receipt time must be anchored on the issuance chain
    after h_F, with linkage, proof of work and the difficulty
    schedule checked through the receipt anchor's delayed bound,
    and the anchor delay must fit the published caps -- 7 days
    generic, 24 hours for a server, the smaller governing a server
    receipt.  Round 202 adds only what a production caller needs
    stated: a configured ``checkpoint`` is checked over the whole
    span from it through the receipt bound, not only through the
    issuance range, and the result names the signed status and
    role, the receipt leaf, whether the receipt anchor was a real
    transaction, and the delayed time bound itself.

    ``expected_receipt_status`` may be None, and only then is the
    status derived from the signed receipt instead of pinned: the
    status byte is inside the signature, so a non-delivery cannot
    be relabelled a delivery, and a caller that will credit only
    one status pins it.  What no setting here proves: that delivery
    happened.  A receipt is the pinned key holder's signed
    attestation, bounded in time by its anchor; a dishonest or
    compromised key holder attests falsely and every check here
    passes, which is why the verdicts built on this say attestation
    and never reading, identity or fact.
    """
    if expected_receipt_status is not None \
            and expected_receipt_status not in RECEIPT_STATUSES:
        raise ValueError(
            f"unknown expected receipt status: "
            f"{expected_receipt_status!r}")
    if expected_signer_role is not None \
            and expected_signer_role not in RECEIPT_SIGNER_ROLES:
        raise ValueError(
            f"unknown expected signer role: {expected_signer_role!r}")
    for cap, label in (
            (max_receipt_anchor_delay_seconds, "receipt-anchor"),
            (max_server_receipt_anchor_delay_seconds,
             "server receipt-anchor")):
        if not _is_int(cap) or cap < 0:
            raise ValueError(
                f"published {label} delay cap must be an integer "
                "number of seconds >= 0")
    for field, default in (
            ("receipt_checked", False),
            ("receipt_anchor_checked", False),
            ("receipt_claimed_time_checked", False),
            ("receipt_anchor_height", None),
            ("receipt_anchor_delay_seconds", None),
            ("receipt_anchor_delay_cap_checked", False),
            ("receipt_anchor_delay_cap_seconds", None),
            ("receipt_status", None), ("receipt_signer_role", None),
            ("receipt_leaf", None),
            ("receipt_anchor_real_tx_checked", False),
            ("receipt_checkpoint_checked", False),
            ("receipt_anchor_time_bound", None)):
        issued.setdefault(field, default)
    if not issued.get("ok"):
        return issued
    if recipient_public_key is None or expected_recipient is None \
            or expected_signer_role is None:
        issued["ok"] = False
        issued["reason"] = ("a delivery receipt was presented without "
                            "pinning the recipient key, recipient and "
                            "signer role; an unpinned receipt proves "
                            "delivery to whoever it names")
        return issued
    if not verify_delivery_receipt(
            receipt, recipient_public_key, expected_digest=digest,
            expected_author_leaf=author_leaf,
            expected_recipient=expected_recipient,
            expected_status=expected_receipt_status,
            expected_signer_role=expected_signer_role):
        issued["ok"] = False
        issued["reason"] = ("delivery receipt does not verify for "
                            "this message, author leaf, recipient, "
                            "status and signer role under the "
                            "verifier-pinned recipient key")
        return issued
    # The signature verified, so these are the signed words, safe
    # to name in the verdict: status and role are allowlisted
    # bytes in the payload, never presenter prose.
    issued["receipt_status"] = receipt["status"]
    issued["receipt_signer_role"] = receipt["signer_role"]
    issued["receipt_leaf"] = receipt_hash(receipt).hex()
    # Round 30: the signed claimed_received_at is a clock
    # assertion, not a fact. A receipt claiming a receipt time
    # must anchor the signed receipt; without that, a receipt
    # signed years later claiming receipt inside [F, A] (or in
    # 2010, or in the future) verified as delivery in the window.
    claimed_at = receipt["claimed_received_at"]
    if (receipt_proof is None) != (receipt_anchor is None):
        issued["ok"] = False
        issued["reason"] = ("a receipt anchor was presented in part: "
                            "receipt_proof and receipt_anchor are "
                            "required together, or neither")
        return issued
    if claimed_at is not None and receipt_anchor is None:
        issued["ok"] = False
        issued["reason"] = ("delivery receipt claims a receipt time "
                            "but presents no anchor for the signed "
                            "receipt; a claimed time nothing bounds "
                            "is the signer's assertion, whenever it "
                            "was actually signed")
        return issued
    if receipt_anchor is not None:
        if not isinstance(freshness, dict) \
                or not _is_int(freshness.get("height")) \
                or not isinstance(issuance_anchor, dict):
            issued["ok"] = False
            issued["reason"] = ("the issuance records the receipt "
                                "anchor must follow are malformed")
            return issued
        if not isinstance(receipt_anchor, dict) \
                or receipt_anchor.get("chain") \
                != issuance_anchor.get("chain") \
                or (expected_chain is not None
                    and receipt_anchor.get("chain") != expected_chain):
            issued["ok"] = False
            issued["reason"] = ("receipt anchor is not on the chain "
                                "the issuance was anchored on")
            return issued
        if not verify_anchored_message(receipt_hash(receipt),
                                       receipt_proof, receipt_anchor):
            issued["ok"] = False
            issued["reason"] = ("signed delivery receipt is not in "
                                "the batch its anchor commits to")
            return issued
        h_r = receipt_anchor.get("block_height")
        if not _is_int(h_r) or h_r <= freshness["height"]:
            issued["ok"] = False
            issued["reason"] = ("receipt anchor block does not follow "
                                "the freshness block: the receipt "
                                "commits to a leaf that commits to "
                                "B_F, so it cannot have been anchored "
                                "at or before h_F")
            return issued
        # The receipt anchor reads headers past the issuance range
        # (through h_R + K_A for the delayed bound): those headers
        # are evidence now, so check them as one chain with the
        # relied-on range (round 20), and for proof-of-work when
        # the verifier configured a ceiling (round 22). Headers
        # past the issuance range were previously unchecked tail.
        # Round 202: a configured checkpoint widens that span to
        # cover it too, exactly as round 36 widened the issuance
        # work checks -- chain identity through the issuance and a
        # tail nobody tied to the checkpoint would be two chains
        # sharing a verdict.
        work_from, work_through = freshness["height"] - 10, h_r + k_a
        checkpoint_pair = (_normalize_checkpoint(checkpoint)
                           if checkpoint is not None else None)
        if checkpoint_pair is not None:
            work_from = min(checkpoint_pair[0], work_from)
            work_through = max(checkpoint_pair[0], work_through)
        chain_ok, chain_why = verify_header_chain(
            chain, from_height=work_from,
            through_height=work_through)
        if not chain_ok:
            issued["ok"] = False
            issued["reason"] = ("supplied headers are not one valid "
                                "chain through the receipt anchor: "
                                f"{chain_why}")
            return issued
        if pow_max_target is not None:
            pow_ok, pow_why = verify_header_pow(
                chain, pow_max_target,
                from_height=work_from,
                through_height=work_through)
            if not pow_ok:
                issued["ok"] = False
                issued["reason"] = ("proof-of-work check failed "
                                    f"through the receipt anchor: "
                                    f"{pow_why}")
                return issued
        if require_difficulty_schedule:
            # Round 35: headers through the receipt anchor are
            # evidence too, so the schedule is checked through
            # h_R + K_A, not only through the issuance range.
            sched_ok, sched_why = verify_difficulty_schedule(
                chain, from_height=work_from,
                through_height=work_through,
                pow_limit_bits=pow_limit_bits)
            if not sched_ok:
                issued["ok"] = False
                issued["reason"] = ("difficulty schedule check failed "
                                    f"through the receipt anchor: "
                                    f"{sched_why}")
                return issued
        if checkpoint_pair is not None:
            cp_header = header_at(chain, checkpoint_pair[0])
            if cp_header is None or not hmac.compare_digest(
                    cp_header["hash"], checkpoint_pair[1]):
                issued["ok"] = False
                issued["reason"] = (
                    "header at the verifier checkpoint height "
                    f"{checkpoint_pair[0]} does not hash to the "
                    "checkpoint hash; the headers through the "
                    "receipt anchor are not the chain the verifier "
                    "meant to check")
                return issued
            issued["receipt_checkpoint_checked"] = True
        included, why, real_tx = _verify_anchor_inclusion_detail(
            receipt_anchor, chain,
            require_real_tx=require_real_anchor_tx,
            expected_chain=expected_chain)
        if not included:
            issued["ok"] = False
            issued["reason"] = f"receipt anchor: {why}"
            return issued
        issued["receipt_anchor_checked"] = True
        issued["receipt_anchor_real_tx_checked"] = bool(real_tx)
        issued["receipt_anchor_height"] = h_r
        try:
            bound = anchor_time(chain, h_r, k_a)
        except ValueError:
            bound = None
        issued["receipt_anchor_time_bound"] = bound
        if claimed_at is not None:
            if bound is None:
                issued["ok"] = False
                issued["reason"] = ("chain headers do not reach the "
                                    "receipt anchor + K_A; the "
                                    "claimed receipt time cannot be "
                                    "bounded yet")
                return issued
            if claimed_at < claimed_send_time:
                issued["ok"] = False
                issued["reason"] = ("claimed receipt time precedes "
                                    "the claimed send time")
                return issued
            if claimed_at > bound:
                issued["ok"] = False
                issued["reason"] = ("claimed receipt time is after "
                                    "the confirmation-delayed receipt "
                                    "anchor bound: the signed receipt "
                                    "already existed by then")
                return issued
            # Round 31: promptness. Without a cap, a receipt
            # signed and anchored a year later claiming receipt
            # minutes after sending verified as bounded -- the
            # signer kept the whole year as backdating room.
            delay = bound - claimed_at
            issued["receipt_anchor_delay_seconds"] = delay
            issued["receipt_anchor_delay_cap_checked"] = True
            # Round 32: a server receipt is held to the tighter
            # server sub-cap as well as the generic ceiling; the
            # effective cap is the smaller published value.
            delay_cap = max_receipt_anchor_delay_seconds
            if expected_signer_role == "server":
                delay_cap = min(
                    delay_cap,
                    max_server_receipt_anchor_delay_seconds)
            issued["receipt_anchor_delay_cap_seconds"] = delay_cap
            if delay > delay_cap:
                issued["ok"] = False
                issued["reason"] = (
                    "claimed receipt time was anchored too late to "
                    f"credit it: anchor delay {delay} s exceeds the "
                    f"published maximum {delay_cap} s for a "
                    f"{expected_signer_role} receipt; the signed "
                    "receipt existed by its anchor bound, but "
                    "nothing bounds how much earlier than that "
                    "bound it was actually signed")
                return issued
            issued["receipt_claimed_time_checked"] = True
    issued["receipt_checked"] = True
    noun = ("delivery receipt" if receipt["status"] == "delivered"
            else "non-delivery receipt")
    if issued["receipt_claimed_time_checked"]:
        issued["reason"] = ("issuance verified inside [F, A]; "
                            f"{noun} anchored, claimed "
                            "receipt time bounded by its anchor")
    elif issued["receipt_anchor_checked"]:
        issued["reason"] = ("issuance verified inside [F, A]; "
                            f"{noun} anchored (no claimed "
                            "receipt time)")
    else:
        issued["reason"] = ("issuance verified inside [F, A]; "
                            f"{noun} verified as a signed "
                            "statement (unanchored, no claimed "
                            "receipt time)")
    return issued

# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

def main() -> None:
    print("Forensic Email — Merkle anchoring demo")
    print("=" * 60)
    print("NOTE: author signatures (round 25) and delivery receipts")
    print("(round 26) are real Ed25519 (RFC 8032); the verifier holds")
    print("only public keys and cannot forge either.\n")

    author_seed, author_pub = author_keypair()
    recipient_seed, recipient_pub = recipient_keypair()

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
        sig = author_sign_ed25519(author_seed, h)
        assert author_verify_ed25519(author_pub, h, sig)
        # The message leaf is the SIGNATURE-BOUND leaf, not the raw
        # hash: the anchor must bind the signature's time as well as
        # the content's (research round 3; adversarial review C1).
        bound_leaf = bind_signature(h, sig)
        # Round 26: the receipt is Ed25519 over H and that leaf, and
        # its anchoring leaf binds the receipt signature likewise.
        receipt = delivery_receipt_ed25519(recipient_seed, h,
                                           headers["to"], bound_leaf,
                                           signer_role="server")
        assert verify_delivery_receipt(receipt, recipient_pub,
                                       expected_digest=h,
                                       expected_author_leaf=bound_leaf,
                                       expected_recipient=headers["to"],
                                       expected_status="delivered",
                                       expected_signer_role="server")
        receipt_leaf = receipt_hash(receipt)
        leaves.append(bound_leaf)
        leaves.append(receipt_leaf)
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
    attacker_seed, _attacker_pub = author_keypair()
    late_sig = author_sign_ed25519(attacker_seed, bundles[target][1])
    late_leaf = bind_signature(bundles[target][1], late_sig)
    print(f"  later signature proof: {'✓ VERIFIED (BUG)' if verify_proof(late_leaf, proof, root) else '✗ correctly rejected — a signature made after anchoring binds to no anchored leaf'}")
    # Round 25: the verifier holds only the public key. Signing a
    # forged hash with that public key as a seed produces a signature
    # under a different key — it does not verify as the author. With
    # the old HMAC stand-in, the verifier's key WAS the signing key.
    forged_h = message_hash("Never approved.", messages[0][1], [],
                            secrets.token_bytes(32))
    forged_sig = author_sign_ed25519(author_pub, forged_h)
    print(f"  verifier forgery:    {'✓ VERIFIED (BUG)' if author_verify_ed25519(author_pub, forged_h, forged_sig) else '✗ correctly rejected — public key alone cannot sign as the author'}")
    # Round 28: a genuine signature over the BARE digest -- e.g. the
    # author signing a document hash in another context with the
    # same key -- must not verify as a forensic author signature.
    # The signed payload is domain-separated (FE-AUTHOR-1).
    foreign_sig = ed25519_sign(author_seed, bundles[target][1])
    print(f"  foreign raw-hash sig:{' ✓ VERIFIED (BUG)' if author_verify_ed25519(author_pub, bundles[target][1], foreign_sig) else ' ✗ correctly rejected — a bare-digest signature from another context is not authorship here'}")
    # Round 26: same for delivery — the sender holding only the
    # recipient's public key cannot mint a receipt for a message
    # that never arrived; under the HMAC stand-in it could.
    forged_receipt = delivery_receipt_ed25519(
        recipient_pub, forged_h, messages[0][1]["to"],
        bind_signature(forged_h, forged_sig), signer_role="server")
    print(f"  receipt forgery:     {'✓ VERIFIED (BUG)' if verify_delivery_receipt(forged_receipt, recipient_pub, expected_digest=forged_h) else '✗ correctly rejected — public key alone cannot forge delivery'}")
    # Round 27: the batch receipts are server receipts. Relabelling
    # one as a client receipt — claim inflation, no forgery — breaks
    # the signature, and the pinned (key, role) pair rejects it too.
    relabelled = dict(bundles[target][3], signer_role="client")
    print(f"  receipt relabel:     {'✓ VERIFIED (BUG)' if verify_delivery_receipt(relabelled, recipient_pub, expected_signer_role='client') else '✗ correctly rejected — a server receipt cannot pass as a client receipt'}")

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

    # --- CronoHash issuance form (§8) -------------------------------------
    # Same message, issued now: read the latest block, commit to its
    # hash in H, sign, anchor within G_max blocks, verify the window.
    print("\nCronoHash issuance form (§8) — bilateral time binding:")
    chain = simulated_chain(900_000, claimed_send - 20 * 600, 40)
    h_f = 900_020
    freshness = freshness_record(chain, h_f)
    b_f = bytes.fromhex(freshness["block_hash"])
    salt8 = secrets.token_bytes(32)
    h8 = message_hash("Approve the budget.", messages[0][1], [], salt8,
                      freshness_block_hash=b_f)
    sig8 = author_sign_ed25519(author_seed, h8)
    leaf8 = bind_signature(h8, sig8)
    leaves8 = [leaf8] + [secrets.token_bytes(32) for _ in range(7)]
    root8 = merkle_root(leaves8)
    proof8 = merkle_proof(leaves8, 0)
    h_a = h_f + G_MAX_REFERENCE
    # The anchor transaction is mined into block h_a (round 19): the
    # record carries its inclusion proof, so h_A is read from the
    # chain, not trusted from the bundle.
    anchor8 = embed_anchor(chain, h_a, root8)
    res8 = verify_issued_message(leaf8, proof8, anchor8, freshness,
                                 claimed_send, chain)
    f_dt = datetime.fromtimestamp(res8["window"][0], timezone.utc).isoformat()
    a_dt = datetime.fromtimestamp(res8["window"][1], timezone.utc).isoformat()
    print(f"  freshness block h_F={h_f}, B_F={freshness['block_hash'][:16]}…")
    print(f"  F (median-time-past at h_F): {f_dt}")
    print(f"  anchor block h_A={h_a}, gap {res8['gap_blocks']} blocks (G_max={G_MAX_REFERENCE})")
    print(f"  A (median-time-past at h_A + K_A, K_A={K_A_REFERENCE}): {a_dt}")
    print(f"  A is confirmation-delayed:  {'✓ yes' if res8['anchor_time_delayed'] else '✗ no (raw block time used)'}")
    print(f"  issuance window [F, A]:      ~{(res8['window'][1] - res8['window'][0]) // 60} minutes")
    print(f"  claimed send inside window:  {'✓ VERIFIED' if res8['ok'] else '✗ FAILED: ' + res8['reason']}")
    print(f"  freshness checked vs chain:  {'✓ yes' if res8['freshness_checked_against_chain'] else '✗ no'}")
    print(f"  anchor tx in block h_A:      {'✓ inclusion proof verified' if res8['anchor_checked_against_chain'] else '✗ not checked'}")

    # Round 29: the leaf/window layer above takes the leaf as
    # given — any anchored leaf verifies there, even a random one
    # with no message behind it. The bundle verifier recomputes H
    # from the claimed content and checks the author signature
    # under the pinned author key before the window is even read,
    # so the same proof/anchor presented with fabricated content
    # rejects.
    res_bundle = verify_issued_bundle(
        "Approve the budget.", messages[0][1], [], salt8, author_pub,
        sig8, proof8, anchor8, freshness, claimed_send, chain)
    print(f"  full bundle (content+author+window): {'✓ VERIFIED' if res_bundle['ok'] and res_bundle['author_signature_checked'] else '✗ FAILED: ' + res_bundle['reason']}")
    res_fabricated = verify_issued_bundle(
        "Approve the budget and resign.", messages[0][1], [], salt8,
        author_pub, sig8, proof8, anchor8, freshness, claimed_send,
        chain)
    print(f"  fabricated content, honest proof: {'✓ VERIFIED (BUG)' if res_fabricated['ok'] else '✗ correctly rejected: ' + res_fabricated['reason']}")

    # Round 30: a receipt's claimed_received_at is the signer's
    # clock assertion. Signed at any later date claiming receipt
    # in 2010, unanchored, it used to verify as delivery inside
    # [F, A]; now a claimed receipt time must be anchored, and
    # the honest anchored form verifies with the bound stated.
    receipt_args = dict(recipient_public_key=recipient_pub,
                        expected_recipient=messages[0][1]["to"],
                        expected_signer_role="server")
    backdated_receipt = delivery_receipt_ed25519(
        recipient_seed, h8, messages[0][1]["to"], leaf8,
        signer_role="server",
        claimed_received_at=int(datetime(2010, 6, 1,
                                         tzinfo=timezone.utc).timestamp()))
    res_backdated = verify_issued_bundle(
        "Approve the budget.", messages[0][1], [], salt8, author_pub,
        sig8, proof8, anchor8, freshness, claimed_send, chain,
        receipt=backdated_receipt, **receipt_args)
    print(f"  backdated unanchored receipt: {'✓ VERIFIED (BUG)' if res_backdated['ok'] else '✗ correctly rejected: ' + res_backdated['reason']}")
    honest_receipt = delivery_receipt_ed25519(
        recipient_seed, h8, messages[0][1]["to"], leaf8,
        signer_role="server", claimed_received_at=claimed_send + 600)
    receipt_leaves = [receipt_hash(honest_receipt)] + [
        secrets.token_bytes(32) for _ in range(3)]
    receipt_anchor = embed_anchor(chain, h_f + 12,
                                  merkle_root(receipt_leaves))
    res_receipt = verify_issued_bundle(
        "Approve the budget.", messages[0][1], [], salt8, author_pub,
        sig8, proof8, anchor8, freshness, claimed_send, chain,
        receipt=honest_receipt,
        receipt_proof=merkle_proof(receipt_leaves, 0),
        receipt_anchor=receipt_anchor, **receipt_args)
    print(f"  anchored receipt, bounded claim: {'✓ VERIFIED — ' + res_receipt['reason'] if res_receipt['ok'] and res_receipt['receipt_claimed_time_checked'] else '✗ FAILED: ' + res_receipt['reason']}")
    # Round 32: the server receipt above was held to the tighter
    # server delay cap (reference 24 h), not the 7-day client cap:
    # always-on infrastructure does not get a week of backdating
    # room sized for a device coming back online.
    print(f"  server receipt delay/cap:    {res_receipt['receipt_anchor_delay_seconds']} s measured, cap {res_receipt['receipt_anchor_delay_cap_seconds']} s (client reference {RECEIPT_ANCHOR_DELAY_MAX_REFERENCE} s)")
    # Round 31: the anchor must also be prompt. The same receipt
    # under a published 1-hour delay cap rejects -- before this
    # round nothing capped the delay, so a receipt anchored a
    # year later claiming receipt minutes after sending verified
    # as bounded (reference cap: 7 days).
    res_late_receipt = verify_issued_bundle(
        "Approve the budget.", messages[0][1], [], salt8, author_pub,
        sig8, proof8, anchor8, freshness, claimed_send, chain,
        receipt=honest_receipt,
        receipt_proof=merkle_proof(receipt_leaves, 0),
        receipt_anchor=receipt_anchor,
        max_receipt_anchor_delay_seconds=3600, **receipt_args)
    print(f"  receipt anchored past delay cap: {'✓ VERIFIED (BUG)' if res_late_receipt['ok'] else '✗ correctly rejected: ' + res_late_receipt['reason']}")

    # Attack 1 — the 2010 claim: a fabrication "from 2010", hashed and
    # anchored in 2026. The basic form calls it consistent (S <= A);
    # the issuance form rejects it: S precedes F by 16 years.
    old_claim = int(datetime(2010, 6, 1, tzinfo=timezone.utc).timestamp())
    res_old = verify_issuance_window(old_claim, freshness, anchor8, chain)
    print(f"  'from 2010' claim, basic S<=A: {'consistent' if verify_time_claim(old_claim, anchor8) else 'refuted'} — but issuance: {'✓ VERIFIED (BUG)' if res_old['ok'] else '✗ correctly rejected: ' + res_old['reason']}")

    # Attack 2 — late anchor: the anchorer waits 7 blocks, past G_max.
    late_anchor = anchor_root(root8, block_time=claimed_send + 4200,
                              block_height=h_f + G_MAX_REFERENCE + 1)
    res_late = verify_issuance_window(claimed_send, freshness, late_anchor, chain)
    print(f"  anchor 7 blocks after freshness: {'✓ VERIFIED (BUG)' if res_late['ok'] else '✗ correctly rejected as issuance: ' + res_late['reason']}")
    print(f"    (it still verifies as a basic timestamp: S <= A is {'true' if verify_time_claim(claimed_send, late_anchor) else 'false'})")

    # Attack 3 — forged freshness: a B_F invented by the issuer, not a
    # real block hash at h_F. The chain check catches it.
    forged = dict(freshness)
    forged["block_hash"] = secrets.token_bytes(32).hex()
    res_forged = verify_issuance_window(claimed_send, forged, anchor8, chain)
    print(f"  invented freshness hash: {'✓ VERIFIED (BUG)' if res_forged['ok'] else '✗ correctly rejected: ' + res_forged['reason']}")

    # Attack 4 — low-stamped anchor block (research round 7): the miner
    # of the anchor block stamps it 1 hour behind real time, which is
    # consensus-valid (a block time need only exceed the MTP of the
    # previous 11 blocks). The honest claim is 30 minutes after the
    # freshness block. Under the old raw-timestamp rule it would fail
    # (S > A_raw: the stamped time is the claimed send time itself);
    # with the confirmation-delayed A it still verifies, because MTP
    # at h_A + 6 is the median of the 11 block times around h_A and
    # one low stamp moves it by at most one block interval.
    chain_low = simulated_chain(900_000, claimed_send - 20 * 600, 40)
    restamp_block(chain_low, h_a, claimed_send + 1)  # lowest legal stamp, ~1 h low
    low_anchor = embed_anchor(chain_low, h_a, root8)
    s_late = claimed_send + 1800  # honestly issued 30 min after freshness
    res_low = verify_issued_message(leaf8, proof8, low_anchor, freshness,
                                    s_late, chain_low)
    print(f"  anchor block stamped 1 h low, honest claim S = F + 90 min:")
    print(f'    raw rule S <= A_raw: {"✓ consistent" if verify_time_claim(s_late, low_anchor) else "✗ refuted — a false rejection by one miner stamp"}')
    print(f"    issuance with delayed A: {'✓ VERIFIED' if res_low['ok'] else '✗ FAILED: ' + res_low['reason']}")

    # Attack 5 — invented anchor (research round 19): the same root
    # and height stated in a bare record, never mined into any
    # block. Before round 19 this verified — and with an old B_F it
    # backdated a fabrication without limit. Now the missing
    # inclusion proof rejects it.
    invented = anchor_root(root8, block_time=anchor8["block_time"],
                           block_height=h_a)
    res_inv = verify_issued_message(leaf8, proof8, invented, freshness,
                                    claimed_send, chain)
    print(f"  invented anchor, never mined: {'✓ VERIFIED (BUG)' if res_inv['ok'] else '✗ correctly rejected: ' + res_inv['reason']}")

    # Attack 6 — tampered header list (research round 20): break a
    # prev_hash link in the headers the verifier is handed. Before
    # round 20 the verifier read times/hashes at face value and this
    # verified like the honest chain; now the header list itself
    # must be one consecutive, linked, BIP 113-valid chain (internal
    # consistency only — proof-of-work and chain identity remain the
    # verifier's own source, §8.4).
    import copy as _copy
    tampered_chain = _copy.deepcopy(chain)
    tampered_chain[30]["prev_hash"] = bytes(32)
    res_hdr = verify_issuance_window(claimed_send, freshness, anchor8,
                                     tampered_chain)
    print(f"  tampered header list:        {'✓ VERIFIED (BUG)' if res_hdr['ok'] else '✗ correctly rejected: ' + res_hdr['reason']}")

    # Attack 7 — junk headers inserted into the list (round 21):
    # six fake entries (height 0, low times) slipped in just before
    # h_F. Round 20's scoped chain check filtered them out as
    # out-of-scope while the freshness median was read by list
    # position, so they shifted the median window and depressed F
    # by 4200 s — a backdated claim verified under the width cap.
    # Medians are now addressed by height and no list entry is
    # silently skipped, so the insertion rejects.
    junk_chain = list(chain)
    idx_f = next(i for i, h in enumerate(junk_chain)
                 if h["height"] == h_f)
    junk = [{"height": 0, "hash": bytes([i + 1]) * 32,
             "prev_hash": bytes(32), "merkle_root": bytes(32),
             "time": claimed_send - 7200} for i in range(6)]
    junk_chain[idx_f:idx_f] = junk
    res_junk = verify_issuance_window(claimed_send, freshness, anchor8,
                                      junk_chain)
    print(f"  junk headers in the list:    {'✓ VERIFIED (BUG)' if res_junk['ok'] else '✗ correctly rejected: ' + res_junk['reason']}")
    # And a malformed bundle (round 21) rejects with a reason
    # instead of crashing the verifier.
    res_malformed = verify_issuance_window(
        claimed_send, dict(freshness, g_max="999"), anchor8, chain)
    print(f"  malformed bundle (g_max str):{'✓ VERIFIED (BUG)' if res_malformed['ok'] else '✗ correctly rejected: ' + res_malformed['reason']}")

    # Attack 8 — easy-bits fabricated header (round 22): invent a
    # header, set nBits to the easiest encoding (0x207fffff, target
    # ~2^255), and mine it in a couple of hashes. It meets its own
    # target, so "hash <= target from nBits" alone proves nothing;
    # the verifier's configured ceiling for the chain rejects it.
    easy_bits = 0x207FFFFF
    nonce = 0
    while True:
        raw = ((1).to_bytes(4, "little") + bytes(32) + bytes(32)
               + claimed_send.to_bytes(4, "little")
               + easy_bits.to_bytes(4, "little")
               + nonce.to_bytes(4, "little"))
        parsed = parse_block_header(raw)
        if int.from_bytes(parsed["hash"], "big") <= compact_target(easy_bits):
            break
        nonce += 1
    fake = [{"height": 1, "hash": parsed["hash"],
             "prev_hash": parsed["prev_hash"],
             "merkle_root": parsed["merkle_root"],
             "time": parsed["time"], "header_bytes": raw}]
    pow_ok, pow_why = verify_header_pow(
        fake, compact_target(BITCOIN_POW_LIMIT_BITS))
    print(f"  easy-bits fabricated header (mined in {nonce + 1} hashes): "
          f"{'✓ VERIFIED (BUG)' if pow_ok else '✗ correctly rejected: ' + pow_why}")

    # Real anchor transaction (round 23): a raw Bitcoin transaction
    # carrying R in exactly one canonical OP_RETURN output verifies
    # under the production setting; the simulated stand-in does
    # not, and neither does a transaction with R only in its
    # scriptSig while its OP_RETURN carries something else.
    real_chain = simulated_chain(900_000, claimed_send - 20 * 600, 40)
    real_tx = build_op_return_anchor_transaction(
        root8, prev_txid=secrets.token_bytes(32))
    real_anchor = embed_anchor(real_chain, h_a, root8, tx_bytes=real_tx)
    res_real = verify_issued_message(
        leaf8, proof8, real_anchor, freshness, claimed_send,
        real_chain, require_real_anchor_tx=True)
    print(f"  real OP_RETURN anchor tx:    "
          f"{'✓ VERIFIED (anchor_real_tx_checked)' if res_real['ok'] and res_real['anchor_real_tx_checked'] else '✗ FAILED: ' + res_real['reason']}")
    res_standin = verify_issued_message(
        leaf8, proof8, anchor8, freshness, claimed_send, chain,
        require_real_anchor_tx=True)
    print(f"  stand-in under production setting: "
          f"{'✓ VERIFIED (BUG)' if res_standin['ok'] else '✗ correctly rejected: ' + res_standin['reason']}")
    decoy = bytearray(build_op_return_anchor_transaction(
        secrets.token_bytes(32), prev_txid=secrets.token_bytes(32)))
    decoy[42:42] = bytes([len(root8)]) + root8  # R into the scriptSig
    decoy[41] = len(root8) + 1
    print(f"  R only in scriptSig (decoy): "
          f"{'carries root (BUG)' if anchor_transaction_root(bytes(decoy)) == root8 else '✗ correctly not an anchor for R'}")

    # Attack 9 — fabricated chain, relabelled (round 24): a wholly
    # invented, self-consistent header list set at the claimed date
    # and labelled with another chain's name. Rounds 20-23 check
    # consistency, work and the anchor, not identity, so unpinned
    # it verifies (identity reported unchecked, never assumed);
    # the verifier's checkpoint and expected chain name reject it,
    # and the honest bundle passes both.
    fake_chain = simulated_chain(900_000, claimed_send - 20 * 600, 40,
                                 seed=b"attacker")
    fake_freshness = freshness_record(fake_chain, h_f,
                                      chain_name="signet")
    fake_anchor = embed_anchor(fake_chain, h_a, root8)
    fake_anchor["chain"] = "signet"
    res_fake = verify_issuance_window(claimed_send, fake_freshness,
                                      fake_anchor, fake_chain)
    print(f"  fabricated chain, unpinned:  "
          f"{'verifies, identity unchecked (checkpoint_checked=False)' if res_fake['ok'] and not res_fake['checkpoint_checked'] else '✗ FAILED: ' + res_fake['reason']}")
    checkpoint = (900_000, chain[0]["hash"])
    res_fake_cp = verify_issuance_window(
        claimed_send, fake_freshness, fake_anchor, fake_chain,
        checkpoint=checkpoint, expected_chain="bitcoin")
    print(f"  fabricated chain, pinned:    "
          f"{'✓ VERIFIED (BUG)' if res_fake_cp['ok'] else '✗ correctly rejected: ' + res_fake_cp['reason']}")
    res_pinned = verify_issued_message(
        leaf8, proof8, anchor8, freshness, claimed_send, chain,
        checkpoint=checkpoint, expected_chain="bitcoin")
    print(f"  honest bundle, pinned:       "
          f"{'✓ VERIFIED (checkpoint + chain name checked)' if res_pinned['ok'] and res_pinned['checkpoint_checked'] and res_pinned['chain_name_checked'] else '✗ FAILED: ' + res_pinned['reason']}")

    # Attack 10 — spliced difficulty (round 35): headers mined at
    # easy bits that change at every block, mid-period. Each meets
    # proof-of-work under a ceiling set at the easiest target, so
    # round 22's check passes them; no consensus node accepts a
    # mid-period difficulty change, and the schedule check rejects.
    spliced, prev_hash = [], bytes(32)
    for height, bits in ((100, 0x207FFFFF), (101, 0x20700000),
                         (102, 0x20600000)):
        nonce = 0
        while True:
            raw = ((1).to_bytes(4, "little") + prev_hash[::-1]
                   + bytes(32)
                   + (claimed_send + height * 600).to_bytes(4, "little")
                   + bits.to_bytes(4, "little")
                   + nonce.to_bytes(4, "little"))
            parsed = parse_block_header(raw)
            if int.from_bytes(parsed["hash"], "big") <= compact_target(bits):
                break
            nonce += 1
        spliced.append({"height": height, "hash": parsed["hash"],
                        "prev_hash": parsed["prev_hash"],
                        "merkle_root": parsed["merkle_root"],
                        "time": parsed["time"], "header_bytes": raw})
        prev_hash = parsed["hash"]
    pow_ok, _ = verify_header_pow(spliced, compact_target(0x207FFFFF))
    sched_ok, sched_why = verify_difficulty_schedule(
        spliced, pow_limit_bits=0x207FFFFF)
    print(f"  spliced difficulty headers:  "
          f"{'meet PoW under the ceiling, ' if pow_ok else '✗ FAILED PoW, '}"
          f"{'✓ VERIFIED (BUG)' if sched_ok else 'schedule correctly rejected: ' + sched_why}")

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


_USAGE = """usage: python3 merkle_demo.py [--help]

Runs the self-contained demo: it signs hardcoded sample messages,
anchors them in a simulated timechain, and shows tampering being
rejected. It takes no input files and signs no real email; to verify
a real bundle use production_verifier.py (see its --help), and to run
the tests use: python3 run_tests.py
"""


if __name__ == "__main__":
    import sys
    if sys.argv[1:] in (["--help"], ["-h"]):
        print(_USAGE)
    elif sys.argv[1:]:
        print(_USAGE, file=sys.stderr)
        sys.exit(2)
    else:
        main()
