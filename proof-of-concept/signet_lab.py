#!/usr/bin/env python3
"""Live Signet issuance lab for CronoHash §8 (HASH_TIME_BINDING.md §8).

Rounds 6-128 built and hardened the §8 verifier against simulated
chains and frozen real headers (mainnet round 8, Signet round 9).
The milestone those rounds kept deferring is the live one: issue a
real bundle against the real Signet tip, anchor its Merkle root in a
real Signet block with a real OP_RETURN transaction, wait for
confirmations, and run the production verifier settings
(`require_real_anchor_tx=True`, checkpoint pinned from an independent
read) on headers and an inclusion proof fetched back from the chain.

This module is that lab. It is deliberately stdlib-only, like the rest
of the proof-of-concept:

- Wallet: one P2WPKH key (secp256k1 point multiplication is reused
  from `merkle_demo`), RFC 6979 deterministic ECDSA signing, BIP 143
  sighash, BIP 173 bech32 (`tb1q...`). The private key lives in a
  state file OUTSIDE the repository (default:
  `~/.local/state/forensic-email-signet-lab/state.json`, mode 0600);
  nothing secret is ever written into the repo.
- Chain reads/writes go through the public Esplora API for Signet
  (blockstream.info): tip, headers, UTXOs, broadcast, tx status and
  the Merkle inclusion proof. Every header is reconstructed to its
  80-byte form and re-hashed before use, so the API is a transport,
  not a trust root: a lying API cannot forge a header chain that
  also matches the checkpoint the verifier pins.
- Issuance: freshness record read at the current tip `h_F`, message
  hash commits to `B_F`, author signature binds the leaf, the batch
  Merkle root goes into exactly one canonical OP_RETURN output
  (the form `anchor_transaction_root` accepts), change returns to
  the lab wallet. Broadcast immediately: the anchor must land within
  `G_max` blocks of `h_F` or the bundle honestly fails its own
  window — the lab reports that instead of hiding it.
- Verification: after `K_A` confirmations past the anchor block,
  fetch the header window `[h_F-20, h_A+K_A]`, the raw anchor
  transaction and its Merkle branch, rebuild the anchor record in
  the exact shape `embed_anchor` produces, and call
  `verify_issued_bundle` with production settings.

Signet coins are test coins with no monetary value; the lab never
touches mainnet (the API base and the `tb` bech32 prefix are pinned
to Signet, and `build_anchor_tx` refuses a non-`tb1q` change
address).

Usage:
    python3 signet_lab.py address          # lab wallet address (fund it)
    python3 signet_lab.py balance          # confirmed/unconfirmed sats
    python3 signet_lab.py issue            # issue + broadcast anchor
    python3 signet_lab.py status           # anchor confirmation state
    python3 signet_lab.py verify           # production verification
    python3 signet_lab.py crosscheck       # second-source hash check
"""

import hashlib
import hmac as hmac_mod
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from merkle_demo import (
    G_MAX_REFERENCE,
    K_A_REFERENCE,
    _SECP256K1_ORDER,
    _ripemd160,
    _scalar_mul,
    anchor_root,
    author_sign_ed25519,
    bind_signature,
    ed25519_public_key,
    freshness_record,
    leaf_hash,
    merkle_proof,
    merkle_root,
    message_hash,
    tx_merkle_root,
)
from production_verifier import (
    BUNDLE_FORMAT,
    VerifierConfigError,
    parse_headers_file,
    verify_production_bundle,
)

ESPLORA_BASE = "https://blockstream.info/signet/api"
# Production-verifier milestone: a second, independently operated
# Esplora-compatible read source. No default is baked in -- the
# operator names it (CRONOHASH_SECONDARY_ESPLORA_BASE) so the choice
# of whose chain view to cross-check against stays explicit, and
# `verify` reports second_source_checked=False rather than silently
# claiming a cross-check that never ran.
SECONDARY_ESPLORA_BASE = os.environ.get(
    "CRONOHASH_SECONDARY_ESPLORA_BASE", "").rstrip("/")
USER_AGENT = "forensic-email-signet-lab/1.0"
STATE_PATH = Path(os.environ.get(
    "FORENSIC_SIGNET_LAB_STATE",
    Path.home() / ".local/state/forensic-email-signet-lab/state.json"))

_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

# ---------------------------------------------------------------------------
# Hashes, bech32 (BIP 173), keys
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _dsha256(data: bytes) -> bytes:
    return _sha256(_sha256(data))


def hash160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", _sha256(data)).digest()
    except (ValueError, TypeError):  # OpenSSL without RIPEMD-160
        return _ripemd160(_sha256(data))


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generator[i]
    return chk


def _bech32_hrp_expand(hrp: str):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def bech32_encode(hrp: str, witver: int, program: bytes) -> str:
    data = [witver] + _convertbits(program, 8, 5)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0] * 6) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


def bech32_decode(address: str):
    """Return (hrp, witver, program) or raise ValueError."""
    if address.lower() != address and address.upper() != address:
        raise ValueError("mixed-case bech32 address")
    address = address.lower()
    pos = address.rfind("1")
    if pos < 1 or pos + 7 > len(address):
        raise ValueError("bech32 separator missing")
    hrp = address[:pos]
    try:
        data = [_BECH32_CHARSET.index(c) for c in address[pos + 1:]]
    except ValueError:
        raise ValueError("bech32 character outside charset") from None
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != 1:
        raise ValueError("bech32 checksum mismatch")
    witver = data[0]
    program = _convertbits(data[1:-6], 5, 8, pad=False)
    if program is None or not (2 <= len(program) <= 40):
        raise ValueError("witness program length out of range")
    if witver == 0 and len(program) not in (20, 32):
        raise ValueError("version-0 witness program must be 20 or 32 bytes")
    return hrp, witver, bytes(program)


def pubkey_compressed(privkey: int) -> bytes:
    point = _scalar_mul(privkey, _SECP256K1_G)
    if point is None:
        raise ValueError("private key scalar out of range")
    x, y = point
    return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")


def p2wpkh_address(privkey: int, hrp: str = "tb") -> str:
    return bech32_encode(hrp, 0, hash160(pubkey_compressed(privkey)))


def p2wpkh_script(address: str) -> bytes:
    hrp, witver, program = bech32_decode(address)
    if hrp != "tb" or witver != 0 or len(program) != 20:
        raise ValueError(f"not a Signet P2WPKH address: {address}")
    return b"\x00\x14" + program


# ---------------------------------------------------------------------------
# ECDSA signing (RFC 6979 deterministic, low-s, strict DER)
# ---------------------------------------------------------------------------

def _rfc6979_nonce(privkey: int, digest: bytes) -> int:
    order = _SECP256K1_ORDER
    x = privkey.to_bytes(32, "big")
    h1 = (int.from_bytes(digest, "big") % order).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_mod.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    k = hmac_mod.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac_mod.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < order:
            return candidate
        k = hmac_mod.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac_mod.new(k, v, hashlib.sha256).digest()


def _der_integer(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def ecdsa_sign(privkey: int, digest: bytes) -> bytes:
    """Strict-DER ECDSA signature over a 32-byte digest, low-s."""
    order = _SECP256K1_ORDER
    z = int.from_bytes(digest, "big")
    nonce = _rfc6979_nonce(privkey, digest)
    point = _scalar_mul(nonce, _SECP256K1_G)
    r = point[0] % order
    s = (pow(nonce, -1, order) * (z + r * privkey)) % order
    if r == 0 or s == 0:
        raise ValueError("degenerate ECDSA signature")
    if s > order // 2:
        s = order - s
    body = _der_integer(r) + _der_integer(s)
    return b"\x30" + bytes([len(body)]) + body


# ---------------------------------------------------------------------------
# Anchor transaction (BIP 143 P2WPKH spend, one OP_RETURN root output)
# ---------------------------------------------------------------------------

def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _bip143_sighash(inputs, outputs, index: int, script_code: bytes,
                    amount: int) -> bytes:
    hash_prevouts = _dsha256(b"".join(
        bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little")
        for txid, vout, _ in inputs))
    hash_sequence = _dsha256(b"".join(
        (0xFFFFFFFD).to_bytes(4, "little") for _ in inputs))
    hash_outputs = _dsha256(b"".join(
        value.to_bytes(8, "little") + _varint(len(script)) + script
        for value, script in outputs))
    txid, vout, _ = inputs[index]
    preimage = (
        (2).to_bytes(4, "little")
        + hash_prevouts + hash_sequence
        + bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little")
        + _varint(len(script_code)) + script_code
        + amount.to_bytes(8, "little")
        + (0xFFFFFFFD).to_bytes(4, "little")
        + hash_outputs
        + (0).to_bytes(4, "little")          # locktime
        + (1).to_bytes(4, "little"))         # SIGHASH_ALL
    return _dsha256(preimage)


def build_anchor_tx(privkey: int, utxos, root: bytes,
                    fee_sat: int = 500) -> tuple[bytes, str, int]:
    """Sign a Signet tx spending `utxos` into OP_RETURN(root) + change.

    `utxos` is a list of (txid_hex, vout, value_sat) owned by the lab
    key. Returns (raw_tx, txid_hex, change_sat). The OP_RETURN output
    is the canonical form the verifier accepts: OP_RETURN followed by
    exactly one 32-byte push of the root, value 0.
    """
    if len(root) != 32:
        raise ValueError("anchor root must be 32 bytes")
    if not utxos:
        raise ValueError("no UTXOs to fund the anchor transaction")
    total = sum(value for _, _, value in utxos)
    change = total - fee_sat
    if change < 294:  # P2WPKH dust limit
        raise ValueError(
            f"insufficient funds: {total} sats for fee {fee_sat} "
            f"leaves dust change {change}")
    pubkey = pubkey_compressed(privkey)
    script_code = b"\x76\xa9\x14" + hash160(pubkey) + b"\x88\xac"
    change_script = b"\x00\x14" + hash160(pubkey)
    outputs = [(0, b"\x6a\x20" + root), (change, change_script)]

    stripped = (
        (2).to_bytes(4, "little")
        + _varint(len(utxos))
        + b"".join(bytes.fromhex(txid)[::-1]
                   + vout.to_bytes(4, "little")
                   + b"\x00"                      # empty scriptSig
                   + (0xFFFFFFFD).to_bytes(4, "little")
                   for txid, vout, _ in utxos)
        + _varint(len(outputs))
        + b"".join(value.to_bytes(8, "little")
                   + _varint(len(script)) + script
                   for value, script in outputs)
        + (0).to_bytes(4, "little"))
    witnesses = b""
    for index, (_, _, value) in enumerate(utxos):
        sighash = _bip143_sighash(utxos, outputs, index, script_code, value)
        signature = ecdsa_sign(privkey, sighash) + b"\x01"
        witnesses += (b"\x02" + _varint(len(signature)) + signature
                      + _varint(len(pubkey)) + pubkey)
    raw = (stripped[:4] + b"\x00\x01" + stripped[4:-4]
           + witnesses + stripped[-4:])
    txid = _dsha256(stripped)[::-1].hex()
    return raw, txid, change



# ---------------------------------------------------------------------------
# Taproot key-path wallet (BIP 340/341/350) — the faucet route
# ---------------------------------------------------------------------------
# The public Signet faucet that actually drips without an account
# (Babylon TBV, the route that funded the sibling projects on
# 2026-12-14) now accepts only Taproot addresses ("tb1p..."), so the
# lab wallet is P2TR key-path: receive to the tweaked key, spend with
# a single BIP 340 Schnorr signature, no script tree.

_SECP256K1_FIELD = 2 ** 256 - 2 ** 32 - 977


def _tagged_hash(tag: str, data: bytes) -> bytes:
    tag_hash = _sha256(tag.encode())
    return _sha256(tag_hash + tag_hash + data)


def bech32m_encode(hrp: str, witver: int, program: bytes) -> str:
    data = [witver] + _convertbits(program, 8, 5)
    polymod = (_bech32_polymod(_bech32_hrp_expand(hrp) + data + [0] * 6)
               ^ 0x2BC830A3)
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


def _lift_x(x: int):
    y_sq = (pow(x, 3, _SECP256K1_FIELD) + 7) % _SECP256K1_FIELD
    y = pow(y_sq, (_SECP256K1_FIELD + 1) // 4, _SECP256K1_FIELD)
    if pow(y, 2, _SECP256K1_FIELD) != y_sq:
        raise ValueError("x coordinate is not on secp256k1")
    return (x, y if y % 2 == 0 else _SECP256K1_FIELD - y)


def taproot_output_key(privkey: int) -> tuple[int, bytes]:
    """(tweaked private key, 32-byte output key) for key-path spend."""
    order = _SECP256K1_ORDER
    point = _scalar_mul(privkey, _SECP256K1_G)
    secret = privkey if point[1] % 2 == 0 else order - privkey
    internal_x = point[0].to_bytes(32, "big")
    tweak = int.from_bytes(_tagged_hash("TapTweak", internal_x), "big")
    if tweak >= order:
        raise ValueError("taproot tweak out of range")
    tweaked_secret = (secret + tweak) % order
    if tweaked_secret == 0:
        raise ValueError("taproot tweaked key is zero")
    output_point = _scalar_mul(tweaked_secret, _SECP256K1_G)
    return tweaked_secret, output_point[0].to_bytes(32, "big")


def p2tr_address(privkey: int, hrp: str = "tb") -> str:
    _, output_key = taproot_output_key(privkey)
    return bech32m_encode(hrp, 1, output_key)


def schnorr_sign(secret: int, message: bytes,
                 aux_rand: bytes = bytes(32)) -> bytes:
    """BIP 340 Schnorr signature (64 bytes) over a 32-byte message."""
    order = _SECP256K1_ORDER
    point = _scalar_mul(secret, _SECP256K1_G)
    d = secret if point[1] % 2 == 0 else order - secret
    pubkey_x = point[0].to_bytes(32, "big")
    aux_hash = _tagged_hash("BIP0340/aux", aux_rand)
    masked = bytes(a ^ b for a, b in
                   zip(d.to_bytes(32, "big"), aux_hash))
    nonce = int.from_bytes(
        _tagged_hash("BIP0340/nonce", masked + pubkey_x + message),
        "big") % order
    if nonce == 0:
        raise ValueError("degenerate Schnorr nonce")
    nonce_point = _scalar_mul(nonce, _SECP256K1_G)
    k = nonce if nonce_point[1] % 2 == 0 else order - nonce
    nonce_x = nonce_point[0].to_bytes(32, "big")
    challenge = int.from_bytes(
        _tagged_hash("BIP0340/challenge", nonce_x + pubkey_x + message),
        "big") % order
    return nonce_x + ((k + challenge * d) % order).to_bytes(32, "big")


def schnorr_verify(pubkey_x: bytes, message: bytes,
                   signature: bytes) -> bool:
    """BIP 340 verification, for the lab's own tests."""
    if len(pubkey_x) != 32 or len(signature) != 64:
        return False
    order = _SECP256K1_ORDER
    try:
        point = _lift_x(int.from_bytes(pubkey_x, "big"))
        nonce_point = _lift_x(int.from_bytes(signature[:32], "big"))
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "big")
    if s >= order:
        return False
    challenge = int.from_bytes(
        _tagged_hash("BIP0340/challenge",
                     signature[:32] + pubkey_x + message),
        "big") % order
    # s*G == R + e*P, checked by moving terms: s*G - e*P == R.
    left = _scalar_mul(s, _SECP256K1_G)
    right = _scalar_mul((order - challenge) % order, point)
    # Affine addition of left + right.
    prime = _SECP256K1_FIELD
    if left is None or right is None:
        return False
    if left[0] == right[0]:
        return False
    slope = ((right[1] - left[1])
             * pow(right[0] - left[0], -1, prime)) % prime
    sum_x = (slope * slope - left[0] - right[0]) % prime
    sum_y = (slope * (left[0] - sum_x) - left[1]) % prime
    return (sum_x, sum_y) == nonce_point


def _bip341_sighash(inputs, input_scripts, outputs, index: int) -> bytes:
    """BIP 341 key-path sighash, SIGHASH_DEFAULT, no annex."""
    sha_prevouts = _sha256(b"".join(
        bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little")
        for txid, vout, _ in inputs))
    sha_amounts = _sha256(b"".join(
        value.to_bytes(8, "little") for _, _, value in inputs))
    sha_scripts = _sha256(b"".join(
        _varint(len(script)) + script for script in input_scripts))
    sha_sequences = _sha256(b"".join(
        (0xFFFFFFFD).to_bytes(4, "little") for _ in inputs))
    sha_outputs = _sha256(b"".join(
        value.to_bytes(8, "little") + _varint(len(script)) + script
        for value, script in outputs))
    sigmsg = (
        b"\x00"                              # epoch
        + b"\x00"                            # hash_type SIGHASH_DEFAULT
        + (2).to_bytes(4, "little")           # nVersion
        + (0).to_bytes(4, "little")           # nLockTime
        + sha_prevouts + sha_amounts + sha_scripts + sha_sequences
        + sha_outputs
        + b"\x00"                            # spend_type: key path, no annex
        + index.to_bytes(4, "little"))
    return _tagged_hash("TapSighash", sigmsg)


def build_anchor_tx_taproot(privkey: int, utxos, root: bytes,
                            fee_sat: int = 500) -> tuple[bytes, str, int]:
    """Sign a Signet tx spending P2TR lab UTXOs into OP_RETURN(root).

    Same contract as `build_anchor_tx`, key-path Taproot inputs and
    change back to the lab's own tb1p address.
    """
    if len(root) != 32:
        raise ValueError("anchor root must be 32 bytes")
    if not utxos:
        raise ValueError("no UTXOs to fund the anchor transaction")
    total = sum(value for _, _, value in utxos)
    change = total - fee_sat
    if change < 330:  # P2TR dust limit
        raise ValueError(
            f"insufficient funds: {total} sats for fee {fee_sat} "
            f"leaves dust change {change}")
    tweaked_secret, output_key = taproot_output_key(privkey)
    own_script = b"\x51\x20" + output_key
    outputs = [(0, b"\x6a\x20" + root), (change, own_script)]
    stripped = (
        (2).to_bytes(4, "little")
        + _varint(len(utxos))
        + b"".join(bytes.fromhex(txid)[::-1]
                   + vout.to_bytes(4, "little")
                   + b"\x00"
                   + (0xFFFFFFFD).to_bytes(4, "little")
                   for txid, vout, _ in utxos)
        + _varint(len(outputs))
        + b"".join(value.to_bytes(8, "little")
                   + _varint(len(script)) + script
                   for value, script in outputs)
        + (0).to_bytes(4, "little"))
    witnesses = b""
    for index in range(len(utxos)):
        sighash = _bip341_sighash(
            utxos, [own_script] * len(utxos), outputs, index)
        signature = schnorr_sign(tweaked_secret, sighash)
        witnesses += b"\x01" + _varint(len(signature)) + signature
    raw = (stripped[:4] + b"\x00\x01" + stripped[4:-4]
           + witnesses + stripped[-4:])
    txid = _dsha256(stripped)[::-1].hex()
    return raw, txid, change

# ---------------------------------------------------------------------------
# Esplora client (Signet; headers re-hashed before use)
# ---------------------------------------------------------------------------

def _get(path: str, base: str = ESPLORA_BASE) -> bytes:
    last_error = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(
                base + path, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code in (429, 500, 502, 503) and attempt < 3:
                time.sleep(15 * (attempt + 1))
                continue
            raise
        except (TimeoutError, urllib.error.URLError) as exc:
            last_error = exc
            if attempt < 3:
                time.sleep(10 * (attempt + 1))
                continue
            raise
    raise last_error  # pragma: no cover


def _get_json(path: str):
    return json.loads(_get(path))


def tip_height() -> int:
    return int(_get("/blocks/tip/height").decode().strip())


def block_hash_at(height: int, base: str = ESPLORA_BASE) -> str:
    """Display-order block hash at `height` from one read source."""
    text = _get(f"/block-height/{height}", base=base).decode().strip()
    if len(text) != 64:
        raise ValueError(f"malformed block hash at {height}: {text!r}")
    bytes.fromhex(text)  # raises on non-hex
    return text.lower()


def cross_check_heights(heights, secondary_base=None,
                        primary_hash=None, secondary_hash=None) -> dict:
    """Fail closed unless two read sources agree on every height.

    Headers are self-authenticating and the checkpoint pins
    continuity, but a single API still chooses which fork's headers
    to serve. A second, independently operated source agreeing on
    the freshness, anchor and tip hashes means a fork would have to
    fool both operators at once. Disagreement -- or no second
    source configured -- raises; it never degrades to one source.
    Hash readers are injectable so the rule is testable offline.
    """
    base = SECONDARY_ESPLORA_BASE if secondary_base is None \
        else secondary_base.rstrip("/")
    if not base and secondary_hash is None:
        raise ValueError(
            "no second read source configured "
            "(CRONOHASH_SECONDARY_ESPLORA_BASE)")
    if base == ESPLORA_BASE and secondary_hash is None:
        raise ValueError("second read source is the primary source")
    read_primary = primary_hash or (lambda h: block_hash_at(h))
    read_secondary = secondary_hash or (
        lambda h: block_hash_at(h, base=base))
    checked = {}
    for height in sorted(set(heights)):
        first, second = read_primary(height), read_secondary(height)
        if first.lower() != second.lower():
            raise ValueError(
                f"read sources disagree at height {height}: "
                f"{first} vs {second}")
        checked[height] = first.lower()
    return {"second_source_checked": True, "heights": checked}


def fetch_headers(start: int, end: int) -> list[dict]:
    """Headers for heights [start, end], ascending, self-authenticating.

    Esplora's /blocks/:height returns 10 blocks counting down. Each
    header is reconstructed to 80 bytes and re-hashed; a mismatch
    raises instead of trusting the API's claimed hash.
    """
    by_height = {}
    cursor = end
    while cursor >= start:
        for block in _get_json(f"/blocks/{cursor}"):
            height = block["height"]
            if start <= height <= end and height not in by_height:
                by_height[height] = block
        cursor -= 10
    chain = []
    for height in range(start, end + 1):
        block = by_height.get(height)
        if block is None:
            raise ValueError(f"header {height} not returned by API")
        raw = (
            block["version"].to_bytes(4, "little")
            + bytes.fromhex(block["previousblockhash"])[::-1]
            + bytes.fromhex(block["merkle_root"])[::-1]
            + block["timestamp"].to_bytes(4, "little")
            + block["bits"].to_bytes(4, "little")
            + block["nonce"].to_bytes(4, "little"))
        block_hash = _dsha256(raw)[::-1]
        if block_hash.hex() != block["id"]:
            raise ValueError(
                f"header {height} does not re-hash to its claimed id")
        chain.append({
            "height": height,
            "hash": block_hash,
            "time": block["timestamp"],
            "prev_hash": bytes.fromhex(block["previousblockhash"]),
            # Display order, matching parse_block_header's field
            # binding (round 131); the verifier reverses it for the
            # internal-order tx Merkle branch walk.
            "merkle_root": bytes.fromhex(block["merkle_root"]),
            "header_bytes": raw,
        })
    for prev, cur in zip(chain, chain[1:]):
        if cur["prev_hash"] != prev["hash"]:
            raise ValueError(
                f"header chain breaks at {cur['height']}")
    return chain


def fetch_utxos(address: str):
    return [(u["txid"], u["vout"], u["value"])
            for u in _get_json(f"/address/{address}/utxo")]


def broadcast(raw_tx: bytes) -> str:
    req = urllib.request.Request(
        ESPLORA_BASE + "/tx", data=raw_tx.hex().encode(),
        headers={"User-Agent": USER_AGENT,
                 "Content-Type": "text/plain"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode().strip()


def tx_status(txid: str) -> dict:
    return _get_json(f"/tx/{txid}/status")


def fetch_anchor_record(txid: str, root: bytes, chain: list[dict]) -> dict:
    """Rebuild the anchor record from chain data, embed_anchor-shaped.

    The Merkle branch comes from Esplora's merkle-proof endpoint; it
    is checked here against the header's Merkle root (both byte
    orders tried once, at construction) so a malformed branch fails
    loudly in the lab instead of silently inside the verifier. The
    verifier then re-checks everything itself.
    """
    proof = _get_json(f"/tx/{txid}/merkle-proof")
    block_height = proof["block_height"]
    pos = proof["pos"]
    header = next((h for h in chain if h["height"] == block_height), None)
    if header is None:
        raise ValueError(f"anchor block {block_height} outside chain window")
    raw_tx = bytes.fromhex(_get(f"/tx/{txid}/hex").decode().strip())

    def branch(reverse: bool):
        steps = []
        index = pos
        for sibling_hex in proof["merkle"]:
            sibling = bytes.fromhex(sibling_hex)
            if reverse:
                sibling = sibling[::-1]
            steps.append({"sibling": sibling, "is_left": bool(index & 1)})
            index >>= 1
        return steps

    def root_of(steps):
        current = bytes.fromhex(txid)[::-1]
        for step in steps:
            if step["is_left"]:
                current = _dsha256(step["sibling"] + current)
            else:
                current = _dsha256(current + step["sibling"])
        return current

    # Header dict states the root in display order (round 131); the
    # branch walk computes the internal-order root.
    steps = branch(reverse=True)
    if root_of(steps) != header["merkle_root"][::-1]:
        steps = branch(reverse=False)
        if root_of(steps) != header["merkle_root"][::-1]:
            raise ValueError("Merkle branch does not reach the header root")
    # The inclusion record carries internal-order hashes, exactly as
    # embed_anchor writes them (txid = dSHA256 of the stripped tx,
    # not byte-reversed; siblings likewise).
    anchor = anchor_root(root, block_time=header["time"],
                         block_height=block_height, chain="signet",
                         external=True)
    anchor["inclusion"] = {
        "tx": raw_tx.hex(),
        "txid": bytes.fromhex(txid)[::-1].hex(),
        "index": pos,
        "branch": [{"sibling": step["sibling"].hex(),
                    "is_left": step["is_left"]} for step in steps],
    }
    return anchor


# ---------------------------------------------------------------------------
# Lab state (outside the repo; holds the lab key and the issued bundle)
# ---------------------------------------------------------------------------

def load_state() -> dict:
    if STATE_PATH.exists():
        return json.loads(STATE_PATH.read_text())
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    state = {
        "privkey_hex": secrets.token_hex(32),
        "author_seed_hex": secrets.token_hex(32),
        "issued": None,
    }
    save_state(state)
    return state


def save_state(state: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(state, indent=2))
    os.chmod(STATE_PATH, 0o600)


def lab_address(state: dict) -> str:
    # Taproot: the working no-account Signet faucet accepts tb1p only.
    return p2tr_address(int(state["privkey_hex"], 16))


# ---------------------------------------------------------------------------
# Issue / verify
# ---------------------------------------------------------------------------

LAB_BODY = (
    "CronoHash live Signet issuance lab: this message was issued "
    "against the real Signet tip and anchored in a real Signet block. "
    "Its issuance window is whatever the chain did, measured, not "
    "assumed."
)
LAB_HEADERS = {
    "From": "lab@example.org",
    "To": "verifier@example.org",
    "Subject": "CronoHash live Signet issuance",
    "Date": "Tue, 15 Dec 2026 00:00:00 +0000",
    "Message-ID": "<signet-lab-1@example.org>",
}


def issue(state: dict, fee_sat: int = 500) -> dict:
    privkey = int(state["privkey_hex"], 16)
    address = lab_address(state)
    utxos = fetch_utxos(address)
    if not utxos:
        raise SystemExit(
            f"lab wallet {address} holds no Signet coins yet; "
            "fund it from a Signet faucet first")
    tip = tip_height()
    chain = fetch_headers(tip - 20, tip)
    freshness = freshness_record(chain, tip, chain_name="signet")
    salt = secrets.token_bytes(32)
    digest = message_hash(
        LAB_BODY, LAB_HEADERS, [], salt,
        freshness_block_hash=bytes.fromhex(freshness["block_hash"]))
    author_seed = bytes.fromhex(state["author_seed_hex"])
    signature = author_sign_ed25519(author_seed, digest)
    leaf = bind_signature(digest, signature)
    root = merkle_root([leaf])
    raw_tx, txid, change = build_anchor_tx_taproot(privkey, utxos, root, fee_sat)
    broadcast_txid = broadcast(raw_tx)
    if broadcast_txid != txid:
        raise SystemExit(
            f"broadcast txid mismatch: local {txid}, API {broadcast_txid}")
    issued = {
        "body": LAB_BODY,
        "headers": LAB_HEADERS,
        "salt_hex": salt.hex(),
        "digest_hex": digest.hex(),
        "author_public_key_hex": ed25519_public_key(author_seed).hex(),
        "signature_hex": signature.hex(),
        "leaf_hex": leaf.hex(),
        "root_hex": root.hex(),
        "freshness": freshness,
        "anchor_txid": txid,
        "claimed_send_time": int(time.time()),
        "change_sat": change,
        "fee_sat": fee_sat,
    }
    state["issued"] = issued
    save_state(state)
    return issued


def verify(state: dict) -> dict:
    issued = state.get("issued")
    if not issued:
        raise SystemExit("nothing issued yet; run `issue` first")
    status = tx_status(issued["anchor_txid"])
    if not status.get("confirmed"):
        raise SystemExit("anchor transaction not confirmed yet")
    h_a = status["block_height"]
    h_f = issued["freshness"]["height"]
    tip = tip_height()
    if tip < h_a + K_A_REFERENCE:
        raise SystemExit(
            f"anchor at {h_a}, tip {tip}: need {K_A_REFERENCE} "
            f"confirmations past the anchor (tip >= {h_a + K_A_REFERENCE})")
    # Headers run through the tip: the checkpoint span must be one
    # worked, linked chain (round 36), so stopping at h_a + K_A left
    # the checkpoint beyond the supplied headers whenever the tip
    # had moved on -- the live verify could not pass as written.
    chain = fetch_headers(h_f - 20, tip)
    root = bytes.fromhex(issued["root_hex"])
    anchor = fetch_anchor_record(issued["anchor_txid"], root, chain)
    # Checkpoint pinned from a fresh independent tip read, never from
    # the bundle: the verifier checks the supplied chain really is
    # the chain that tip belongs to.
    checkpoint_chain = fetch_headers(tip, tip)
    checkpoint = (tip, checkpoint_chain[0]["hash"])
    # Second-source cross-check of the three heights the verdict
    # rests on, when the operator configured one; reported either
    # way so an unchecked run never reads as a checked one.
    if SECONDARY_ESPLORA_BASE:
        cross = cross_check_heights([h_f, h_a, tip])
        if cross["heights"][tip] != checkpoint[1].hex():
            raise ValueError("checkpoint hash disagrees with "
                             "second-source tip hash")
    else:
        cross = {"second_source_checked": False, "heights": {}}
    leaf = bytes.fromhex(issued["leaf_hex"])
    # Round 132: the full production profile, not a hand-assembled
    # flag subset (this call previously ran with no PoW ceiling and
    # no difficulty schedule). Signet has no baked-in PoW limit in
    # the profile, so the operator names it explicitly; absent
    # that, verification refuses instead of silently weakening.
    pow_limit_text = os.environ.get("CRONOHASH_SIGNET_POW_LIMIT_BITS", "")
    try:
        pow_limit_bits = int(pow_limit_text, 0) if pow_limit_text else None
        result = verify_production_bundle(
            {
                "format": BUNDLE_FORMAT,
                "body": issued["body"],
                "headers": issued["headers"],
                "attachments_hex": [],
                "salt_hex": issued["salt_hex"],
                "author_signature_hex": issued["signature_hex"],
                "merkle_proof": [
                    {"sibling": step["sibling"].hex(),
                     "is_left": step["is_left"]}
                    for step in merkle_proof([leaf], 0)],
                "anchor": anchor,
                "freshness": issued["freshness"],
                "claimed_send_time": issued["claimed_send_time"],
            },
            parse_headers_file([
                {"height": header["height"],
                 "header_hex": header["header_bytes"].hex()}
                for header in chain]),
            author_public_key=bytes.fromhex(
                issued["author_public_key_hex"]),
            checkpoint=checkpoint,
            chain_name="signet",
            pow_limit_bits=pow_limit_bits,
        )
    except (VerifierConfigError, ValueError) as error:
        raise SystemExit(
            f"production verification not configured: {error}; set "
            "CRONOHASH_SIGNET_POW_LIMIT_BITS to Signet's PoW limit "
            "bits (integer or 0x...)")
    return {"h_f": h_f, "h_a": h_a, "gap_blocks": h_a - h_f,
            "tip": tip, "cross_check": cross, "result": result}


def main(argv) -> int:
    state = load_state()
    command = argv[1] if len(argv) > 1 else "address"
    if command == "address":
        print(lab_address(state))
    elif command == "balance":
        utxos = fetch_utxos(lab_address(state))
        print(json.dumps({"address": lab_address(state),
                          "utxos": utxos,
                          "total_sat": sum(v for _, _, v in utxos)},
                         indent=2))
    elif command == "issue":
        print(json.dumps(issue(state), indent=2))
    elif command == "status":
        issued = state.get("issued")
        if not issued:
            print("nothing issued yet")
            return 0
        print(json.dumps({
            "anchor_txid": issued["anchor_txid"],
            "freshness_height": issued["freshness"]["height"],
            "tip": tip_height(),
            "status": tx_status(issued["anchor_txid"]),
        }, indent=2))
    elif command == "crosscheck":
        heights = [tip_height()]
        issued = state.get("issued")
        if issued:
            heights.append(issued["freshness"]["height"])
            status = tx_status(issued["anchor_txid"])
            if status.get("confirmed"):
                heights.append(status["block_height"])
        print(json.dumps(cross_check_heights(heights), indent=2))
    elif command == "verify":
        print(json.dumps(verify(state), indent=2, default=str))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
