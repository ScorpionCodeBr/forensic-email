"""Offline tests for the live Signet issuance lab (`signet_lab.py`).

No network: these pin the wallet/transaction machinery the live run
depends on — BIP 173 bech32 against its published example, RFC 6979
determinism and low-s strict-DER signing, the anchor transaction's
canonical OP_RETURN form as the §8 verifier itself reads it, and a
full simulated issuance where the lab-built real transaction is
embedded in a simulated chain and verified under production settings
(`require_real_anchor_tx=True`). The live run then only adds the
network: real tip, real broadcast, real confirmations.
"""

import hashlib
from contextlib import contextmanager


@contextmanager
def _raises_value_error():
    try:
        yield
    except ValueError:
        return
    raise AssertionError("expected ValueError")

from merkle_demo import (
    anchor_transaction_root,
    author_sign_ed25519,
    bind_signature,
    ed25519_public_key,
    embed_anchor,
    freshness_record,
    merkle_proof,
    merkle_root,
    message_hash,
    parse_bitcoin_transaction,
    simulated_chain,
    verify_issued_bundle,
)
from signet_lab import (
    bech32_decode,
    bech32_encode,
    build_anchor_tx,
    ecdsa_sign,
    p2wpkh_address,
    p2wpkh_script,
    pubkey_compressed,
)

LAB_PRIVKEY = 0xC0FFEE
FAKE_UTXO = ("11" * 32, 0, 100_000)


def test_bech32_matches_bip173_example():
    program = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")
    assert bech32_encode("bc", 0, program) == (
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    hrp, witver, decoded = bech32_decode(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    assert (hrp, witver, decoded) == ("bc", 0, program)


def test_bech32_rejects_bad_checksum_and_mixed_case():
    with _raises_value_error():
        bech32_decode("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"[:-1] + "q")
    with _raises_value_error():
        bech32_decode("tb1Qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")


def test_lab_address_is_signet_p2wpkh_and_roundtrips():
    address = p2wpkh_address(1)
    # Private key 1's HASH160 is the BIP 173 example program.
    assert address == "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
    script = p2wpkh_script(address)
    assert script[:2] == b"\x00\x14" and len(script) == 22
    with _raises_value_error():
        p2wpkh_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")


def test_ecdsa_signing_is_deterministic_low_s_strict_der():
    digest = hashlib.sha256(b"cronohash lab").digest()
    first = ecdsa_sign(LAB_PRIVKEY, digest)
    assert first == ecdsa_sign(LAB_PRIVKEY, digest)  # RFC 6979
    assert first[0] == 0x30 and first[1] == len(first) - 2
    len_r = first[3]
    s = int.from_bytes(first[6 + len_r:], "big")
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    assert 1 <= s <= order // 2


def test_anchor_tx_carries_root_in_canonical_op_return():
    root = bytes(range(32))
    raw, txid, change = build_anchor_tx(LAB_PRIVKEY, [FAKE_UTXO], root, 500)
    assert change == 100_000 - 500
    # The §8 verifier's own reader accepts exactly this form.
    assert anchor_transaction_root(raw) == root
    parsed = parse_bitcoin_transaction(raw)
    assert parsed["txid"][::-1].hex() == txid
    assert parsed["outputs"][0]["value"] == 0
    assert parsed["outputs"][1]["value"] == change


def test_anchor_tx_refuses_dust_change_and_bad_root():
    with _raises_value_error():
        build_anchor_tx(LAB_PRIVKEY, [("22" * 32, 0, 600)], bytes(32), 500)
    with _raises_value_error():
        build_anchor_tx(LAB_PRIVKEY, [FAKE_UTXO], b"short", 500)
    with _raises_value_error():
        build_anchor_tx(LAB_PRIVKEY, [], bytes(32), 500)


def test_lab_issuance_verifies_under_production_settings():
    """The whole lab flow except the network, on a simulated chain.

    Issue against freshness at h_F, anchor the lab-built real
    transaction at h_F+2, and verify the bundle the way production
    must: real anchor tx required, chain named, checkpoint pinned.
    """
    chain = simulated_chain(start_height=1000, start_time=1_700_000_000,
                            count=40)
    h_f = 1010
    freshness = freshness_record(chain, h_f, chain_name="signet")
    body = "live lab issuance, simulated chain"
    headers = {"From": "lab@example.org", "To": "verifier@example.org",
               "Subject": "lab", "Date": "Tue, 15 Dec 2026 00:00:00 +0000",
               "Message-ID": "<lab@example.org>"}
    salt = bytes(range(32))
    digest = message_hash(body, headers, [], salt,
                          freshness_block_hash=bytes.fromhex(
                              freshness["block_hash"]))
    author_seed = bytes([7]) * 32
    signature = author_sign_ed25519(author_seed, digest)
    leaf = bind_signature(digest, signature)
    root = merkle_root([leaf])
    raw_tx, _txid, _change = build_anchor_tx(
        LAB_PRIVKEY, [FAKE_UTXO], root, 500)
    anchor = embed_anchor(chain, h_f + 2, root, chain_name="signet",
                          tx_bytes=raw_tx)
    claimed = freshness["time"] + 60
    result = verify_issued_bundle(
        body, headers, [], salt, ed25519_public_key(author_seed),
        signature, merkle_proof([leaf], 0), anchor, freshness,
        claimed, chain=chain, require_real_anchor_tx=True,
        checkpoint=(chain[-1]["height"], chain[-1]["hash"]),
        expected_chain="signet")
    assert result["ok"], result["reason"]
    assert result["anchor_real_tx_checked"]
    assert result["gap_blocks"] == 2


def test_taproot_wallet_and_schnorr_signature():
    from signet_lab import (build_anchor_tx_taproot, p2tr_address,
                            schnorr_sign, schnorr_verify,
                            taproot_output_key)
    address = p2tr_address(LAB_PRIVKEY)
    assert address.startswith("tb1p") and len(address) == 62
    secret, output_key = taproot_output_key(LAB_PRIVKEY)
    message = hashlib.sha256(b"lab").digest()
    signature = schnorr_sign(secret, message)
    assert len(signature) == 64
    assert schnorr_verify(output_key, message, signature)
    assert not schnorr_verify(
        output_key, hashlib.sha256(b"other").digest(), signature)
    root = bytes(range(32))
    raw, txid, change = build_anchor_tx_taproot(
        LAB_PRIVKEY, [FAKE_UTXO], root, 500)
    assert change == 100_000 - 500
    assert anchor_transaction_root(raw) == root
    assert parse_bitcoin_transaction(raw)["txid"][::-1].hex() == txid


def test_cross_check_agreeing_sources_pass():
    from signet_lab import cross_check_heights
    hashes = {10: "aa" * 32, 12: "bb" * 32}
    out = cross_check_heights(
        [12, 10, 10], secondary_base="https://example.invalid/api",
        primary_hash=hashes.__getitem__,
        secondary_hash=lambda h: hashes[h].upper())
    assert out == {"second_source_checked": True, "heights": hashes}


def test_cross_check_disagreement_fails_closed():
    from signet_lab import cross_check_heights
    with _raises_value_error():
        cross_check_heights(
            [10], secondary_base="https://example.invalid/api",
            primary_hash=lambda h: "aa" * 32,
            secondary_hash=lambda h: "bb" * 32)


def test_cross_check_without_second_source_refuses():
    from signet_lab import cross_check_heights
    with _raises_value_error():
        cross_check_heights([10], secondary_base="",
                            primary_hash=lambda h: "aa" * 32)


def test_cross_check_same_source_refuses():
    from signet_lab import ESPLORA_BASE, cross_check_heights
    with _raises_value_error():
        cross_check_heights([10], secondary_base=ESPLORA_BASE,
                            primary_hash=lambda h: "aa" * 32)
