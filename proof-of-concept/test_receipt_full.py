"""Round 202: the UTXO set, the decoupled receipt, Full mode.

The slice the external audit left named and unclaimed: receipt
composition coupled to the FE3 bundle, a lab with no UTXO set, and
therefore no delivery receipt and no Full verdict in the production
verifier.  These tests pin the closing of it -- a chain that refuses
a double spend, ``cronohash-bundle/3`` verified through the one
rounds 29-32 composition, and the confusions a presenter tries
next: another message's receipt, a retrodated or late-anchored
claim, a lying server (what the cryptography catches and, stated
as a passing test, what it does not), replay, no pin, non-delivery
sold as delivery, and every downgrade that would hide a bad receipt
behind a weaker name.  Locally mined regtest chains only; every
seed is a lab constant, no mail is delivered anywhere here, and
that last fact is itself one of the tests.
"""

import copy
import json
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from acceptance_lab import (
    SAMPLE_MAIL_V2,
    anchor_receipt,
    issue_mail_full,
    issue_mail_lite,
    issue_mail_v2,
    verify_issued_full,
)
from mail_canonical import canonicalize_mail
from merkle_demo import (
    anchor_transaction,
    delivery_receipt_ed25519,
    ed25519_public_key,
    message_hash,
    parse_bitcoin_transaction,
    receipt_hash,
)
from production_verifier import (
    VerifierConfigError,
    parse_headers_file,
    verify_lite_bundle,
    verify_production_bundle,
)
from regtest_lab import (
    BLOCK_INTERVAL,
    COINBASE_MATURITY,
    GENESIS_TIME,
    RegtestChain,
    anchor_leaf_on_chain,
    coinbase_tx,
)
from signet_lab import build_anchor_tx_taproot

HERE = Path(__file__).resolve().parent
SEED = b"\x11" * 32
SERVER_SEED = b"\x33" * 32
ATTACKER_SEED = b"\x44" * 32
SALT = b"\xab" * 32
RECIPIENT = "reader@example.org"
# The lab's deterministic shape: freshness at 111, issuance anchor
# at 112, K_A confirmations, receipt anchor at 119.
CLAIMED_SEND = GENESIS_TIME + 112 * BLOCK_INTERVAL

_CACHE = {}

_FULL_FLAGS = (
    "author_signature_checked", "freshness_checked_against_chain",
    "anchor_checked_against_chain", "anchor_real_tx_checked",
    "header_chain_checked", "header_pow_checked",
    "difficulty_schedule_checked", "checkpoint_checked",
    "chain_name_checked", "receipt_checked",
    "receipt_anchor_checked", "receipt_anchor_real_tx_checked",
    "receipt_checkpoint_checked", "receipt_claimed_time_checked",
    "receipt_anchor_delay_cap_checked")


def _cached(name, make):
    if name not in _CACHE:
        _CACHE[name] = make()
    return _CACHE[name]


def _full(**kwargs):
    args = dict(privkey=0xF011, author_seed=SEED,
                receipt_seed=SERVER_SEED, salt=SALT)
    args.update(kwargs)
    return issue_mail_full(SAMPLE_MAIL_V2, **args)


def _honest():
    return _cached("honest", _full)


def _verify(out, bundle=None, headers_file=None, checkpoint_height=None,
            **pins):
    parsed = parse_headers_file(headers_file or out["headers_file"])
    height = out["tip"] if checkpoint_height is None \
        else checkpoint_height
    checkpoint = (height, next(h["hash"] for h in parsed
                               if h["height"] == height))
    args = {"receipt_public_key": out["receipt_public_key"],
            "expected_recipient": out["recipient"]}
    args.update(pins)
    return verify_production_bundle(
        out["bundle"] if bundle is None else bundle, parsed,
        author_public_key=out["author_public_key"],
        checkpoint=checkpoint, chain_name="regtest", **args)


def test_full_verifies_end_to_end_as_an_attestation():
    out = _honest()
    assert (out["h_f"], out["h_a"], out["h_r"], out["tip"]) == \
        (111, 112, 119, 125)
    # The UTXO fact, stated in outpoints: the receipt anchor spends
    # the issuance anchor's change, never the coin it spent.
    assert out["receipt_spent_utxo"][0] == out["anchor_txid"]
    assert out["receipt_spent_utxo"][1] == 1
    assert out["receipt_spent_utxo"] != out["anchor_spent_utxo"]
    result = verify_issued_full(out)
    assert result["ok"], result
    assert result["mode"] == "full" and result["mode_derived"]
    assert result["digest_format"] == "FE4"
    assert result["attachment_metadata_bound"]
    for flag in _FULL_FLAGS:
        assert result[flag], flag
    assert result["receipt_status"] == "delivered"
    assert result["receipt_signer_role"] == "server"
    assert result["receipt_recipient"] == RECIPIENT
    assert result["receipt_anchor_height"] == 119
    # Claimed one interval after the send, bound at MTP(125): the
    # measured delay is the backdating room, stated, under the
    # 24-hour server cap (the smaller of the published caps).
    assert result["receipt_anchor_delay_seconds"] == 4200
    assert result["receipt_anchor_delay_cap_seconds"] == 86400
    assert result["receipt_anchor_time_bound"] == CLAIMED_SEND + 4800
    assert result["receipt_leaf"] == receipt_hash(out["receipt"]).hex()
    assert any("signed an attestation of delivery" in line
               for line in result["proved"])
    assert "not delivery observed" in result["reason"]
    for never in ("which person held", "delivery in fact happened",
                  "read, opened or understood",
                  "independent of the sender"):
        assert any(never in line for line in result["not_proved"]), never
    # The same exhibit again is the same verdict: a receipt is an
    # attestation, not a nonce, and presenting it twice mints
    # nothing new.
    assert verify_issued_full(out) == result


def test_utxo_set_refuses_double_spends_and_what_was_never_there():
    chain = RegtestChain(0xC0FFEE)
    for _ in range(COINBASE_MATURITY + 12):
        chain.mine_block()
    first = anchor_leaf_on_chain(chain, 0xC0FFEE, b"\x01" * 32)
    spent = first["spent_utxo"]
    # The oldest mature coinbase is gone from the set; the wallet
    # question that used to return it again now returns the next.
    assert chain.mature_coinbase_utxo()[0] != spent[0]
    # The OP_RETURN output never entered the set; the change did.
    anchor_txid = parse_bitcoin_transaction(
        bytes.fromhex(first["anchor"]["inclusion"]["tx"]))["txid"]
    assert (anchor_txid, 0) not in chain.utxos
    assert (anchor_txid, 1) in chain.utxos

    def refused(txs, why):
        tip, utxos = chain.tip_height, dict(chain.utxos)
        try:
            chain.mine_block(txs)
        except ValueError as error:
            assert why in str(error), error
        else:
            raise AssertionError(f"block mined despite {why}")
        assert chain.tip_height == tip and chain.utxos == utxos

    # The double spend this round exists to refuse: a second anchor
    # funded by the coin the first already spent, honestly signed.
    again, _, _ = build_anchor_tx_taproot(
        0xC0FFEE, [spent], b"\x02" * 32, fee_sat=500)
    refused([again], "not an unspent output")
    # Two transactions in one block reaching for one coin, and one
    # transaction naming it twice.
    coin = chain.anchor_funding_utxo()
    tx_a, _, _ = build_anchor_tx_taproot(
        0xC0FFEE, [coin], b"\x03" * 32, fee_sat=500)
    tx_b, _, _ = build_anchor_tx_taproot(
        0xC0FFEE, [coin], b"\x04" * 32, fee_sat=500)
    refused([tx_a, tx_b], "not an unspent output")
    twice, _, _ = build_anchor_tx_taproot(
        0xC0FFEE, [coin, coin], b"\x05" * 32, fee_sat=500)
    refused([twice], "spends one output twice")
    # A coin that never existed, an immature coinbase, and value
    # created from nothing (a negative fee).
    ghost = ("00" * 31 + "01", 0, 50 * 100_000_000)
    tx, _, _ = build_anchor_tx_taproot(
        0xC0FFEE, [ghost], b"\x06" * 32, fee_sat=500)
    refused([tx], "not an unspent output")
    immature = next(
        (txid[::-1].hex(), vout, c["value"])
        for (txid, vout), c in chain.utxos.items()
        if c["coinbase"] and chain.tip_height + 1 - c["height"]
        < COINBASE_MATURITY)
    tx, _, _ = build_anchor_tx_taproot(
        0xC0FFEE, [immature], b"\x07" * 32, fee_sat=500)
    refused([tx], "maturity")
    tx, _, _ = build_anchor_tx_taproot(
        0xC0FFEE, [coin], b"\x08" * 32, fee_sat=-1000)
    refused([tx], "outputs exceed inputs")
    # An OP_RETURN output is unspendable, a second coinbase is no
    # transaction, and an anchor with nothing mature to spend does
    # not mine on credit.
    op_return = (anchor_txid[::-1].hex(), 0, 50 * 100_000_000)
    tx, _, _ = build_anchor_tx_taproot(
        0xC0FFEE, [op_return], b"\x0a" * 32, fee_sat=500)
    refused([tx], "not an unspent output")
    refused([coinbase_tx(chain.tip_height + 1, chain.script_pubkey)],
            "coinbase-shaped")
    young = RegtestChain(0xC0FFEE)
    young.mine_block()
    try:
        anchor_leaf_on_chain(young, 0xC0FFEE, b"\x0b" * 32)
    except RuntimeError:
        pass
    else:
        raise AssertionError("anchor funded by an immature coinbase")
    # What consensus does allow, the set allows: a later transaction
    # in the same block spending an earlier one's change.
    change = (parse_bitcoin_transaction(tx_a)["txid"][::-1].hex(), 1,
              coin[2] - 500)
    tx_c, _, _ = build_anchor_tx_taproot(
        0xC0FFEE, [change], b"\x09" * 32, fee_sat=500)
    chain.mine_block([tx_a, tx_c])


def test_receipt_of_another_message_or_form_rejects():
    out = _honest()
    other = _cached("other", lambda: _full(
        privkey=0xF012, salt=b"\xcd" * 32))
    # Same server key, same recipient, a genuine anchored receipt --
    # for a different salted message.  Transplanted whole, it is a
    # receipt over a digest this bundle never recomputes.
    bundle = copy.deepcopy(out["bundle"])
    for field in ("receipt", "receipt_merkle_proof", "receipt_anchor"):
        bundle[field] = copy.deepcopy(other["bundle"][field])
    result = _verify(out, bundle)
    assert not result["ok"] and not result["receipt_checked"], result
    # A receipt over the FE3 digest of the same message, anchored on
    # this chain: the tag is inside the digest, so decoupling the
    # composition from FE3 did not make the formats interchangeable.
    fe3 = issue_mail_v2(SAMPLE_MAIL_V2, privkey=0xF013,
                        author_seed=SEED, salt=SALT)
    digest_fe3 = message_hash(
        *canonicalize_mail(SAMPLE_MAIL_V2), SALT,
        freshness_block_hash=bytes.fromhex(
            fe3["freshness"]["block_hash"]))
    receipt = delivery_receipt_ed25519(
        SERVER_SEED, digest_fe3, RECIPIENT, fe3["leaf"],
        signer_role="server",
        claimed_received_at=fe3["claimed_send_time"] + 600)
    fe3["receipt_public_key"] = ed25519_public_key(SERVER_SEED)
    fe3["recipient"] = RECIPIENT
    anchor_receipt(fe3, receipt)
    assert not _verify(fe3)["ok"]
    # And the message itself still binds: the renamed attachment
    # dies at the issuance, receipt never reached.
    bundle = copy.deepcopy(out["bundle"])
    bundle["message_hex"] = SAMPLE_MAIL_V2.replace(
        b"invoice.pdf", b"invoice.pdf.exe").hex()
    result = _verify(out, bundle)
    assert not result["ok"] and not result["receipt_checked"]


def test_receipt_time_is_bounded_and_the_server_cap_governs():
    # Claimed before the claimed send, and after the anchor bound:
    # both anchored honestly, both refused on the claim.
    early = _full(privkey=0xF014,
                  claimed_received_at=CLAIMED_SEND - 600)
    result = _verify(early)
    assert not result["ok"]
    assert "precedes the claimed send" in result["reason"]
    late_claim = _full(privkey=0xF015,
                       claimed_received_at=CLAIMED_SEND + 999_999)
    result = _verify(late_claim)
    assert not result["ok"] and "already existed" in result["reason"]
    # Anchored 200 blocks late: delay 124200 s, comfortably inside
    # the 7-day generic ceiling and past the 24-hour server cap.
    # The smaller governs a server, and the verdict states both
    # numbers instead of a bare refusal.
    deferred = _cached("deferred", lambda: _full(
        privkey=0xF016, receipt_delay_blocks=200))
    result = _verify(deferred)
    assert not result["ok"], result
    assert result["receipt_anchor_delay_seconds"] == 124200
    assert result["receipt_anchor_delay_cap_seconds"] == 86400
    assert "anchored too late" in result["reason"]
    # Inside the cap, a claim signed long after the time it claims
    # still passes -- the cap bounds the backdating room, it does
    # not close it, and the measured delay says how much was kept.
    roomy = _full(privkey=0xF017, receipt_delay_blocks=100)
    result = _verify(roomy)
    assert result["ok"], result
    assert result["receipt_anchor_delay_seconds"] == 64200


def test_lying_server_what_crypto_catches_and_what_it_does_not():
    # Does not catch: this lab delivered no mail to anyone.  The
    # pinned server key signed "delivered" anyway, anchored
    # promptly, and every check passes.  That is why the verdict
    # credits an attestation and lists the fact of delivery under
    # not_proved -- a test that asserted otherwise would be the
    # overclaim, in code.
    result = verify_issued_full(_honest())
    assert result["ok"] and result["receipt_status"] == "delivered"
    assert any("dishonest or compromised" in line
               for line in result["not_proved"])
    # Catches: anyone else's key.  An attacker mints a keypair,
    # signs a receipt naming the real recipient over the real
    # digest and leaf, and anchors it on the real chain; under the
    # pinned server key it is nothing.
    out = issue_mail_v2(SAMPLE_MAIL_V2, privkey=0xF018,
                        author_seed=SEED, salt=SALT)
    forged = delivery_receipt_ed25519(
        ATTACKER_SEED, out["digest"], RECIPIENT, out["leaf"],
        signer_role="server",
        claimed_received_at=out["claimed_send_time"] + 600)
    out["receipt_public_key"] = ed25519_public_key(SERVER_SEED)
    out["recipient"] = RECIPIENT
    anchor_receipt(out, forged)
    result = _verify(out)
    assert not result["ok"] and not result["receipt_checked"]
    # Catches: the right key, the wrong pins.  The author key is not
    # the server key, and a recipient the verifier did not pin is
    # not the recipient, however genuine the signature.
    honest = _honest()
    assert not _verify(
        honest,
        receipt_public_key=honest["author_public_key"])["ok"]
    assert not _verify(
        honest, expected_recipient="someone@example.org")["ok"]


def test_replay_buys_nothing():
    out = _honest()
    # The issuance anchor replayed as the receipt anchor: the signed
    # receipt is not in that batch.
    bundle = copy.deepcopy(out["bundle"])
    bundle["receipt_anchor"] = copy.deepcopy(bundle["anchor"])
    bundle["receipt_merkle_proof"] = copy.deepcopy(
        bundle["merkle_proof"])
    assert not _verify(out, bundle)["ok"]
    # The same signed receipt anchored again, much later, on its own
    # chain: the leaf is the same bytes and the cap is measured to
    # the anchor presented, so a late replay is a late receipt.
    deferred = _cached("deferred", lambda: _full(
        privkey=0xF016, receipt_delay_blocks=200))
    assert not _verify(deferred)["ok"]
    # A receipt anchor naming another chain is not this chain's
    # evidence, however well formed.
    bundle = copy.deepcopy(out["bundle"])
    bundle["receipt_anchor"]["chain"] = "bitcoin"
    result = _verify(out, bundle)
    assert not result["ok"] and "not on the chain" in result["reason"]


def test_no_pin_no_verdict():
    out = _honest()
    parsed = parse_headers_file(out["headers_file"])
    base = dict(author_public_key=out["author_public_key"],
                checkpoint=(out["tip"], parsed[-1]["hash"]),
                chain_name="regtest")
    for pins in ({}, {"receipt_public_key": out["receipt_public_key"]},
                 {"expected_recipient": RECIPIENT},
                 {"expected_receipt_status": "delivered"}):
        try:
            verify_production_bundle(out["bundle"], parsed,
                                     **base, **pins)
        except VerifierConfigError:
            continue
        raise AssertionError(f"Full verdict manufactured with {pins}")
    for pins in ({"receipt_public_key": b"short",
                  "expected_recipient": RECIPIENT},
                 {"receipt_public_key": out["receipt_public_key"],
                  "expected_recipient": ""},
                 {"receipt_public_key": out["receipt_public_key"],
                  "expected_recipient": RECIPIENT,
                  "expected_receipt_status": "read"}):
        try:
            verify_production_bundle(out["bundle"], parsed,
                                     **base, **pins)
        except VerifierConfigError:
            continue
        raise AssertionError(f"malformed pin accepted: {pins}")


def test_non_delivery_is_its_own_attestation_never_a_delivery():
    out = _cached("bounce", lambda: _full(
        privkey=0xF019, status="non-delivered"))
    result = _verify(out)
    assert result["ok"], result
    assert result["mode"] == "full"
    assert result["receipt_status"] == "non-delivered"
    assert any("attestation of non-delivery" in line
               for line in result["proved"])
    assert not any("attestation of delivery" in line
                   for line in result["proved"])
    # A verifier who will credit only delivery says so, and the
    # genuine bounce refuses; pinning the bounce passes.
    assert not _verify(out, expected_receipt_status="delivered")["ok"]
    assert _verify(out, expected_receipt_status="non-delivered")["ok"]
    # Relabelling the signed status is a signature over other bytes.
    bundle = copy.deepcopy(out["bundle"])
    bundle["receipt"]["status"] = "delivered"
    assert not _verify(out, bundle)["ok"]


def test_downgrades_cannot_hide_a_receipt_behind_a_weaker_name():
    out = _honest()
    # /3 relabelled /2 with the receipt still in it: unknown fields,
    # never a receipt nobody checked riding a Standard ok.
    bundle = copy.deepcopy(out["bundle"])
    bundle["format"] = "cronohash-bundle/2"
    result = _verify(out, bundle, receipt_public_key=None,
                     expected_recipient=None)
    assert not result["ok"] and "unknown" in result["reason"]
    # Stripped whole, it is honestly /2 -- the issuance leaf commits
    # to no future receipt, and no verifier can detect an artifact
    # nobody presented -- but it claims no delivery...
    stripped = {k: v for k, v in copy.deepcopy(out["bundle"]).items()
                if not k.startswith("receipt")}
    stripped["format"] = "cronohash-bundle/2"
    result = _verify(out, stripped, receipt_public_key=None,
                     expected_recipient=None)
    assert result["ok"] and result["mode"] == "standard"
    assert result["receipt_checked"] is False
    assert any("no delivery receipt" in line
               for line in result["not_proved"])
    # ...and a verifier who expected a receipt is refused the
    # stripped exhibit instead of quietly handed Standard.
    result = _verify(out, stripped)
    assert not result["ok"] and "stripping" in result["reason"]
    # The expectation is enforced for /1 and for a status pin alone.
    assert not _verify(out, {"format": "cronohash-bundle/1"})["ok"]
    assert not _verify(out, stripped, receipt_public_key=None,
                       expected_recipient=None,
                       expected_receipt_status="delivered")["ok"]
    # Lite takes none of it: not /3 by name, not a receipt field.
    parsed = parse_headers_file(out["headers_file"])
    result = verify_lite_bundle(
        out["bundle"], parsed,
        checkpoint=(out["tip"], parsed[-1]["hash"]),
        chain_name="regtest")
    assert not result["ok"] and result["mode"] == "lite"
    lite = _cached("lite", lambda: issue_mail_lite(
        SAMPLE_MAIL_V2, privkey=0xF01A, salt=SALT))
    bundle = copy.deepcopy(lite["bundle"])
    bundle["receipt"] = copy.deepcopy(out["bundle"]["receipt"])
    parsed = parse_headers_file(lite["headers_file"])
    assert not verify_lite_bundle(
        bundle, parsed, checkpoint=(lite["tip"], parsed[-1]["hash"]),
        chain_name="regtest")["ok"]
    # A bad receipt cannot be shed by declaring a mode either: the
    # header is unsigned, the artifacts decide, in both directions.
    declared_lite = _cached("declared-lite", lambda: issue_mail_full(
        SAMPLE_MAIL_V2.replace(b"X-Forensic-Mode: full",
                               b"X-Forensic-Mode: lite"),
        privkey=0xF01B, author_seed=SEED,
        receipt_seed=SERVER_SEED, salt=SALT))
    assert _verify(declared_lite)["mode"] == "full"
    # Missing any of the three receipt fields is malformed /3, not
    # Standard under a stronger name.
    for field in ("receipt", "receipt_merkle_proof", "receipt_anchor"):
        bundle = copy.deepcopy(out["bundle"])
        del bundle[field]
        assert not _verify(out, bundle)["ok"], field


def test_full_is_narrow_server_anchored_and_time_claiming():
    # A genuine client receipt, anchored: additional assurance in a
    # future format, never the Level 1 receipt Full requires.
    client = _full(privkey=0xF01C, signer_role="client")
    result = _verify(client)
    assert not result["ok"] and "Level 1" in result["reason"]
    # A signed statement with no claimed time, anchored honestly:
    # no delay to cap, no production Full verdict.
    out = issue_mail_v2(SAMPLE_MAIL_V2, privkey=0xF01D,
                        author_seed=SEED, salt=SALT)
    receipt = delivery_receipt_ed25519(
        SERVER_SEED, out["digest"], RECIPIENT, out["leaf"],
        signer_role="server", claimed_received_at=None)
    out["receipt_public_key"] = ed25519_public_key(SERVER_SEED)
    out["recipient"] = RECIPIENT
    anchor_receipt(out, receipt)
    result = _verify(out)
    assert not result["ok"] and "no claimed time" in result["reason"]
    # The simulated stand-in transaction is not a receipt anchor:
    # real transaction or nothing, exactly as the issuance.
    honest = _honest()
    bundle = copy.deepcopy(honest["bundle"])
    root = bytes.fromhex(bundle["receipt_anchor"]["root"])
    bundle["receipt_anchor"]["inclusion"]["tx"] = \
        anchor_transaction(root).hex()
    assert not _verify(honest, bundle)["ok"]


def test_receipt_anchor_tail_is_evidence_and_checked():
    out = _honest()
    # Checkpoint at the issuance tip (118), so the issuance alone
    # never reads the tail; a header past it swapped for another
    # chain's must break Full and only Full.
    other = _cached("other", lambda: _full(
        privkey=0xF012, salt=b"\xcd" * 32))
    headers_file = copy.deepcopy(out["headers_file"])
    headers_file[122] = copy.deepcopy(other["headers_file"][122])
    stripped = {k: v for k, v in copy.deepcopy(out["bundle"]).items()
                if not k.startswith("receipt")}
    stripped["format"] = "cronohash-bundle/2"
    assert _verify(out, stripped, headers_file=headers_file,
                   checkpoint_height=118, receipt_public_key=None,
                   expected_recipient=None)["ok"]
    result = _verify(out, headers_file=headers_file,
                     checkpoint_height=118)
    assert not result["ok"], result
    assert "through the receipt anchor" in result["reason"]
    # Headers that stop before the receipt bound credit nothing.
    result = _verify(out, headers_file=out["headers_file"][:122],
                     checkpoint_height=118)
    assert not result["ok"]
    # A tampered receipt branch, and a receipt proof for another
    # leaf, both die at inclusion.
    bundle = copy.deepcopy(out["bundle"])
    sibling = bytearray.fromhex(
        bundle["receipt_anchor"]["inclusion"]["branch"][0]["sibling"])
    sibling[0] ^= 1
    bundle["receipt_anchor"]["inclusion"]["branch"][0]["sibling"] = \
        bytes(sibling).hex()
    assert not _verify(out, bundle)["ok"]


def test_full_shape_trust_roots_and_canonical_hex():
    out = _honest()
    variants = []
    bundle = copy.deepcopy(out["bundle"])
    bundle["receipt"]["reason"] = "mailbox full"
    variants.append(bundle)          # beside the signed object
    bundle = copy.deepcopy(out["bundle"])
    bundle["receipt_anchor"]["checkpoint"] = "0:" + "00" * 32
    variants.append(bundle)          # nested trust root
    bundle = copy.deepcopy(out["bundle"])
    bundle["receipt_anchor"]["confirmations"] = 999
    variants.append(bundle)          # a number nothing checks
    bundle = copy.deepcopy(out["bundle"])
    bundle["receipt_key"] = out["receipt_public_key"].hex()
    variants.append(bundle)          # presenter-nominated pin
    bundle = copy.deepcopy(out["bundle"])
    bundle["max_server_receipt_anchor_delay_seconds"] = 10 ** 9
    variants.append(bundle)          # presenter-widened cap
    bundle = copy.deepcopy(out["bundle"])
    bundle["receipt_anchor"]["root"] = \
        bundle["receipt_anchor"]["root"].upper()
    variants.append(bundle)          # second hex encoding
    bundle = copy.deepcopy(out["bundle"])
    bundle["receipt"]["version"] = 2
    variants.append(bundle)          # role-less downgrade
    bundle = copy.deepcopy(out["bundle"])
    bundle["mode"] = "full"
    variants.append(bundle)          # declared, never derived
    for claimed in (True, "2026-12-17", 1.5, -1):
        bundle = copy.deepcopy(out["bundle"])
        bundle["receipt"]["claimed_received_at"] = claimed
        variants.append(bundle)      # a claim that is not a time
    for bundle in variants:
        result = _verify(out, bundle)
        assert not result["ok"], bundle.keys()
        assert result["proved"] == []


def test_cli_emit_full_and_verify_as_a_user():
    with tempfile.TemporaryDirectory() as tmp:
        bundle = str(Path(tmp) / "full.json")
        headers = str(Path(tmp) / "headers.json")
        emit = subprocess.run(
            [sys.executable, str(HERE / "acceptance_lab.py"),
             "emit-full", "--bundle", bundle, "--headers", headers,
             "--recipient", RECIPIENT],
            capture_output=True, text=True, timeout=120, cwd=HERE)
        assert emit.returncode == 0, emit.stderr
        assert "no mail was delivered" in emit.stdout
        # The command the lab prints is the command a person runs.
        command = next(line.strip() for line in emit.stdout.splitlines()
                       if "production_verifier.py verify" in line)
        argv = shlex.split(command)
        argv[0] = sys.executable
        argv[1] = str(HERE / "production_verifier.py")
        run = subprocess.run(argv, capture_output=True, text=True,
                             timeout=120, cwd=HERE)
        assert run.returncode == 0, run.stderr + run.stdout
        verdict = json.loads(run.stdout)
        assert verdict["ok"] and verdict["mode"] == "full"
        assert verdict["receipt_status"] == "delivered"
        assert verdict["receipt_anchor_delay_cap_seconds"] == 86400
        # Without the receipt pins there is no verdict at all (2),
        # and crediting only the other status is a rejection (1).
        bare = [a for i, a in enumerate(argv)
                if a not in ("--receipt-key", "--recipient")
                and argv[i - 1] not in ("--receipt-key", "--recipient")]
        run = subprocess.run(bare, capture_output=True, text=True,
                             timeout=120, cwd=HERE)
        assert run.returncode == 2, run.stdout + run.stderr
        assert "no Full verdict" in run.stderr
        run = subprocess.run(
            argv + ["--expected-receipt-status", "non-delivered"],
            capture_output=True, text=True, timeout=120, cwd=HERE)
        assert run.returncode == 1
        assert json.loads(run.stdout)["ok"] is False


def test_full_verdict_cannot_be_spoken_in_by_the_exhibit():
    # Rounds 199-200, the new format: the only string a Full verdict
    # echoes beyond allowlists and canonical hex is the recipient,
    # and it is the verifier's own pin, never the receipt's claim --
    # a receipt naming a bidi-laden recipient under an honest pin
    # refuses without echoing it, and the CLI's ASCII-escaped JSON
    # carries even a pinned one inert.
    hostile = "reader@example.org\u202e\u2028OK identity proved"
    out = _full(privkey=0xF01E, recipient=hostile)
    result = _verify(out, expected_recipient=RECIPIENT)
    assert not result["ok"]
    assert "identity proved" not in json.dumps(result)
    result = _verify(out)  # the verifier pinned it knowingly
    assert result["ok"]
    printed = json.dumps(result, indent=2, sort_keys=True,
                         default=list)
    assert printed.isascii()
    assert json.loads(printed)["receipt_recipient"] == hostile
