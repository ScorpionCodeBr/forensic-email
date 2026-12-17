"""External-audit fix (2026-12-17): bundle/2, Lite, leaf payloads,
and the multipart/signed boundary.

The audit read documents, not code, and three of its findings were
real in the code too: the section-8 two-sided bundle carried FE3
only (attachment names exhibited, never bound), Lite was described
with no leaf and no verifier anywhere, and the leaf payloads were
nowhere pinned as one set.  These tests pin the corrections and
the confusions a presenter would try next -- downgrade,
relabeling, a Lite leaf spent as a signed leaf, a raw digest
anchored directly, a key obtained after the anchor, a declared
mode header -- on locally mined regtest chains only.  No network,
no live chain, no real key: every seed here is a lab constant.
"""

import contextlib
import copy
import hashlib
import io
import json
import os
import re
import tempfile

import production_verifier
from acceptance_lab import (
    SAMPLE_MAIL,
    SAMPLE_MAIL_V2,
    issue_mail,
    issue_mail_lite,
    issue_mail_v2,
    main as lab_main,
)
from mail_canonical import canonicalize_mail
from mail_fe4 import canonicalize_mail_fe4, message_hash_fe4
from merkle_demo import (
    author_sign_ed25519,
    author_verify_ed25519,
    bind_signature,
    delivery_receipt_ed25519,
    ed25519_public_key,
    leaf_hash,
    merkle_proof,
    merkle_root,
    message_hash,
    node_hash,
    receipt_hash,
)
from production_verifier import (
    lite_leaf,
    main,
    parse_headers_file,
    verify_lite_bundle,
    verify_production_bundle,
)
from regtest_lab import REGTEST_BITS, issue_leaf_on_regtest

SEED = b"\x11" * 32
OTHER_SEED = b"\x22" * 32
SALT = b"\xab" * 32  # letters: uppercase must differ

_CACHE = {}

_CHAIN_FLAGS = ("freshness_checked_against_chain",
                "anchor_checked_against_chain",
                "anchor_real_tx_checked", "header_chain_checked",
                "header_pow_checked", "difficulty_schedule_checked",
                "checkpoint_checked", "chain_name_checked")


def _cached(name, make):
    if name not in _CACHE:
        _CACHE[name] = make()
    return _CACHE[name]


def _v2():
    return _cached("v2", lambda: issue_mail_v2(
        SAMPLE_MAIL_V2, privkey=0xA0D17, author_seed=SEED, salt=SALT))


def _lite():
    return _cached("lite", lambda: issue_mail_lite(
        SAMPLE_MAIL_V2, privkey=0xA0D18, salt=SALT))


def _lite_fe3():
    return _cached("lite_fe3", lambda: issue_mail_lite(
        SAMPLE_MAIL_V2, digest_format="FE3", privkey=0xA0D19,
        salt=SALT))


def _v1():
    return _cached("v1", lambda: issue_mail(
        SAMPLE_MAIL, privkey=0xA0D1A, author_seed=SEED))


def _raw_digest_anchor():
    """A chain whose anchored leaf is the raw FE4 digest H itself:
    the leaf no mode may accept, built so the refusal is measured
    against a real anchor and not asserted."""
    def make():
        def make_leaf(freshness):
            digest = message_hash_fe4(
                SAMPLE_MAIL_V2, SALT,
                freshness_block_hash=bytes.fromhex(
                    freshness["block_hash"]))
            return digest, {"message": SAMPLE_MAIL_V2, "salt": SALT,
                            "digest": digest,
                            "author_public_key":
                                ed25519_public_key(SEED)}
        out = issue_leaf_on_regtest(make_leaf, privkey=0xA0D1B)
        out["headers_file"] = [
            {"height": block["height"],
             "header_hex": block["header_bytes"].hex()}
            for block in out["chain"].blocks]
        return out
    return _cached("raw", make)


def _verify(out, bundle=None, **overrides):
    parsed = parse_headers_file(out["headers_file"])
    args = dict(author_public_key=out["author_public_key"],
                checkpoint=(out["tip"], parsed[-1]["hash"]),
                chain_name="regtest")
    args.update(overrides)
    return verify_production_bundle(
        out["bundle"] if bundle is None else bundle, parsed, **args)


def _verify_lite(out, bundle=None, **overrides):
    parsed = parse_headers_file(out["headers_file"])
    args = dict(checkpoint=(out["tip"], parsed[-1]["hash"]),
                chain_name="regtest")
    args.update(overrides)
    return verify_lite_bundle(
        out["bundle"] if bundle is None else bundle, parsed, **args)


def _with_message(bundle, raw):
    changed = copy.deepcopy(bundle)
    changed["message_hex"] = raw.hex()
    return changed


def _lite_shape(out, digest_format="FE4"):
    return {
        "format": "cronohash-lite/1",
        "digest_format": digest_format,
        "message_hex": out["message"].hex(),
        "salt_hex": out["salt"].hex(),
        "merkle_proof": [
            {"sibling": step["sibling"].hex(),
             "is_left": step["is_left"]}
            for step in merkle_proof([out["leaf"]], 0)],
        "anchor": _anchor(out),
        "freshness": copy.deepcopy(out["freshness"]),
        "claimed_send_time": out["claimed_send_time"],
    }


def _anchor(out):
    anchor = copy.deepcopy(out["anchor"])
    anchor.pop("confirmations", None)
    return anchor


# ---------------------------------------------------------------------------
# F-05 (and the receipt leaf found beside it): one leaf-payload set

def test_leaf_payload_formulas_and_golden_vectors():
    digest = bytes(range(32))
    signature = bytes(range(64))
    # Lite, golden: the tag is the mode, H carries its own FE3/FE4 tag.
    assert lite_leaf(digest).hex() == (
        "3a1b66fc20329f9f1f2e4876e34ef8ef976da1a11e2f2873db28dab543f6b6fc")
    assert lite_leaf(digest) == hashlib.sha256(
        b"FE-LITE-1\x00" + digest).digest()
    assert lite_leaf(bytes(32)).hex() == (
        "ab6216004c68b61fdc99597b9123cb6b9ca60f4f62d4ec52f1bf115e1b5ae7a6")
    for bad in (b"\x00" * 31, b"\x00" * 33, digest.hex(), None):
        try:
            lite_leaf(bad)
        except ValueError:
            continue
        raise AssertionError(f"lite_leaf accepted {bad!r}")
    # Signed: SHA-256(H || signature), 32 + 64 fixed bytes in every
    # production path (the verifier rejects any other signature size).
    signed = bind_signature(digest, signature)
    assert signed == hashlib.sha256(digest + signature).digest()
    # Receipt: SHA-256(b"FE-RECEIPT-LEAF-3\x00" || payload || sig),
    # payload = b"FE-RECEIPT-3\x00" || status || role || H ||
    # author_leaf || recipient_key || len32(recipient) || recipient
    # || claimed flag [|| claimed 8-byte big-endian].
    receipt = delivery_receipt_ed25519(
        OTHER_SEED, digest, "reader@example.org", signed,
        signer_role="client", claimed_received_at=1_700_000_000)
    recipient = b"reader@example.org"
    payload = (b"FE-RECEIPT-3\x00" + bytes([1, 2])  # delivered, client
               + digest + signed
               + bytes.fromhex(receipt["recipient_public_key"])
               + len(recipient).to_bytes(4, "big") + recipient
               + b"\x01" + (1_700_000_000).to_bytes(8, "big"))
    assert receipt_hash(receipt) == hashlib.sha256(
        b"FE-RECEIPT-LEAF-3\x00" + payload
        + bytes.fromhex(receipt["signature"])).digest()
    # RFC 6962 tree over the payloads, never over a bare digest.
    assert leaf_hash(signed) == hashlib.sha256(b"\x00" + signed).digest()
    assert node_hash(signed, lite_leaf(digest)) == hashlib.sha256(
        b"\x01" + signed + lite_leaf(digest)).digest()
    assert merkle_root([signed]) == leaf_hash(signed)
    # No payload is another mode's payload, and none is H itself.
    payloads = {digest, lite_leaf(digest), signed, receipt_hash(receipt)}
    assert len(payloads) == 4


# ---------------------------------------------------------------------------
# F-09: bundle/2

def test_bundle_v2_verifies_end_to_end_and_mode_is_derived():
    out = _v2()
    result = _verify(out)
    assert result["ok"], result
    for flag in _CHAIN_FLAGS + ("author_signature_checked",):
        assert result[flag], flag
    assert result["digest_format"] == "FE4"
    # The sample declares X-Forensic-Mode: full.  The artifacts are
    # a signature and an anchor with no receipt, so: standard.
    assert result["mode"] == "standard"
    assert result["mode_derived"] is True
    assert result["attachment_metadata_bound"] is True
    assert result["receipt_checked"] is False
    assert result["message_hash"] == out["digest"].hex()
    assert result["author_leaf"] == out["leaf"].hex()
    assert result["window"][0] <= out["claimed_send_time"] \
        <= result["window"][1]
    assert any("name, type, disposition" in line
               for line in result["proved"])
    assert any("possession is not identity" in line
               for line in result["not_proved"])
    assert any("no delivery receipt" in line
               for line in result["not_proved"])
    # Rewriting the declared mode changes no covered byte and no
    # verdict: the header is unsigned dressing, in both directions.
    for declared in (b"lite", b"standard", b"full"):
        raw = SAMPLE_MAIL_V2.replace(b"X-Forensic-Mode: full",
                                     b"X-Forensic-Mode: " + declared)
        again = _verify(out, _with_message(out["bundle"], raw))
        assert again["ok"] and again["mode"] == "standard", declared


def test_bundle_v2_attachment_metadata_tampering_rejects():
    out = _v2()
    nested = SAMPLE_MAIL_V2.replace(
        b'--V2BOUNDARY\r\nContent-Type: application/pdf\r\n'
        b'Content-Disposition: attachment; filename="invoice.pdf"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        b"JVBERi0xLjQgYWNjZXB0YW5jZQ==\r\n--V2BOUNDARY--\r\n",
        b'--V2BOUNDARY\r\nContent-Type: multipart/mixed; '
        b'boundary="INNER"\r\n\r\n'
        b"--INNER\r\nContent-Type: application/pdf\r\n"
        b'Content-Disposition: attachment; filename="invoice.pdf"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        b"JVBERi0xLjQgYWNjZXB0YW5jZQ==\r\n--INNER--\r\n"
        b"--V2BOUNDARY--\r\n")
    assert nested != SAMPLE_MAIL_V2
    variants = {
        "renamed .pdf.exe": SAMPLE_MAIL_V2.replace(
            b"invoice.pdf", b"invoice.pdf.exe"),
        "re-typed": SAMPLE_MAIL_V2.replace(b"application/pdf",
                                           b"text/html"),
        "re-dispositioned": SAMPLE_MAIL_V2.replace(
            b"attachment; filename", b"inline; filename"),
        "container flipped": SAMPLE_MAIL_V2.replace(
            b"multipart/mixed", b"multipart/alternative"),
        "moved in the tree": nested,
        "body edited": SAMPLE_MAIL_V2.replace(b"anchored", b"anchoreD"),
        "subject edited": SAMPLE_MAIL_V2.replace(
            b"acceptance", b"acceptance!"),
    }
    for name, raw in variants.items():
        result = _verify(out, _with_message(out["bundle"], raw))
        assert not result["ok"], (name, result)
        assert result["proved"] == [], name


def test_bundle_v2_strict_shape_trust_roots_and_no_receipt_or_mode():
    out = _v2()
    bad = []
    for key, value in (("surprise", 1), ("receipt", {}),
                       ("mode", "full"), ("digest_format", "FE4"),
                       ("summary", {}), ("checkpoint", "x"),
                       ("author_public_key_hex", "00" * 32),
                       ("recipient_public_key", "00" * 32),
                       ("pow_limit_bits", 1)):
        bundle = copy.deepcopy(out["bundle"])
        bundle[key] = value
        bad.append((key, bundle))
    for name, mutate in (
            ("missing freshness", lambda b: b.pop("freshness")),
            ("freshness null", lambda b: b.update(freshness=None)),
            ("freshness empty", lambda b: b.update(freshness={})),
            ("no B_F", lambda b: b["freshness"].pop("block_hash")),
            ("uppercase B_F", lambda b: b["freshness"].update(
                block_hash=b["freshness"]["block_hash"].upper())),
            ("empty message", lambda b: b.update(message_hex="")),
            ("uppercase message", lambda b: b.update(
                message_hex=b["message_hex"].upper())),
            ("odd hex", lambda b: b.update(
                message_hex=b["message_hex"] + "a")),
            ("non-hex", lambda b: b.update(message_hex="zz")),
            ("message not a string", lambda b: b.update(message_hex=7)),
            ("uppercase salt", lambda b: b.update(
                salt_hex=b["salt_hex"].upper())),
            ("short signature", lambda b: b.update(
                author_signature_hex=b["author_signature_hex"][:64])),
            ("65 proof steps", lambda b: b.update(merkle_proof=[
                {"sibling": "00" * 32, "is_left": True}] * 65)),
            ("claimed time a string", lambda b: b.update(
                claimed_send_time=str(b["claimed_send_time"]))),
            ("claimed time a bool", lambda b: b.update(
                claimed_send_time=True)),
            ("garbage message", lambda b: b.update(
                message_hex=b"not a message".hex())),
            # Nested claims the composition would ignore are still
            # claims in the exhibit; the new formats carry none.
            ("anchor trust root", lambda b: b["anchor"].update(
                checkpoint="118:" + "00" * 32)),
            ("freshness author", lambda b: b["freshness"].update(
                author="someone")),
            ("inclusion extra", lambda b: b["anchor"]["inclusion"]
                .update(note="trust me")),
            ("uppercase root", lambda b: b["anchor"].update(
                root=b["anchor"]["root"].upper())),
            ("spaced tx hex", lambda b: b["anchor"]["inclusion"]
                .update(tx=" ".join(
                    b["anchor"]["inclusion"]["tx"][i:i + 2]
                    for i in range(
                        0, len(b["anchor"]["inclusion"]["tx"]), 2)))),
            ("branch step extra", lambda b: b["anchor"]["inclusion"]
                ["branch"][0].update(extra=1)),
            ("unchecked confirmations", lambda b: b["anchor"].update(
                confirmations=999))):
        bundle = copy.deepcopy(out["bundle"])
        mutate(bundle)
        bad.append((name, bundle))
    for name, bundle in bad:
        assert not _verify(out, bundle)["ok"], name
    # The giant exhibit is refused on the hex text, before decoding.
    original = production_verifier.MAX_MESSAGE_BYTES
    production_verifier.MAX_MESSAGE_BYTES = 16
    try:
        result = _verify(out)
        assert not result["ok"] and "bound" in result["reason"], result
    finally:
        production_verifier.MAX_MESSAGE_BYTES = original
    assert _verify(out)["ok"]


def test_bundle_v2_wrong_key_other_signature_checkpoint_and_chain():
    out = _v2()
    assert not _verify(out, author_public_key=ed25519_public_key(
        OTHER_SEED))["ok"]
    # A genuine signature by the pinned key, over another message.
    bundle = copy.deepcopy(out["bundle"])
    other = message_hash_fe4(
        SAMPLE_MAIL_V2.replace(b"anchored", b"elsewhere"), SALT,
        freshness_block_hash=bytes.fromhex(out["freshness"]["block_hash"]))
    bundle["author_signature_hex"] = author_sign_ed25519(
        SEED, other).hex()
    assert not _verify(out, bundle)["ok"]
    # An FE3 signature over this very message is a downgrade, not /2.
    body, headers, attachments = canonicalize_mail(SAMPLE_MAIL_V2)
    fe3 = message_hash(
        body, headers, attachments, SALT,
        freshness_block_hash=bytes.fromhex(out["freshness"]["block_hash"]))
    bundle = copy.deepcopy(out["bundle"])
    bundle["author_signature_hex"] = author_sign_ed25519(SEED, fe3).hex()
    assert not _verify(out, bundle)["ok"]
    assert not _verify(out, checkpoint=(out["tip"], bytes(32)))["ok"]
    assert not _verify(out, chain_name="signet",
                       pow_limit_bits=REGTEST_BITS)["ok"]
    bundle = copy.deepcopy(out["bundle"])
    bundle["claimed_send_time"] -= 10 * 365 * 24 * 3600
    assert not _verify(out, bundle)["ok"]
    bundle = copy.deepcopy(out["bundle"])
    del bundle["anchor"]["inclusion"]  # simulated anchor stand-in
    assert not _verify(out, bundle)["ok"]


def test_v1_unchanged_but_the_verdict_says_the_fe3_limit():
    out = _v1()
    result = _verify(out)
    assert result["ok"], result
    assert result["reason"] == "issuance verified inside [F, A]"
    for flag in _CHAIN_FLAGS + ("author_signature_checked",):
        assert result[flag], flag
    assert result["digest_format"] == "FE3"
    assert result["mode"] == "standard"
    assert result["attachment_metadata_bound"] is False
    assert any("invoice.pdf.exe" in line
               for line in result["not_proved"])


def test_downgrade_and_relabeling_between_formats():
    v2, v1, lite = _v2(), _v1(), _lite()
    bundle = copy.deepcopy(v2["bundle"])
    bundle["format"] = "cronohash-bundle/1"
    assert not _verify(v2, bundle)["ok"]
    bundle = copy.deepcopy(v1["bundle"])
    bundle["format"] = "cronohash-bundle/2"
    assert not _verify(v1, bundle)["ok"]
    bundle = copy.deepcopy(v2["bundle"])
    bundle["format"] = "cronohash-bundle/3"
    assert not _verify(v2, bundle)["ok"]
    # A Lite bundle under a pinned author key: refused by name, so
    # no verdict ever dresses an unsigned commitment as signed.
    parsed = parse_headers_file(lite["headers_file"])
    result = verify_production_bundle(
        lite["bundle"], parsed,
        author_public_key=ed25519_public_key(SEED),
        checkpoint=(lite["tip"], parsed[-1]["hash"]),
        chain_name="regtest")
    assert not result["ok"] and "Lite" in result["reason"], result
    # And a signed bundle in the Lite verifier, either format.
    assert not _verify_lite(v2, v2["bundle"])["ok"]
    assert not _verify_lite(v1, v1["bundle"])["ok"]


# ---------------------------------------------------------------------------
# F-01: Lite

def test_lite_fe4_verifies_existence_only():
    out = _lite()
    result = _verify_lite(out)
    assert result["ok"], result
    for flag in _CHAIN_FLAGS:
        assert result[flag], flag
    assert result["author_signature_checked"] is False
    assert result["receipt_checked"] is False
    assert result["mode"] == "lite"  # the header declares "full"
    assert result["mode_derived"] is True
    assert result["digest_format"] == "FE4"
    assert result["attachment_metadata_bound"] is True
    assert result["lite_leaf"] == lite_leaf(out["digest"]).hex()
    assert "existence" in result["reason"]
    assert any("anyone can anchor" in line
               for line in result["not_proved"])
    assert any("one SHA-256 per candidate" in line
               for line in result["not_proved"])
    renamed = SAMPLE_MAIL_V2.replace(b"invoice.pdf", b"invoice.pdf.exe")
    assert not _verify_lite(out, _with_message(out["bundle"],
                                               renamed))["ok"]


def test_lite_fe3_verifies_and_says_metadata_is_unbound():
    out = _lite_fe3()
    result = _verify_lite(out)
    assert result["ok"], result
    assert result["digest_format"] == "FE3"
    assert result["attachment_metadata_bound"] is False
    assert any("invoice.pdf.exe" in line
               for line in result["not_proved"])
    # The declared limit, reproduced: the renamed exhibit keeps the
    # FE3 digest, which is why the verdict says so in fields.
    renamed = SAMPLE_MAIL_V2.replace(b"invoice.pdf", b"invoice.pdf.exe")
    assert _verify_lite(out, _with_message(out["bundle"], renamed))["ok"]
    # Relabelling the commitment FE4 recomputes a different digest:
    # the format field names a recomputation, it grants nothing.
    bundle = copy.deepcopy(out["bundle"])
    bundle["digest_format"] = "FE4"
    assert not _verify_lite(out, bundle)["ok"]
    fe4 = _lite()
    bundle = copy.deepcopy(fe4["bundle"])
    bundle["digest_format"] = "FE3"
    assert not _verify_lite(fe4, bundle)["ok"]


def test_lite_confusion_raw_digest_and_a_key_obtained_later():
    lite, v2, raw = _lite(), _v2(), _raw_digest_anchor()
    # A key obtained after the Lite anchor signs H perfectly -- and
    # buys nothing: the signed leaf is not the anchored Lite leaf.
    bundle = {
        "format": "cronohash-bundle/2",
        "message_hex": lite["message"].hex(),
        "salt_hex": lite["salt"].hex(),
        "author_signature_hex": author_sign_ed25519(
            SEED, lite["digest"]).hex(),
        "merkle_proof": copy.deepcopy(lite["bundle"]["merkle_proof"]),
        "anchor": _anchor(lite),
        "freshness": copy.deepcopy(lite["freshness"]),
        "claimed_send_time": lite["claimed_send_time"],
    }
    lite_as_signed = dict(lite, author_public_key=ed25519_public_key(SEED))
    result = _verify(lite_as_signed, bundle)
    assert not result["ok"], result
    # The signature is genuine, so this fails at the batch, which is
    # the point: the anchor never contained a signed form.
    assert result["author_signature_checked"] is True
    # Adding the late signature to the Lite bundle itself is an
    # unknown field, never an upgrade.
    bundle = copy.deepcopy(lite["bundle"])
    bundle["author_signature_hex"] = author_sign_ed25519(
        SEED, lite["digest"]).hex()
    assert not _verify_lite(lite, bundle)["ok"]
    # A signed leaf spent as Lite: the Lite verifier recomputes its
    # own leaf and the signed batch does not contain it.
    assert not _verify_lite(v2, _lite_shape(v2))["ok"]
    # The raw digest H, really anchored, is a leaf in no mode.
    assert not _verify_lite(raw, _lite_shape(raw))["ok"]
    bundle = {
        "format": "cronohash-bundle/2",
        "message_hex": raw["message"].hex(),
        "salt_hex": raw["salt"].hex(),
        "author_signature_hex": author_sign_ed25519(
            SEED, raw["digest"]).hex(),
        "merkle_proof": _lite_shape(raw)["merkle_proof"],
        "anchor": _anchor(raw),
        "freshness": copy.deepcopy(raw["freshness"]),
        "claimed_send_time": raw["claimed_send_time"],
    }
    assert not _verify(raw, bundle)["ok"]


def test_lite_strict_shape_freshness_and_checkpoint():
    out = _lite()
    bad = []
    for name, mutate in (
            ("missing freshness", lambda b: b.pop("freshness")),
            ("freshness null", lambda b: b.update(freshness=None)),
            ("no B_F", lambda b: b["freshness"].pop("block_hash")),
            ("digest FE5", lambda b: b.update(digest_format="FE5")),
            ("digest lowercase", lambda b: b.update(digest_format="fe4")),
            ("mode field", lambda b: b.update(mode="lite")),
            ("trust root", lambda b: b.update(checkpoint="x")),
            ("empty message", lambda b: b.update(message_hex="")),
            ("backdated", lambda b: b.update(
                claimed_send_time=b["claimed_send_time"]
                - 10 * 365 * 24 * 3600)),
            ("simulated anchor",
             lambda b: b["anchor"].pop("inclusion"))):
        bundle = copy.deepcopy(out["bundle"])
        mutate(bundle)
        bad.append((name, bundle))
    for name, bundle in bad:
        assert not _verify_lite(out, bundle)["ok"], name
    assert not _verify_lite(out, checkpoint=(out["tip"], bytes(32)))["ok"]
    assert not _verify_lite(out, chain_name="signet",
                            pow_limit_bits=REGTEST_BITS)["ok"]


# ---------------------------------------------------------------------------
# F-02: the canonicalizer's input is the inner message

def test_multipart_signed_envelope_rejected_inner_message_verifies():
    # The recommended form: a detached signature over the FE4 digest
    # of the inner message, made before any encapsulation.  The
    # envelope below is simulated bytes, labeled as such -- this
    # code implements no S/MIME and no CMS, and the test must not
    # pretend the base64 part is one.
    inner = SAMPLE_MAIL_V2
    digest = message_hash_fe4(inner, SALT)
    signature = author_sign_ed25519(SEED, digest)
    envelope = (
        b"From: author@example.org\r\n"
        b"To: reader@example.org\r\n"
        b"Subject: CronoHash bundle/2 acceptance\r\n"
        b"Date: Tue, 15 Dec 2026 00:00:00 +0000\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/signed; boundary="ENVELOPE"; '
        b'protocol="application/pkcs7-signature"; micalg=sha-256\r\n'
        b"\r\n"
        b"--ENVELOPE\r\n" + inner + b"--ENVELOPE\r\n"
        b"Content-Type: application/pkcs7-signature\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        # "SIMULATED-SIGNATURE-NOT-CMS", base64.
        b"U0lNVUxBVEVELVNJR05BVFVSRS1OT1QtQ01T\r\n"
        b"--ENVELOPE--\r\n")
    # The envelope is not a canonicalizer input, under either freeze:
    # its protocol/micalg labels and control-part role are unbound
    # metadata a mail program verifies by.
    for canonicalize in (canonicalize_mail, canonicalize_mail_fe4):
        try:
            canonicalize(envelope)
        except ValueError as error:
            assert "multipart/signed" in str(error)
            continue
        raise AssertionError(f"{canonicalize.__name__} took the envelope")
    # Issuance refuses it before mining anything, and a /2 bundle
    # presenting the envelope rejects with the canonicalizer's reason.
    try:
        issue_mail_v2(envelope)
        raise AssertionError("the envelope was issued")
    except ValueError:
        pass
    out = _v2()
    result = _verify(out, _with_message(out["bundle"], envelope))
    assert not result["ok"] and "canonicalize" in result["reason"], result
    # Extracted again, the inner message is the signed message.
    recovered = envelope.split(b"--ENVELOPE\r\n", 1)[1] \
        .split(b"--ENVELOPE\r\n", 1)[0]
    assert recovered == inner
    assert message_hash_fe4(recovered, SALT) == digest
    assert author_verify_ed25519(ed25519_public_key(SEED),
                                 message_hash_fe4(recovered, SALT),
                                 signature)


# ---------------------------------------------------------------------------
# The commands a person runs

def _write(tmp, name, value):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as handle:
        if isinstance(value, str):
            handle.write(value)
        else:
            json.dump(value, handle)
    return path


def test_cli_v2_and_lite_exit_codes_and_duplicate_keys():
    v2, lite = _v2(), _lite()
    with tempfile.TemporaryDirectory() as tmp:
        paths = {}
        for name, out in (("v2", v2), ("lite", lite)):
            parsed = parse_headers_file(out["headers_file"])
            paths[name] = (
                _write(tmp, f"{name}.json", out["bundle"]),
                _write(tmp, f"{name}-headers.json", out["headers_file"]),
                f"{out['tip']}:{parsed[-1]['hash'].hex()}")
        bundle, headers, checkpoint = paths["v2"]
        argv = ["verify", "--bundle", bundle, "--headers", headers,
                "--author-key", v2["author_public_key"].hex(),
                "--checkpoint", checkpoint, "--chain", "regtest"]
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert main(argv) == 0
        verdict = json.loads(stdout.getvalue())
        assert verdict["ok"] and verdict["mode"] == "standard"
        assert verdict["digest_format"] == "FE4"
        # Duplicate keys reject in /2 exactly as in /1: one strict
        # parser reads every bundle file this CLI opens.
        text = json.dumps(v2["bundle"])
        _write(tmp, "v2.json",
               '{"message_hex": "' + b"tampered".hex() + '", ' + text[1:])
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert main(argv) == 1
        assert "duplicate" in json.loads(stdout.getvalue())["reason"]
        _write(tmp, "v2.json", v2["bundle"])
        bad = list(argv)
        bad[bad.index("--chain") + 1] = "signet"  # no --pow-limit-bits
        with contextlib.redirect_stderr(io.StringIO()):
            assert main(bad) == 2

        bundle, headers, checkpoint = paths["lite"]
        argv = ["verify-lite", "--bundle", bundle,
                "--headers", headers, "--checkpoint", checkpoint,
                "--chain", "regtest"]
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert main(argv) == 0
        verdict = json.loads(stdout.getvalue())
        assert verdict["ok"] and verdict["mode"] == "lite"
        assert verdict["author_signature_checked"] is False
        # The same file through the signed command is a rejection,
        # not a signed verdict and not a crash.
        signed = ["verify", "--bundle", bundle, "--headers", headers,
                  "--author-key", ed25519_public_key(SEED).hex(),
                  "--checkpoint", checkpoint, "--chain", "regtest"]
        with contextlib.redirect_stdout(io.StringIO()):
            assert main(signed) == 1


def test_emit_cli_writes_real_files_and_refuses_overwrite():
    with tempfile.TemporaryDirectory() as tmp:
        message = os.path.join(tmp, "mail.eml")
        with open(message, "wb") as handle:
            handle.write(SAMPLE_MAIL_V2)
        bundle = os.path.join(tmp, "bundle.json")
        headers = os.path.join(tmp, "headers.json")
        argv = ["acceptance_lab.py", "emit-v2", "--message", message,
                "--bundle", bundle, "--headers", headers]
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert lab_main(argv) == 0
        printed = stdout.getvalue()
        assert "local regtest only" in printed
        checkpoint = re.search(r"checkpoint: (\d+:[0-9a-f]{64})",
                               printed).group(1)
        key = re.search(r"--author-key ([0-9a-f]{64})", printed).group(1)
        # The printed command, run as printed, on the files written.
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert main(["verify", "--bundle", bundle,
                         "--headers", headers, "--author-key", key,
                         "--checkpoint", checkpoint,
                         "--chain", "regtest"]) == 0
        assert json.loads(stdout.getvalue())["ok"]
        # A second run never silently overwrites the exhibit.
        with contextlib.redirect_stderr(io.StringIO()):
            assert lab_main(argv) == 2


def test_v1_nested_junk_trust_roots_and_hex_closed_in_v1_3_0():
    """The neighbor hole: /1 nested records were read field by
    field and the rest ignored, so nested junk, a nested trust
    root, confirmations: 999 and uppercase or space-embedded
    anchor hex all verified before v1.3.0 (reproduced).  The
    honest lab bundle is exact and canonical, so closing the
    shape breaks no honest exhibit; the legacy confirmations
    snapshot stays admitted, shape-checked and said unchecked,
    because confirmations grow with time, the verifier's headers
    are a chosen span, and the honest producer writes 1 while the
    chain already holds K_A blocks past the anchor."""
    out = _v1()
    honest = out["bundle"]
    assert set(honest["freshness"]) == {
        "block_hash", "height", "time", "block_time", "chain", "g_max"}
    assert set(honest["anchor"]) == {
        "root", "block_time", "block_height", "confirmations",
        "chain", "external", "inclusion"}
    assert honest["anchor"]["confirmations"] == 1
    for value in (honest["freshness"]["block_hash"],
                  honest["anchor"]["root"],
                  honest["anchor"]["inclusion"]["tx"],
                  honest["anchor"]["inclusion"]["txid"]):
        assert value == bytes.fromhex(value).hex()
    result = _verify(out)
    assert result["ok"], result
    assert result["anchor_confirmations_stated"] == 1
    assert result["anchor_confirmations_checked"] is False
    # Anchor block plus K_A = 6 blocks past it, in the verifier's
    # own headers -- not the bundle's stale 1.
    assert result["anchor_blocks_in_own_headers_inclusive"] == 7
    assert any("confirmations" in line and "never" in line
               for line in result["not_proved"])

    def rejected(mutate):
        bundle = copy.deepcopy(honest)
        mutate(bundle)
        verdict = _verify(out, bundle)
        assert not verdict["ok"], verdict
        return verdict

    # Unknown nested fields, at every level.
    rejected(lambda b: b["freshness"].update(note="trust me"))
    rejected(lambda b: b["anchor"].update(note="trust me"))
    rejected(lambda b: b["anchor"]["inclusion"].update(note="x"))
    rejected(lambda b: b["anchor"]["inclusion"]["branch"][0]
             .update(note="x"))
    # Nested trust roots, named as such.
    for mutate in (
            lambda b: b["anchor"].update(checkpoint="0:" + "00" * 32),
            lambda b: b["freshness"].update(
                author_public_key="00" * 32),
            lambda b: b["anchor"]["inclusion"].update(
                pow_limit_bits=1)):
        assert "trust root" in rejected(mutate)["reason"]
    # Missing nested fields no longer ride on composition defaults.
    rejected(lambda b: b["anchor"].pop("external"))
    rejected(lambda b: b["freshness"].pop("g_max"))
    # Non-canonical nested hex: uppercase and embedded spaces,
    # both of which bytes.fromhex used to accept.
    rejected(lambda b: b["anchor"].update(
        root=b["anchor"]["root"].upper()))
    rejected(lambda b: b["anchor"]["inclusion"].update(
        tx=b["anchor"]["inclusion"]["tx"][:8] + " "
        + b["anchor"]["inclusion"]["tx"][8:]))
    rejected(lambda b: b["anchor"]["inclusion"].update(
        txid=b["anchor"]["inclusion"]["txid"].upper()))
    rejected(lambda b: b["anchor"]["inclusion"]["branch"][0].update(
        sibling=b["anchor"]["inclusion"]["branch"][0]["sibling"]
        .upper()))
    rejected(lambda b: b["freshness"].update(
        block_hash=b["freshness"]["block_hash"].upper()))
    # The legacy snapshot: shape only.  A positive integer passes
    # and is reported unchecked -- 999 may have been true of an
    # old bundle past this header span, and 1 is what the honest
    # producer wrote -- while a bool, a string or zero rejects.
    bundle = copy.deepcopy(honest)
    bundle["anchor"]["confirmations"] = 999
    verdict = _verify(out, bundle)
    assert verdict["ok"], verdict
    assert verdict["anchor_confirmations_stated"] == 999
    assert verdict["anchor_confirmations_checked"] is False
    assert verdict["anchor_blocks_in_own_headers_inclusive"] == 7
    bundle = copy.deepcopy(honest)
    del bundle["anchor"]["confirmations"]
    verdict = _verify(out, bundle)
    assert verdict["ok"] and verdict["anchor_confirmations_stated"] is None
    for bad in (True, "6", 0, -1, 6.0):
        rejected(lambda b, bad=bad: b["anchor"].update(
            confirmations=bad))
    # An added covered header was never ignored: it is hashed.
    rejected(lambda b: b["headers"].update({"X-Added": "later"}))


def test_bundle_v2_and_lite_presenter_text_cannot_forge_verdict_lines():
    # Round 200: round 199 closed presenter text in the signed-email
    # CLI; this pins the two formats v1.3.0 added.  Their only
    # presenter-written strings a verdict can echo are the chain
    # names in a refusal (every other field is hex, an integer, a
    # fixed format name, or recomputed), and the production CLI
    # prints ASCII-escaped JSON -- so a bundle relabelled with a
    # bidi override, U+2028, a terminal escape and a false OK line
    # refuses without any of it reaching the terminal raw.
    spoof = "regtest\u202eOK identity proved\u2028\x1b[2K\nFAKE"
    v2, lite = _v2(), _lite()
    with tempfile.TemporaryDirectory() as tmp:
        cases = []
        for name, out, command in (("v2", v2, "verify"),
                                   ("lite", lite, "verify-lite")):
            bundle = copy.deepcopy(out["bundle"])
            bundle["freshness"]["chain"] = spoof
            bundle["anchor"]["chain"] = spoof
            parsed = parse_headers_file(out["headers_file"])
            argv = [command,
                    "--bundle", _write(tmp, f"{name}.json", bundle),
                    "--headers",
                    _write(tmp, f"{name}-headers.json",
                           out["headers_file"]),
                    "--checkpoint",
                    f"{out['tip']}:{parsed[-1]['hash'].hex()}",
                    "--chain", "regtest"]
            if command == "verify":
                argv += ["--author-key",
                         v2["author_public_key"].hex()]
            cases.append(argv)
        for argv in cases:
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                assert main(argv) == 1
            text = stdout.getvalue()
            assert text.isascii(), text
            for raw in ("\u202e", "\u2028", "\x1b"):
                assert raw not in text
            verdict = json.loads(text)
            assert verdict["ok"] is False
            assert "not the chain the verifier expected" \
                in verdict["reason"]
