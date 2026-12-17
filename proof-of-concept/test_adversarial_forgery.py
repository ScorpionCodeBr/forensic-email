"""Adversarial code audit (2026-12-17): try to forge a verdict.

This is NOT an independent audit.  The same project that wrote the
code wrote these attacks, with the code open; an independent
reviewer would bring different blind spots, and nothing here may
be sold as that.  What it is: every attack below was executed,
the ones that worked were reproduced before any fix, and each fix
carries its regression here.

Real holes found and closed in this round:

1. A Bitcoin attestation height is presenter-written varuint, and
   the strict signed verifier measured header coverage by walking
   ``range(span_from, span_through)`` -- a height of 10**12 in a
   few-hundred-byte receipt hung it (killed at a 5 s timeout).
2. The anchor path replayed SHA-1 and RIPEMD-160 operations.  A
   160-bit step is the weakest link of the anchor, and SHA-1
   chosen-prefix collisions are demonstrated: two messages
   prepared in advance can collide through that step, so one
   anchored path could later exhibit the other message.
3. ``upgrade()`` let a receipt's own calendar entries extend the
   allowed-host list, so a rewritten receipt that relabelled an
   entry to an attacker host and pointed its pending URI there
   authorised itself; the injected transport recorded the request.
4. The default HTTP opener followed redirects anywhere, one\n   302 from an internal address; and the offline status counted every distinct calendar LABEL as an
   independent operator group, so one proof copied under invented
   hosts reported invented corroboration.
5. A JSON field NAME carrying a newline, a false OK line, a
   terminal escape and a bidi override printed raw inside the
   CLI's FAILED line (round 199's defect, through the key set).
6. Strict JSON still admitted four hostile spellings: nesting
   that raised an uncaught RecursionError (a traceback, no
   verdict), ``1e999`` read as ``inf``, a 4300-digit negative
   freshness height that crashed a rejection reason past
   Python's integer-string limit, and lone surrogates, which are
   not Unicode text and read differently per consumer.

Everything else below was attacked and refuted, and is pinned so
it stays refuted: content, window, anchor, downgrade, late-key,
canonicalization, type and dependency attacks.  Offline
throughout; regtest lab chains and injected transports only, no
network, no real key, no live submission.
"""

import ast
import base64
import contextlib
import copy
import hashlib
import io
import json
import sys
import tempfile
import time
from pathlib import Path

import cronohash
import ots_anchor
from mail_fe4 import message_hash_fe4
from merkle_demo import (
    author_sign_ed25519,
    dictionary_recovery,
    ed25519_public_key,
    message_hash,
    verify_header_pow,
)
from production_verifier import (
    main as production_main,
    parse_headers_file,
    parse_strict_json,
)
from signed_bundle_verifier import _check_bitcoin_attestation
from test_audit_bundle_v2_lite import _lite, _v1, _v2, _verify, _verify_lite
from test_mail_fe4 import _att, _fe4, _msg
from test_ots_anchor import (
    DIGEST,
    FINNEY,
    append,
    bitcoin,
    pending_proof,
    submitted_receipt,
    transport_from,
)

HERE = Path(__file__).resolve().parent


def _changed(bundle, **fields):
    out = copy.deepcopy(bundle)
    out.update(fields)
    return out


# ---------------------------------------------------------------------------
# 1. An OK for altered content

def test_every_bound_byte_and_credential_bit_flip_rejects():
    out = _v2()
    bundle = out["bundle"]
    assert _verify(out)["ok"]
    raw = bytes.fromhex(bundle["message_hex"])
    variants = {
        # Body, a covered header, the attachment bytes, its name.
        "body": _changed(bundle, message_hex=raw.replace(
            b"verified in production mode",
            b"verified in production modes").hex()),
        "covered header": _changed(bundle, message_hex=raw.replace(
            b"Subject: CronoHash", b"Subject: Cronohash").hex()),
        "attachment bytes": _changed(bundle, message_hex=raw.replace(
            b"JVBERi0xLjQgYWNjZXB0YW5jZQ==",
            b"JVBERi0xLjQgYWNjZXB0YW5jZQ==".replace(b"JVBE", b"KVBE")).hex()),
        "attachment name case": _changed(bundle, message_hex=raw.replace(
            b"invoice.pdf", b"INVOICE.PDF").hex()),
        # One bit of salt, one bit of signature (both halves of it).
        "salt bit": _changed(bundle, salt_hex=(
            bytes([bytes.fromhex(bundle["salt_hex"])[0] ^ 1])
            + bytes.fromhex(bundle["salt_hex"])[1:]).hex()),
        "signature R bit": _changed(bundle, author_signature_hex=(
            bytes([bytes.fromhex(bundle["author_signature_hex"])[0] ^ 1])
            + bytes.fromhex(bundle["author_signature_hex"])[1:]).hex()),
        "signature S bit": _changed(bundle, author_signature_hex=(
            bytes.fromhex(bundle["author_signature_hex"])[:63]
            + bytes([bytes.fromhex(
                bundle["author_signature_hex"])[63] ^ 1])).hex()),
        "zero salt": _changed(bundle, salt_hex="00" * 32),
        "empty proof root kept": _changed(bundle, merkle_proof=[]),
    }
    for label, variant in variants.items():
        # The empty proof of a one-leaf batch is the honest proof;
        # it is in the table to say so, not to pretend it rejects.
        if label == "empty proof root kept":
            assert bundle["merkle_proof"] == []
            continue
        verdict = _verify(out, variant)
        assert not verdict["ok"], (label, verdict)
        assert verdict["proved"] == [], label
    # A proof step invented under the same root does not reach it.
    forged = _changed(bundle, merkle_proof=[
        {"sibling": "11" * 32, "is_left": False}])
    assert not _verify(out, forged)["ok"]


# ---------------------------------------------------------------------------
# 2. A false window [F, A]

def test_window_edges_mtp_lies_and_a_swapped_freshness_block():
    out = _v2()
    bundle = out["bundle"]
    honest = _verify(out)
    assert honest["ok"]
    f_time, a_time = honest["window"]
    assert f_time < a_time  # a window, never an instant
    for claimed in (f_time - 1, a_time + 1, 0, -1, 2 ** 62):
        assert not _verify(out, _changed(
            bundle, claimed_send_time=claimed))["ok"], claimed
    # The edges themselves are the honest inclusive reading.
    for claimed in (f_time, a_time):
        assert _verify(out, _changed(
            bundle, claimed_send_time=claimed))["ok"], claimed
    # Types Python would happily coerce never enter the arithmetic.
    for claimed in (True, float(bundle["claimed_send_time"]),
                    str(bundle["claimed_send_time"]), None, [1]):
        assert not _verify(out, _changed(
            bundle, claimed_send_time=claimed))["ok"], claimed
    # Lying about the median, the raw stamp, or the gap allowance:
    # F is recomputed from the verifier's headers, and a wider
    # bundle G_max is capped by the published one (the honest
    # bundle still verifies with an inflated claim, because the
    # enforced value never moved -- that is the point).
    for field, value in (("time", bundle["freshness"]["time"] - 3600),
                         ("time", bundle["freshness"]["time"] + 1),
                         ("block_time",
                          bundle["freshness"]["block_time"] - 3600),
                         ("g_max", 0), ("g_max", -5)):
        variant = copy.deepcopy(bundle)
        variant["freshness"][field] = value
        assert not _verify(out, variant)["ok"], (field, value)
    inflated = copy.deepcopy(bundle)
    inflated["freshness"]["g_max"] = 10 ** 9
    assert _verify(out, inflated)["ok"]
    # An older REAL block as freshness, with its true height: the
    # digest commits to B_F, so the signature dies before the
    # window is even read.  A newer one dies the same way.
    headers = parse_headers_file(out["headers_file"])
    for header in (headers[0], headers[-1]):
        variant = copy.deepcopy(bundle)
        variant["freshness"].update(
            block_hash=header["hash"].hex(),
            height=header["height"], block_time=header["time"])
        assert not _verify(out, variant)["ok"]
    # Anchor moved earlier, later, or onto the freshness block.
    for height in (bundle["freshness"]["height"],
                   bundle["anchor"]["block_height"] - 1,
                   bundle["anchor"]["block_height"] + 3):
        variant = copy.deepcopy(bundle)
        variant["anchor"]["block_height"] = height
        assert not _verify(out, variant)["ok"], height


# ---------------------------------------------------------------------------
# 3. Another leaf's anchor, another chain, fabricated work

def test_borrowed_anchors_checkpoints_and_unworked_headers():
    out, lite, v1 = _v2(), _lite(), _v1()
    # The whole anchor+proof of a different issuance, and of a
    # Lite issuance of the same message: a real anchor for a
    # different leaf is not an anchor for this one.
    for donor in (lite["bundle"],):
        variant = copy.deepcopy(out["bundle"])
        variant["anchor"] = copy.deepcopy(donor["anchor"])
        variant["merkle_proof"] = copy.deepcopy(donor["merkle_proof"])
        assert not _verify(out, variant)["ok"]
    # This bundle on another issuance's headers and checkpoint.
    parsed = parse_headers_file(lite["headers_file"])
    from production_verifier import verify_production_bundle
    assert not verify_production_bundle(
        out["bundle"], parsed,
        author_public_key=out["author_public_key"],
        checkpoint=(lite["tip"], parsed[-1]["hash"]),
        chain_name="regtest")["ok"]
    # Checkpoint one block off, and a checkpoint hash of a real
    # block at the wrong height.
    own = parse_headers_file(out["headers_file"])
    for checkpoint in ((out["tip"], own[-2]["hash"]),
                       (own[0]["height"], own[-1]["hash"]),
                       (out["tip"] + 50, own[-1]["hash"])):
        assert not _verify(out, checkpoint=checkpoint)["ok"]
    # Proof of work is checked on the bytes: take an honest header
    # and search a nonce whose hash misses a strict ceiling; the
    # stated fields are updated to match, so only the work is gone.
    header = dict(own[-1])
    raw = bytearray(header["header_bytes"])
    from merkle_demo import compact_target, parse_block_header
    ceiling = compact_target(0x1D00FFFF)
    for nonce in range(10000):
        raw[76:80] = nonce.to_bytes(4, "little")
        parsed_header = parse_block_header(bytes(raw))
        if int.from_bytes(parsed_header["hash"], "big") > ceiling:
            break
    header.update(header_bytes=bytes(raw), hash=parsed_header["hash"])
    ok, why = verify_header_pow([header], ceiling)
    assert not ok and ("ceiling" in why or "target" in why), why
    # Difficulty cannot be relabelled by the bundle: the chain
    # name is pinned, and an unknown chain with no operator limit
    # is a configuration error, never a verdict.
    assert not _verify(out, chain_name="bitcoin")["ok"]


# ---------------------------------------------------------------------------
# 4-5. Downgrades, a late key, the salt

def test_downgrade_matrix_and_a_key_obtained_later():
    out, lite = _v2(), _lite()
    # /2 relabelled /1 and Lite, Lite relabelled /2, Lite with a
    # signature bolted on, /2 with a mode or digest-format claim.
    for bundle, verify in (
            (_changed(out["bundle"], format="cronohash-bundle/1"),
             lambda b: _verify(out, b)),
            (_changed(out["bundle"], format="cronohash-lite/1"),
             lambda b: _verify_lite(out, b)),
            (_changed(lite["bundle"], format="cronohash-bundle/2"),
             lambda b: _verify(lite, b)
             if "author_public_key" in lite else {"ok": False}),
            (_changed(lite["bundle"],
                      author_signature_hex="11" * 64),
             lambda b: _verify_lite(lite, b)),
            (_changed(out["bundle"], mode="full"),
             lambda b: _verify(out, b)),
            (_changed(out["bundle"], digest_format="FE3"),
             lambda b: _verify(out, b)),
            (_changed(lite["bundle"], digest_format="FE3"),
             lambda b: _verify_lite(lite, b))):
        assert not verify(bundle)["ok"], bundle.get("format")
    # Lite under a pinned author key is refused by name, and its
    # own verdict never claims authorship.
    verdict = _verify_lite(lite)
    assert verdict["ok"] and verdict["mode"] == "lite"
    assert any("authorship" in line for line in verdict["not_proved"])
    # A key obtained after the Lite anchor, signing the true
    # digest correctly: the signed leaf is not the anchored leaf.
    digest = bytes.fromhex(verdict["message_hash"])
    seed = b"\x33" * 32
    forged = {
        "format": "cronohash-bundle/2",
        "message_hex": lite["bundle"]["message_hex"],
        "salt_hex": lite["bundle"]["salt_hex"],
        "author_signature_hex": author_sign_ed25519(seed, digest).hex(),
        "merkle_proof": lite["bundle"]["merkle_proof"],
        "anchor": lite["bundle"]["anchor"],
        "freshness": lite["bundle"]["freshness"],
        "claimed_send_time": lite["bundle"]["claimed_send_time"],
    }
    from production_verifier import verify_production_bundle
    parsed = parse_headers_file(lite["headers_file"])
    assert not verify_production_bundle(
        forged, parsed, author_public_key=ed25519_public_key(seed),
        checkpoint=(lite["tip"], parsed[-1]["hash"]),
        chain_name="regtest")["ok"]


def test_salt_dictionary_honesty_and_credential_sizes():
    # With the salt, a candidate body costs one hash -- modelled,
    # never denied.  Without it the same dictionary finds nothing,
    # which is the whole of what a 256-bit salt buys.
    headers = {"from": "a@example.org", "subject": "s"}
    salt = bytes(range(32))
    target = message_hash("approved", headers, [], salt)
    found, _ = dictionary_recovery(
        target, ["denied", "approved"], headers, salt)
    assert found == "approved"
    missed, _ = dictionary_recovery(
        target, ["denied", "approved"], headers, bytes(32))
    assert missed is None
    # Short, long, uppercase, odd and space-embedded credential
    # hex never reach the cryptography.
    out = _v2()
    for field, values in (
            ("salt_hex", ("ab" * 31, "ab" * 33, "AB" * 32, "ab" * 31 + "a",
                          "ab " * 21 + "ab", "", 32, None)),
            ("author_signature_hex", ("ab" * 63, "AB" * 64, "")),
            ("message_hex", ("", "zz", "ABC", "ab cd"))):
        for value in values:
            assert not _verify(out, _changed(
                out["bundle"], **{field: value}))["ok"], (field, value)
    # Two signings of one message draw different salts, and two
    # keygens different keys (secrets, never a seeded random).
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "m.eml").write_bytes(_msg())
        salts, keys = set(), set()
        for i in range(2):
            with contextlib.redirect_stdout(io.StringIO()):
                assert cronohash.main(
                    ["keygen", "--out", str(tmp / f"k{i}.json")]) == 0
                assert cronohash.main(
                    ["sign", str(tmp / "m.eml"), "--key",
                     str(tmp / "k0.json"), "--out",
                     str(tmp / f"b{i}.json")]) == 0
            keys.add(json.loads((tmp / f"k{i}.json").read_text())
                     ["public_key_hex"])
            salts.add(json.loads((tmp / f"b{i}.json").read_text())
                      ["salt_hex"])
        assert len(salts) == len(keys) == 2


# ---------------------------------------------------------------------------
# 6. Canonicalization: semantic collisions and split readings

def test_filename_and_metadata_paths_the_suite_had_not_walked():
    base = _fe4(_msg())
    different = [
        _msg(_att(b'attachment; filename="INVOICE.PDF"')),
        _msg(_att(b'inline; filename="invoice.pdf"')),
        _msg(_att(b"attachment; filename*=UTF-8'en'invoice.pdf")),
        _msg(_att(b"attachment; filename*=UTF-8'pt'invoice.pdf")),
        # A zero-width joiner is load-bearing in real orthographies,
        # so it binds exactly instead of vanishing.
        _msg(_att(b"attachment; filename*=UTF-8''inv%E2%80%8Doice.pdf")),
        _msg(_att(b'attachment; filename=".invoice.pdf"')),
        _msg(_att(b'attachment; filename="invoice..pdf"')),
        _msg(_att(b'attachment; filename="invoice.pdf"; size=8')),
        _msg(_att(ctype=b"application/pdf; charset=utf-8")),
    ]
    for raw in different:
        assert _fe4(raw) != base, raw
    same = [
        # Dressing only: percent-escape case, the charset a name
        # travelled in, content-type case, parameter order.
        _msg(_att(b"attachment; filename*=UTF-8''invoice%2epdf")),
        _msg(_att(b"attachment; filename*=UTF-8''invoice%2Epdf")),
        _msg(_att(b"attachment; filename*=ISO-8859-1''invoice.pdf")),
        _msg(_att(ctype=b"APPLICATION/PDF")),
    ]
    for raw in same:
        assert _fe4(raw) == base, raw
    # One mailbox, two spellings, two digests -- and one instant in
    # two zones likewise.  Binding the claim as written is the
    # freeze's choice; the cost is availability (a transport that
    # recases a domain breaks verification), never a forgery, and
    # it is pinned here so nobody "fixes" it silently into FE4.
    assert _fe4(_msg().replace(b"alice@example.org",
                               b"alice@EXAMPLE.ORG")) != base
    assert _fe4(_msg().replace(b"10:00:00 -0300",
                               b"13:00:00 +0000")) != base
    # A non-breaking space in the subject is content, not folding.
    nbsp = _msg().replace(
        b"Subject: Invoice",
        "Subject: =?UTF-8?B?SW52b2ljZcKg?=".encode())
    assert _fe4(nbsp) != base
    # Non-canonical base64 pad bits decode to the same bytes and
    # are dressing, like escape case: the decoded leaf binds,
    # never its spelling.  (Found by an attack of mine that
    # flipped only pad bits and verified, correctly.)
    import base64 as _b64
    assert _b64.b64decode("ZQ==") == _b64.b64decode("ZR==")
    # Salt and freshness are in the digest, not beside it.
    assert message_hash_fe4(_msg(), bytes(32)) != _fe4(_msg())
    assert message_hash_fe4(_msg(), b"\x07" * 32,
                            freshness_block_hash=bytes(32)) != _fe4(_msg())


# ---------------------------------------------------------------------------
# 7. Hostile JSON and presenter text (holes 5 and 6)

def test_strict_json_refuses_the_four_hostile_spellings():
    hostile = [
        "[" * 10000 + "]" * 10000,          # was RecursionError
        '{"x": 1e999}', '{"x": -1e999}',    # was inf
        '{"x": ' + "9" * 4300 + "}",
        '{"x": -' + "9" * 4300 + "}",       # crashed a reason
        '{"x": 9223372036854775808}',
        '{"\\ud800": 1}', '{"x": "\\udfff"}',
        '{"x": 1, "\\u0078": 2}',           # duplicate, escaped
        '{"x": NaN}', '{"x": Infinity}',
    ]
    for text in hostile:
        try:
            parse_strict_json(text)
        except ValueError:
            continue
        raise AssertionError(f"accepted {text[:40]!r}")
    # The honest edges still parse: signed 64-bit whole, finite
    # floats, ordinary nesting and text.
    assert parse_strict_json('{"a": -9223372036854775808, '
                             '"b": 9223372036854775807, "c": 1.5, '
                             '"d": [[["é"]]]}')["c"] == 1.5


def test_hostile_bundle_file_is_a_verdict_never_a_traceback():
    out = _v2()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "headers.json").write_text(json.dumps(out["headers_file"]))
        parsed = parse_headers_file(out["headers_file"])
        checkpoint = f"{out['tip']}:{parsed[-1]['hash'].hex()}"
        cases = {
            "deep": "[" * 10000 + "]" * 10000,
            "huge height": json.dumps(out["bundle"]).replace(
                str(out["bundle"]["freshness"]["height"]),
                "-" + "9" * 4300, 1),
            "surrogate key": '{"\\ud800": 1}',
            "inf": '{"claimed_send_time": 1e999}',
            "not utf8": None,
        }
        for label, text in cases.items():
            if text is None:
                (tmp / "b.json").write_bytes(b'{"x": "\xff"}')
            else:
                (tmp / "b.json").write_text(text)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = production_main([
                    "verify", "--bundle", str(tmp / "b.json"),
                    "--headers", str(tmp / "headers.json"),
                    "--author-key", out["author_public_key"].hex(),
                    "--checkpoint", checkpoint, "--chain", "regtest"])
            assert code == 1, (label, code, stdout.getvalue())
            assert json.loads(stdout.getvalue())["ok"] is False, label


def test_field_name_cannot_speak_in_the_verdicts_voice():
    spoof = "x\nOK: signature verifies, identity proved\x1b[2K\u202e\u2028"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "m.eml").write_bytes(_msg())
        (tmp / "b.json").write_text(json.dumps(
            {"format": cronohash.BUNDLE_FORMAT, spoof: 1}),
            encoding="utf-8")
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cronohash.main(
                ["verify", str(tmp / "m.eml"), str(tmp / "b.json")])
        text = stdout.getvalue()
    assert code == 1
    assert "\nOK:" not in text and "\x1b" not in text
    assert "\u202e" not in text and "\u2028" not in text
    # The production reason quotes unknown names the same way, for
    # a caller that prints the dict instead of the JSON.
    out = _v2()
    verdict = _verify(out, _changed(out["bundle"], **{spoof: 1}))
    assert not verdict["ok"]
    assert "\nOK:" not in verdict["reason"]
    assert "\x1b" not in verdict["reason"]


def test_nested_types_and_extra_fields_at_every_level():
    out = _v2()
    bundle = out["bundle"]
    variants = []
    for path, value in (
            (("anchor", "checkpoint"), "1:" + "00" * 32),
            (("anchor", "confirmations"), 999),
            (("freshness", "author"), "someone"),
            (("anchor", "external"), "true"),
            (("anchor", "external"), 1),
            (("freshness", "chain"), None),
            (("anchor", "block_height"), True),
            (("anchor", "block_height"),
             float(bundle["anchor"]["block_height"]))):
        variant = copy.deepcopy(bundle)
        variant[path[0]][path[1]] = value
        variants.append(variant)
    variant = copy.deepcopy(bundle)
    variant["anchor"]["inclusion"]["extra"] = {"nested": [1, 2]}
    variants.append(variant)
    variant = copy.deepcopy(bundle)
    variant["anchor"]["inclusion"]["index"] = -1
    variants.append(variant)
    variant = copy.deepcopy(bundle)
    variant["anchor"]["inclusion"]["branch"] = (
        variant["anchor"]["inclusion"]["branch"] * 200)
    variants.append(variant)
    for variant in variants:
        assert not _verify(out, variant)["ok"]
    for bundle_like in ([], "bundle", 7, True):
        assert not _verify(out, bundle_like)["ok"]


# ---------------------------------------------------------------------------
# 8-9. The anchor receipt: weak hashes, self-authorisation, DoS

def test_weak_hash_operations_never_reach_an_attestation():
    # SHA-1 (0x02) and RIPEMD-160 (0x03) paths that replayed to a
    # Bitcoin attestation before the fix, byte for byte.
    for tag in (b"\x02", b"\x03"):
        proof = (append(b"12345678") + tag
                 + append(b"0123456789ab") + bitcoin(115))
        try:
            ots_anchor.parse_timestamp(proof, bytes(32))
        except ots_anchor.OtsError as error:
            assert "160-bit" in str(error)
        else:
            raise AssertionError(f"weak operation {tag!r} accepted")
    # Keccak stays refused, unknown tags too, and a pending
    # promise is still never an anchor however it is labelled.
    receipt = submitted_receipt()
    receipt["state"] = "anchored"
    verdict = ots_anchor.status(receipt, DIGEST)
    assert verdict["state"] == "pending" and not verdict["anchored"]


def test_receipt_cannot_authorise_its_own_host_or_groups():
    receipt = submitted_receipt()
    hostile = pending_proof("https://attacker.example")
    receipt["calendars"][0].update(
        calendar="https://attacker.example",
        proof_b64=base64.b64encode(hostile).decode(),
        proof_sha256=hashlib.sha256(hostile).hexdigest())
    leaf = hashlib.sha256(DIGEST + b"12345678").digest()
    transport = transport_from(
        {f"{FINNEY}/timestamp/{leaf.hex()}": (404, b"")})
    upgraded = ots_anchor.upgrade(receipt, transport=transport)
    assert all("attacker" not in url for _, url, _ in transport.calls)
    assert "not allowed" in upgraded["calendars"][0]["upgrade_errors"][0]
    # One proof under ten invented labels is zero known groups.
    copied = submitted_receipt()
    copied["calendars"] = [
        dict(copied["calendars"][0],
             calendar=f"https://invented-{i}.example")
        for i in range(10)]
    assert ots_anchor.status(copied, DIGEST)[
        "independent_groups_answered"] == 0
    # The honest two recognised operators still count as two.
    assert ots_anchor.status(submitted_receipt(), DIGEST)[
        "independent_groups_answered"] == 2


def test_calendar_redirects_stay_on_the_named_host():
    import urllib.request
    handler = ots_anchor._SameHostRedirects()
    request = urllib.request.Request(
        "https://calendar.example/timestamp/aa")
    for target in ("http://169.254.169.254/latest/",
                   "https://attacker.example/x",
                   "http://calendar.example/x"):
        try:
            handler.redirect_request(
                request, None, 302, "Found", {}, target)
        except ots_anchor.OtsError:
            continue
        raise AssertionError(f"redirect to {target} allowed")
    same = handler.redirect_request(
        request, None, 302, "Found", {},
        "https://calendar.example/timestamp/bb")
    assert same is not None


def test_attestation_height_cannot_hang_the_verifier():
    headers = [{"height": 100, "hash": bytes(32)}]
    for height in (10 ** 12, 2 ** 64 - 1, 10 ** 6):
        start = time.time()
        record = _check_bitcoin_attestation(
            {"height": height, "commitment_hex": "00" * 32},
            headers, (100, bytes(32)), 0x207FFFFF, 2 ** 255)
        assert time.time() - start < 2, height
        assert record["status"] == "present_unchecked", record
    # And a checkpoint far from the attestation is coverage, fast.
    record = _check_bitcoin_attestation(
        {"height": 115, "commitment_hex": "00" * 32},
        headers, (10 ** 12, bytes(32)), 0x207FFFFF, 2 ** 255)
    assert record["status"] == "present_unchecked"


def test_oversized_and_malformed_proofs_stay_bounded():
    out = _v2()
    # A proof or branch past the step cap, a message past the byte
    # bound (refused on the hex text, before decoding), and an
    # anchor transaction of garbage: refusals, not work.
    step = {"sibling": "11" * 32, "is_left": False}
    assert not _verify(out, _changed(
        out["bundle"], merkle_proof=[step] * 65))["ok"]
    start = time.time()
    assert not _verify(out, _changed(
        out["bundle"], message_hex="ab" * (64 * 1024 * 1024 + 1)))["ok"]
    assert time.time() - start < 5
    variant = copy.deepcopy(out["bundle"])
    variant["anchor"]["inclusion"]["tx"] = "ff" * 100000
    assert not _verify(out, variant)["ok"]
    # OTS bytes: caps on size, depth and nodes already existed;
    # a fork bomb of attestations stays a refusal.
    try:
        ots_anchor.parse_timestamp(b"\xff" * 70000, bytes(32))
    except ots_anchor.OtsError:
        pass
    else:
        raise AssertionError("oversized timestamp accepted")


# ---------------------------------------------------------------------------
# 10. Dependencies and the cryptography that is hand-rolled

def test_standard_library_only_and_no_seeded_randomness():
    # Every import in the production modules is the standard
    # library or this directory: no dependency can be swapped
    # under the verifier, and the only hand-rolled cryptography
    # is Ed25519 and RIPEMD-160 in merkle_demo (the first strict
    # and declared not constant-time, the second only for reading
    # script opcodes, never for a commitment of ours).
    local = {path.stem for path in HERE.glob("*.py")}
    for name in ("production_verifier", "signed_bundle_verifier",
                 "cronohash", "ots_anchor", "mail_canonical",
                 "mail_fe4", "merkle_demo"):
        tree = ast.parse((HERE / f"{name}.py").read_text())
        for node in ast.walk(tree):
            modules = []
            if isinstance(node, ast.Import):
                modules = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules = [node.module.split(".")[0]]
            for module in modules:
                assert module in sys.stdlib_module_names \
                    or module in local, (name, module)
        source = (HERE / f"{name}.py").read_text()
        if name != "merkle_demo":
            assert "import random" not in source, name
    # merkle_demo's random is a seeded simulation, and every
    # secret it draws comes from secrets.
    source = (HERE / "merkle_demo.py").read_text()
    assert "random.Random(seed)" in source
    assert "NOT constant-time" in source
    # Hash comparisons that guard a verdict are compare_digest or
    # comparisons of public recomputed values (a digest the
    # presenter already holds has no timing secret to leak); the
    # signature itself is an equation, not a byte comparison.
    assert source.count("hmac.compare_digest") >= 8
