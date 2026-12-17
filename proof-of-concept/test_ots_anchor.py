"""Offline tests for ots_anchor.py. No test here touches the network:
calendars are injected transports, and the one real calendar proof is a
labelled test fixture recorded on 2026-12-17 (see below).

The synthetic proofs are built by an independent byte builder in this
file, not by ots_anchor's serializer, so parser and builder cannot agree
on a shared mistake about the wire format unnoticed. The recorded real
proof then pins the format to what a public calendar actually sends.
"""

import base64
import copy
import hashlib

import ots_anchor as ots

DIGEST = hashlib.sha256(b"cronohash ots offline test digest").digest()
ALICE = "https://alice.btc.calendar.opentimestamps.org"
BOB = "https://bob.btc.calendar.opentimestamps.org"
FINNEY = "https://finney.calendar.eternitywall.com"


# --- independent wire-format builder ---------------------------------------

def varuint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def varbytes(b):
    return varuint(len(b)) + b


def pending(uri):
    return b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + varbytes(varbytes(uri.encode()))


def bitcoin(height):
    return b"\x00" + bytes.fromhex("0588960d73d71901") + varbytes(varuint(height))


def append(arg):
    return b"\xf0" + varbytes(arg)


def prepend(arg):
    return b"\xf1" + varbytes(arg)


SHA256 = b"\x08"


def pending_proof(uri=ALICE):
    # digest -> append 8 -> sha256 -> pending, the shape calendars send
    return append(b"12345678") + SHA256 + pending(uri)


def bitcoin_proof(height=900000):
    return append(b"12345678") + SHA256 + prepend(b"\xaa" * 32) + SHA256 + bitcoin(height)


def transport_from(answers):
    """answers: {url: (code, bytes) | Exception}; records every call."""
    calls = []

    def transport(method, url, body, timeout):
        calls.append((method, url, body))
        answer = answers[url]
        if isinstance(answer, Exception):
            raise answer
        return answer

    transport.calls = calls
    return transport


def submitted_receipt():
    t = transport_from({
        ALICE + "/digest": (200, pending_proof(ALICE)),
        FINNEY + "/digest": (200, pending_proof(FINNEY)),
    })
    return ots.submit(DIGEST, calendars=(ALICE, FINNEY), transport=t)


def expect_error(fn):
    try:
        fn()
    except ots.OtsError:
        return
    raise AssertionError("expected OtsError")


# --- parsing ----------------------------------------------------------------

def test_parse_replays_operations_not_labels():
    parsed = ots.parse_timestamp(pending_proof(), DIGEST)
    (att,) = parsed["attestations"]
    assert att["type"] == "pending" and att["uri"] == ALICE
    assert att["commitment_hex"] == hashlib.sha256(DIGEST + b"12345678").hexdigest()


def test_parse_bitcoin_height_and_commitment():
    (att,) = ots.parse_timestamp(bitcoin_proof(912345), DIGEST)["attestations"]
    expected = hashlib.sha256(
        b"\xaa" * 32 + hashlib.sha256(DIGEST + b"12345678").digest()).hexdigest()
    assert (att["type"], att["height"], att["commitment_hex"]) == \
        ("bitcoin", 912345, expected)


def test_parse_fork_carries_two_branches():
    proof = b"\xff" + pending_proof(ALICE) + bitcoin_proof()
    kinds = sorted(a["type"] for a in ots.parse_timestamp(proof, DIGEST)["attestations"])
    assert kinds == ["bitcoin", "pending"]


def test_parse_unknown_attestation_counts_for_nothing():
    proof = b"\x00" + b"\x11" * 8 + varbytes(b"whatever")
    (att,) = ots.parse_timestamp(proof, DIGEST)["attestations"]
    assert att["type"] == "unknown" and att["tag_hex"] == "11" * 8


def test_parse_rejects_garbage():
    for bad in (b"", b"\x08", pending_proof() + b"\x00",      # trailing
                pending_proof()[:-3],                          # truncated
                b"\x99" + pending(ALICE),                      # unknown op
                b"\x67" + pending(ALICE),                      # keccak: refused
                b"\xf0\x80\x01x" + pending(ALICE),             # non-minimal varuint
                b"\xff",                                       # fork with nothing
                b"\x00" + bytes.fromhex("0588960d73d71901") + varbytes(varuint(0)),
                pending("https://evil.example/x?y=1")):        # URI charset
        expect_error(lambda bad=bad: ots.parse_timestamp(bad, DIGEST))


def test_digest_must_be_32_bytes():
    for bad in (b"", b"\x00" * 31, b"\x00" * 33, "ab" * 32, None):
        expect_error(lambda bad=bad: ots.parse_timestamp(pending_proof(), bad))
        expect_error(lambda bad=bad: ots.submit(bad, transport=transport_from({})))


# Real fixture, TEST CONTENT ONLY: on 2026-12-17T17:17:11+00:00 the
# SHA-256 of b"CronoHash OpenTimestamps live test - obvious test content,
# not a real message - 2026-12-17" was submitted to the four public
# calendars; this is alice's verbatim 137-byte HTTP 200 answer. It is a
# pending promise about an obvious test string, not evidence about any
# message. Its pending leaf can be upgraded by anyone, which is the point
# of keeping it: the Bitcoin branch can be observed live later.
LIVE_TEST_DIGEST = hashlib.sha256(
    b"CronoHash OpenTimestamps live test - obvious test content, "
    b"not a real message - 2026-12-17").digest()
LIVE_ALICE_PROOF_B64 = (
    "8Aj7sprufIyEqQjwEDZhr6F4ALgJHR/8/1hnOa0I8SCKWT3SJ3enHG9anJ0l7SuIBQGczn"
    "+KxAsMfgfb05Y0bQjxBGskGRnwCEl+A6CMv718AIPf4w0u+QyOLi1odHRwczovL2FsaWNl"
    "LmJ0Yy5jYWxlbmRhci5vcGVudGltZXN0YW1wcy5vcmc=")


def test_real_calendar_fixture_parses_and_round_trips():
    raw = base64.b64decode(LIVE_ALICE_PROOF_B64)
    assert len(raw) == 137
    (att,) = ots.parse_timestamp(raw, LIVE_TEST_DIGEST)["attestations"]
    assert att["type"] == "pending" and att["uri"] == ALICE
    # Real calendar tips commit to 44 bytes (4 prepended + 32 + 8
    # appended), not 32 -- a client assuming 32 would fail live.
    assert len(bytes.fromhex(att["commitment_hex"])) == 44
    tree = ots._parse_tree(raw, LIVE_TEST_DIGEST)
    assert ots._serialize_node(tree) == raw


# --- submit -----------------------------------------------------------------

def test_submit_sends_only_the_32_bytes_and_records_receipt():
    t = transport_from({ALICE + "/digest": (200, pending_proof(ALICE)),
                        FINNEY + "/digest": (200, pending_proof(FINNEY))})
    receipt = ots.submit(DIGEST, calendars=(ALICE, FINNEY), transport=t)
    assert [c[2] for c in t.calls] == [DIGEST, DIGEST]
    assert receipt["digest_hex"] == DIGEST.hex() and not receipt["failures"]
    assert {c["operator_group"] for c in receipt["calendars"]} == \
        {"opentimestamps.org", "eternitywall.com"}
    assert ots.status(receipt, DIGEST)["state"] == "pending"


def test_one_dead_calendar_does_not_sink_the_others():
    t = transport_from({ALICE + "/digest": TimeoutError("slow"),
                        BOB + "/digest": (200, pending_proof(BOB)),
                        FINNEY + "/digest": (200, pending_proof(FINNEY))})
    receipt = ots.submit(DIGEST, calendars=(ALICE, BOB, FINNEY), transport=t)
    assert len(receipt["calendars"]) == 2 and len(receipt["failures"]) == 1
    assert "TimeoutError" in receipt["failures"][0]["error"]


def test_alice_plus_bob_is_one_operator_not_two():
    t = transport_from({ALICE + "/digest": (200, pending_proof(ALICE)),
                        BOB + "/digest": (200, pending_proof(BOB))})
    try:
        ots.submit(DIGEST, calendars=(ALICE, BOB), transport=t)
    except ots.InsufficientCalendarsError as exc:
        assert len(exc.receipt["calendars"]) == 2  # evidence kept, rule unmet
    else:
        raise AssertionError("alice+bob must not satisfy two independent calendars")


def test_garbage_answer_is_a_failure_not_a_receipt_entry():
    t = transport_from({ALICE + "/digest": (200, b"not a timestamp"),
                        BOB + "/digest": (500, b""),
                        FINNEY + "/digest": (200, pending_proof(FINNEY))})
    try:
        ots.submit(DIGEST, calendars=(ALICE, BOB, FINNEY), transport=t)
    except ots.InsufficientCalendarsError as exc:
        assert len(exc.receipt["calendars"]) == 1
        assert len(exc.receipt["failures"]) == 2
    else:
        raise AssertionError("expected InsufficientCalendarsError")


def test_calendar_urls_are_https_without_tricks():
    for bad in ("http://alice.example", "https://user@alice.example",
                "https://alice.example:8443", "https://alice.example/?x=1",
                "file:///etc/passwd"):
        expect_error(lambda bad=bad: ots.submit(
            DIGEST, calendars=(bad,), transport=transport_from({})))


# --- status: pending is never anchored --------------------------------------

def test_pending_is_never_anchored():
    verdict = ots.status(submitted_receipt(), DIGEST)
    assert verdict["state"] == "pending" and verdict["anchored"] is False
    assert ots.bitcoin_commitments(submitted_receipt(), DIGEST) == []


def test_bitcoin_attestation_is_still_not_anchored_here():
    receipt = submitted_receipt()
    raw = bitcoin_proof(900001)
    receipt["calendars"][0].update(
        proof_b64=base64.b64encode(raw).decode(),
        proof_sha256=hashlib.sha256(raw).hexdigest())
    verdict = ots.status(receipt, DIGEST)
    assert verdict["state"] == "bitcoin_attested_unverified"
    assert verdict["anchored"] is False  # no header was checked
    (commitment,) = ots.bitcoin_commitments(receipt, DIGEST)
    assert commitment["height"] == 900001
    raw_root = bytes.fromhex(commitment["merkle_root_header_bytes_hex"])
    assert commitment["merkle_root_display_hex"] == raw_root[::-1].hex()
    header = b"\x00" * 36 + raw_root + b"\x00" * 12
    assert ots.merkle_root_matches_header(raw_root.hex(), header)
    assert not ots.merkle_root_matches_header(raw_root[::-1].hex(), header)


def test_wrong_expected_digest_is_refused():
    expect_error(lambda: ots.status(
        submitted_receipt(), hashlib.sha256(b"a different root").digest()))


def test_tampered_receipt_gains_nothing():
    receipt = submitted_receipt()
    # 1. Editing claim fields: status recomputes from bytes, so no effect.
    forged = copy.deepcopy(receipt)
    forged["state"] = "anchored"
    forged["calendars"][0]["state"] = "bitcoin"
    assert ots.status(forged, DIGEST)["state"] == "pending"
    # 2. Flipping proof bytes without fixing the checksum: invalid.
    damaged = copy.deepcopy(receipt)
    raw = bytearray(base64.b64decode(damaged["calendars"][0]["proof_b64"]))
    raw[3] ^= 0xFF
    damaged["calendars"][0]["proof_b64"] = base64.b64encode(bytes(raw)).decode()
    states = [c["state"] for c in ots.status(damaged, DIGEST)["calendars"]]
    assert states[0] == "invalid"
    # 3. A fully rewritten bitcoin-looking proof (checksum fixed) still
    #    only reaches "unverified", and its commitment will not match a
    #    real header -- that check is the production verifier's, and it
    #    is the one that matters. The checksum is not a signature.
    rewritten = copy.deepcopy(receipt)
    fake = bitcoin_proof(1)
    rewritten["calendars"][0].update(
        proof_b64=base64.b64encode(fake).decode(),
        proof_sha256=hashlib.sha256(fake).hexdigest())
    assert ots.status(rewritten, DIGEST)["anchored"] is False


# --- upgrade ------------------------------------------------------------------

def test_upgrade_splices_continuation_at_the_pending_leaf():
    receipt = submitted_receipt()
    leaf = hashlib.sha256(DIGEST + b"12345678").digest()
    continuation = prepend(b"\xbb" * 32) + SHA256 + bitcoin(900002)
    t = transport_from({
        f"{ALICE}/timestamp/{leaf.hex()}": (200, continuation),
        f"{FINNEY}/timestamp/{leaf.hex()}": (404, b"not yet"),
    })
    upgraded = ots.upgrade(receipt, transport=t)
    verdict = ots.status(upgraded, DIGEST)
    assert verdict["state"] == "bitcoin_attested_unverified"
    assert [c["state"] for c in verdict["calendars"]] == \
        ["bitcoin_attested_unverified", "pending"]  # 404 keeps the promise
    (commitment,) = ots.bitcoin_commitments(upgraded, DIGEST)
    assert commitment["merkle_root_header_bytes_hex"] == \
        hashlib.sha256(b"\xbb" * 32 + leaf).hexdigest()
    assert upgraded["calendars"][1]["upgrade_errors"]


def test_upgrade_refuses_a_pending_uri_pointing_elsewhere():
    receipt = submitted_receipt()
    hostile = pending_proof("https://169.254.169.254.example")
    receipt["calendars"][0].update(
        proof_b64=base64.b64encode(hostile).decode(),
        proof_sha256=hashlib.sha256(hostile).hexdigest())
    leaf = hashlib.sha256(DIGEST + b"12345678").digest()
    t = transport_from({f"{FINNEY}/timestamp/{leaf.hex()}": (404, b"")})
    upgraded = ots.upgrade(receipt, transport=t)  # must not request the hostile host
    assert all("169.254" not in url for _, url, _ in t.calls)
    assert "not allowed" in upgraded["calendars"][0]["upgrade_errors"][0]


# --- opt-in -------------------------------------------------------------------

def test_no_network_without_an_explicit_call(monkeypatch=None):
    # Importing, parsing and status must never open a socket. Poison the
    # one network entry point and exercise everything offline.
    import urllib.request
    original = urllib.request.urlopen

    def explode(*args, **kwargs):
        raise AssertionError("network touched without an explicit call")

    urllib.request.urlopen = explode
    try:
        receipt = submitted_receipt()          # injected transport only
        assert ots.status(receipt, DIGEST)["state"] == "pending"
        ots.parse_timestamp(bitcoin_proof(), DIGEST)
        ots.bitcoin_commitments(receipt, DIGEST)
    finally:
        urllib.request.urlopen = original
