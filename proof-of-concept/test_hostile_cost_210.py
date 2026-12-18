#!/usr/bin/env python3
"""Round 210: what a presenter's bytes may cost, the other doors.

Round 208 measured canonicalization, the multipart walk and the
bundle JSON.  This round measured the anchor proof, the two
strict verifiers and the anchor transaction's script reading, in
CPU seconds on a shared machine (load 5-13, so wall clock was a
ceiling and the ratios are the evidence):

- Every Bitcoin attestation in a sidecar re-read the verifier's
  whole header file and re-hashed its whole checkpoint span.
  A fork entry is some eleven bytes, so a proof inside the
  64 KiB cap carries thousands: 200 identical attestations over
  a 1,897-header span cost 8.6 s, 200 distinct heights 4.6 s,
  50 at a small span beside 101,901 own headers 7.4 s.  Now the
  file is indexed once, the union of the covered spans is read
  once, and 5,000 identical attestations cost 0.07 s.
- The false-result simulation after a plain OP_CHECKMULTISIG
  followed bytes past the 201-operation cap no interpreter
  would execute, for every multisig, 0-of-0 forms included, and
  re-asked the same public key's Legendre symbol thousands of
  times: one 7,550-byte scriptSig cost 6.3 s, one in-cap nested
  witness input 0.7 s, and a transaction fits hundreds of
  those.  The lookahead now sees only the capped prefix, is
  asked only where a later signature slot can change, and a
  key's point is remembered: the tail cases cost milliseconds
  and the in-cap witness input 0.07 s.
- An 8,192-byte anchor message under 5,100 forked attestations
  turned a 64,265-byte proof into 86 MB of identical hex, and
  1,000 identical pending forks made 1,000 identical calendar
  requests, each allowed the full timeout.  The hex is spelled
  once per node (2.6 MB) and the question asked once.
- 500,000 junk bundle keys made a 5.4 MB refusal reason, and a
  20,000,000-character salt was decoded whole on its way to not
  being 32 bytes.

Proved linear or bounded, and left alone: the anchor tree's
depth, node, message and proof caps; strict JSON (deep nesting
refuses cleanly); Merkle proofs and branches (one hash per
presented step, and the legacy format's missing step cap is a
declared-cap decision, not an optimisation); header parsing;
the chain checks themselves; transaction parsing, sigop counts
and many inputs, outputs or witness items.  No size, count or
depth cap is invented anywhere here: where acceptance ends is
the author's decision.  These tests pin structure -- how many
times work runs, what is shared, what the records say -- rather
than grading a shared machine.
"""

import base64
import hashlib

import merkle_demo
import ots_anchor
import production_verifier
import signed_bundle_verifier as sbv
from merkle_demo import compact_target, parse_block_header
from production_verifier import parse_headers_file
from regtest_lab import mine_header


def _varuint(n):
    out = b""
    while True:
        byte = n & 0x7F
        n >>= 7
        out += bytes([byte | (0x80 if n else 0)])
        if not n:
            return out


def _varbytes(data):
    return _varuint(len(data)) + data


_UNKNOWN = b"\x00" + b"\x11" * 8 + b"\x00"


def _pending(uri):
    return (b"\x00" + bytes.fromhex("83dfe30d2ef90c8e")
            + _varbytes(_varbytes(uri.encode())))


# --- the anchor proof: shared hex, one frame, one request -------

def test_a_forked_node_spells_its_commitment_once():
    grow = (b"\xf0" + _varbytes(b"a" * 4096)
            + b"\xf0" + _varbytes(b"b" * 4064))
    proof = grow + (b"\xff" + _UNKNOWN) * 5099 + _UNKNOWN
    assert len(proof) <= ots_anchor.MAX_PROOF_BYTES
    attestations = ots_anchor.parse_timestamp(
        proof, bytes(32))["attestations"]
    assert len(attestations) == 5100
    # The same string object, not 5,100 copies of it; the value
    # is the replayed message, exactly as the copying form said.
    expected = (bytes(32) + b"a" * 4096 + b"b" * 4064).hex()
    assert attestations[0]["commitment_hex"] == expected
    assert all(a["commitment_hex"] is attestations[0]["commitment_hex"]
               for a in attestations)


def test_a_proof_at_the_depth_cap_costs_one_frame_per_level():
    proof = b"\x08" * ots_anchor.MAX_DEPTH + _UNKNOWN

    def deep(caller):
        if caller == 0:
            return ots_anchor.parse_timestamp(proof, bytes(32))
        return deep(caller - 1)

    # The two-frame form raised RecursionError here, on a proof
    # the caps accept.
    assert len(deep(500)["attestations"]) == 1
    try:
        ots_anchor.parse_timestamp(
            b"\x08" * (ots_anchor.MAX_DEPTH + 1) + _UNKNOWN, bytes(32))
    except ots_anchor.OtsError as exc:
        assert "too deep" in str(exc)
    else:
        raise AssertionError("accepted a tree past the depth cap")


def test_identical_pending_forks_ask_the_calendar_once():
    uri = "https://calendar.example.org"
    proof = (b"\xff" + _pending(uri)) * 199 + _pending(uri)
    receipt = {
        "format": ots_anchor.RECEIPT_FORMAT,
        "digest_hex": bytes(32).hex(),
        "calendars": [{
            "calendar": uri,
            "proof_b64": base64.b64encode(proof).decode(),
            "proof_sha256": hashlib.sha256(proof).hexdigest(),
        }],
    }
    calls = []

    def not_ready(method, url, body, timeout):
        calls.append(url)
        return 404, b""

    out = ots_anchor.upgrade(receipt, calendars=[uri],
                             transport=not_ready)
    assert len(calls) == 1
    # The failure is still recorded per promise, and every
    # promise is still there to retry.
    assert len(out["calendars"][0]["upgrade_errors"]) == 200
    assert out["calendars"][0]["proof_b64"] == \
        receipt["calendars"][0]["proof_b64"]

    # A continuation is spliced in per promise, from the one
    # answer, and the result replays whole.
    bitcoin = (b"\x00" + bytes.fromhex("0588960d73d71901")
               + _varbytes(_varuint(123)))
    calls.clear()

    def ready(method, url, body, timeout):
        calls.append(url)
        return 200, bitcoin

    out = ots_anchor.upgrade(receipt, calendars=[uri],
                             transport=ready)
    assert len(calls) == 1
    leaves = ots_anchor.status(out)["calendars"][0]["attestations"]
    assert len(leaves) == 200
    assert {a["height"] for a in leaves} == {123}


# --- the script reading: capped prefix, lazy lookahead ----------

_SIG = b"\x30\x06\x02\x01\x01\x02\x01\x01\x01"
_KEY = b"\x02" + (12345).to_bytes(32, "big")


def _push(data):
    return bytes([len(data)]) + data


# 2-of-2 whose second slot is known non-DER: the one shape whose
# reading the false-result lookahead can change.
_NONDER_CMS = (b"\x00" + _push(_SIG) + _push(b"\x01") + b"\x52"
               + _push(_KEY) + _push(_KEY) + b"\x52\xae")


def _violation(script):
    return merkle_demo._script_sig_limit_violation(
        script, dersig_enforced=True, nulldummy_enforced=True)


def test_the_lookahead_sees_only_the_capped_prefix():
    cap = merkle_demo._script_within_ops_cap
    # Inside the cap, byte for byte; push payloads never count,
    # however many operation bytes they carry.
    inside = _NONDER_CMS + b"\x69" + _push(b"\x61" * 75)
    assert cap(inside) == inside
    # The prefix ends where the 202nd operation begins.
    tail = b"\x61" * 400
    assert cap(_NONDER_CMS + tail) == _NONDER_CMS + b"\x61" * 200
    # A truncated push ends the count where the main reading
    # refuses it, and that refusal is unchanged.
    assert "truncated" in _violation(b"\x4b\x01\x02")
    # The hostile tail is refused for the cap it busts, and a
    # false-result claim inside the prefix still refuses the
    # later slot, tail or no tail.
    unknown = _push(_SIG) + _push(_KEY) + b"\xac\x63\x68"
    hostile = (_NONDER_CMS + b"\x75") * 50 + unknown * 150
    assert "more than 201" in _violation(hostile[:10000])
    assert "slot 2" in _violation(_NONDER_CMS + b"\x69")
    assert "slot 2" in _violation(_NONDER_CMS + b"\x69" + tail)
    # A false result the following code drops claims nothing,
    # exactly as before.
    assert _violation(_NONDER_CMS + b"\x75") is None


def test_the_lookahead_runs_only_where_a_slot_can_change():
    calls = []
    original = merkle_demo._false_result_fails
    merkle_demo._false_result_fails = (
        lambda script, pos, **kw: calls.append(pos)
        or original(script, pos, **kw))
    try:
        # 0-of-0 forms and strict slots: no answer could widen
        # a slot, so the simulation is never asked.
        assert _violation((b"\x00\x00\x00\xae\x75") * 100) is None
        assert calls == []
        assert "slot 2" in _violation(_NONDER_CMS + b"\x69")
        assert len(calls) == 1
    finally:
        merkle_demo._false_result_fails = original


def test_a_public_keys_point_is_remembered():
    merkle_demo._pubkey_bytes_possible.cache_clear()
    keys = [b"\x02" + x.to_bytes(32, "big") for x in range(50)]
    first = [merkle_demo._pubkey_form_possible(k) for k in keys]
    assert [merkle_demo._pubkey_form_possible(k)
            for k in keys] == first
    info = merkle_demo._pubkey_bytes_possible.cache_info()
    assert info.hits == 50 and info.misses == 50
    assert merkle_demo._pubkey_form_possible(None) is True
    assert merkle_demo._pubkey_form_possible(b"junk") is False


# --- the strict verifiers: one chain reading, bounded echoes ----

def _chain(first=100, last=600):
    entries, prev = [], bytes(32)
    for height in range(first, last + 1):
        raw = mine_header(
            prev, hashlib.sha256(f"txs {height}".encode()).digest(),
            1_700_000_000 + height * 600)
        entries.append({"height": height, "header_hex": raw.hex()})
        prev = parse_block_header(raw)["hash"]
    return parse_headers_file(entries)


def _attestation(height, headers=None, checked=False):
    commitment = "00" * 32
    if checked:
        header = next(h for h in headers if h["height"] == height)
        commitment = header["header_bytes"][36:68].hex()
    return {"type": "bitcoin", "height": height,
            "commitment_hex": commitment, "calendar": "x"}


def _indexed(headers, checkpoint, attestations):
    index = sbv._HeaderIndex(headers)
    covered = []
    for attestation in attestations:
        relied, first, last = sbv._attestation_span(
            attestation["height"], checkpoint)
        missing, starts = sbv._coverage(index, first, last)
        if relied >= 0 and missing is None and not starts:
            covered.append((first, last))
    if covered:
        index.union = (min(f for f, _ in covered),
                       max(l for _, l in covered))
    return index


def test_thousands_of_attestations_read_the_chain_once():
    headers = _chain()
    checkpoint = (100, headers[0]["hash"])
    bits = production_verifier.CHAIN_POW_LIMIT_BITS["regtest"]
    target = compact_target(bits)
    attestations = (
        [_attestation(590)] * 500
        + [_attestation(h) for h in range(150, 590, 7)]
        + [_attestation(10 ** 12 + i) for i in range(500)]
        + [_attestation(200, headers, checked=True)])
    runs = []
    originals = {}
    for name in ("verify_header_chain", "verify_header_pow",
                 "verify_difficulty_schedule"):
        originals[name] = getattr(sbv, name)
        setattr(sbv, name, (lambda name: lambda *a, **kw:
                            runs.append(name)
                            or originals[name](*a, **kw))(name))
    try:
        index = _indexed(headers, checkpoint, attestations)
        records = [sbv._check_bitcoin_attestation(
            dict(a), headers, checkpoint, bits, target, index=index)
            for a in attestations]
    finally:
        for name, fn in originals.items():
            setattr(sbv, name, fn)
    # One run of each check, over the union, for the whole
    # receipt -- identical forks, distinct heights and
    # uncovered heights alike.
    assert sorted(runs) == ["verify_difficulty_schedule",
                            "verify_header_chain",
                            "verify_header_pow"], runs
    assert [r["status"] for r in records[:2]] == ["false", "false"]
    assert records[-1]["status"] == "checked"
    assert {r["status"] for r in records} == {
        "false", "present_unchecked", "checked"}
    # The records are the unindexed reading's, word for word.
    for attestation, record in list(zip(attestations, records))[::97]:
        assert sbv._check_bitcoin_attestation(
            dict(attestation), headers, checkpoint, bits,
            target) == record


def test_a_failed_union_still_words_the_exact_span():
    headers = _chain()
    checkpoint = (100, headers[0]["hash"])
    bits = production_verifier.CHAIN_POW_LIMIT_BITS["regtest"]
    target = compact_target(bits)
    # One zeroed header far from the good attestation: the union
    # fails, concludes nothing, and the good span still checks;
    # the bad span's configuration error names its own span.
    headers[400] = parse_headers_file(
        [{"height": 500, "header_hex": "00" * 80}])[0]
    good = _attestation(150, headers, checked=True)
    bad = _attestation(590)
    index = _indexed(headers, checkpoint, [good, bad])
    record = sbv._check_bitcoin_attestation(
        dict(good), headers, checkpoint, bits, target, index=index)
    assert record["status"] == "checked"
    try:
        sbv._check_bitcoin_attestation(
            dict(bad), headers, checkpoint, bits, target, index=index)
    except production_verifier.VerifierConfigError as exc:
        assert "check over 100..596" in str(exc), exc
    else:
        raise AssertionError("a zeroed header checked as a chain")


def test_coverage_bisection_is_the_old_walk():
    headers = [h for h in _chain() if h["height"] not in (300, 301, 450)]
    index = sbv._HeaderIndex(headers)
    heights = {h["height"] for h in headers}
    for first in range(90, 620, 37):
        for last in range(first, 640, 53):
            expected = next(
                (h for h in range(first, last + 1)
                 if h not in heights), None)
            assert index.first_missing(first, last) == expected
    for first, last in ((-10, 5000), (0, 2016), (2016, 4032),
                        (2017, 4031), (100, 600)):
        assert list(sbv._boundary_heights(first, last)) == [
            h for h in range(first, last + 1)
            if h > 0 and h % 2016 == 0]


def test_junk_keys_and_oversized_hex_are_bounded_echoes():
    junk = {f"k{n}": 1 for n in range(50000)}
    junk["z" * 100000] = 1
    reason = production_verifier._shape_reason(
        junk, production_verifier._BUNDLE_KEYS)
    assert "unknown field(s)" in reason and "more" in reason
    assert len(reason) < 1000, reason
    # An ordinary handful prints as it always did.
    assert production_verifier._shape_reason(
        {"x": 1}, production_verifier._BUNDLE_KEYS) == \
        "bundle carries unknown field(s): 'x'"
    exact = production_verifier._canonical_hex_bytes
    assert exact("ab" * 32, 32) == bytes.fromhex("ab" * 32)
    for value in ("ab" * 100000, "AB" * 32, "ab " * 21 + "ab",
                  "ab" * 31, "zz" * 32, ""):
        assert exact(value, 32) is None, value[:20]
    # No exact size named: the whole text still decodes.
    assert exact("ab" * 1000) == bytes.fromhex("ab" * 1000)
