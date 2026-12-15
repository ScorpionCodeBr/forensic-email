"""Tests for the production verifier profile (round 132).

The profile exists so no caller can assemble a partial set of
production flags and read the result as a production pass: trust
roots are pinned out of band or the verifier refuses to run, the
bundle cannot supply them, headers come only from the verifier's
own SPV file, and every production check flag must be set.
"""

import contextlib
import copy
import io
import json
import os
import tempfile

from merkle_demo import merkle_proof
from production_verifier import (
    VerifierConfigError,
    main,
    parse_headers_file,
    parse_strict_json,
    verify_production_bundle,
)
from production_verifier import REGTEST_POW_LIMIT_BITS
from regtest_lab import LAB_HEADERS, REGTEST_BITS, run_lab

_LAB = None


def _lab():
    global _LAB
    if _LAB is None:
        _LAB = run_lab(privkey=0xBADA55, author_seed=b"\x09" * 32)
    return _LAB


def _bundle(out):
    return {
        "format": "cronohash-bundle/1",
        "body": out["body"],
        "headers": dict(LAB_HEADERS),
        "attachments_hex": [],
        "salt_hex": out["salt"].hex(),
        "author_signature_hex": out["signature"].hex(),
        "merkle_proof": [
            {"sibling": step["sibling"].hex(),
             "is_left": step["is_left"]}
            for step in merkle_proof([out["leaf"]], 0)],
        "anchor": copy.deepcopy(out["anchor"]),
        "freshness": copy.deepcopy(out["freshness"]),
        "claimed_send_time": out["claimed_send_time"],
    }


def _headers_file(out):
    return [{"height": block["height"],
             "header_hex": block["header_bytes"].hex()}
            for block in out["chain"].blocks]


def _verify(out, bundle=None, headers=None, **overrides):
    parsed = parse_headers_file(
        _headers_file(out) if headers is None else headers)
    args = dict(
        author_public_key=out["author_public_key"],
        checkpoint=(out["tip"], parsed[-1]["hash"]),
        chain_name="regtest")
    args.update(overrides)
    return verify_production_bundle(
        _bundle(out) if bundle is None else bundle, parsed, **args)


def test_production_profile_verifies_regtest_bundle_end_to_end():
    out = _lab()
    result = _verify(out)
    assert result["ok"], result
    assert result["production_profile"] == "regtest"
    for flag in ("author_signature_checked",
                 "freshness_checked_against_chain",
                 "anchor_checked_against_chain",
                 "anchor_real_tx_checked", "header_chain_checked",
                 "header_pow_checked", "difficulty_schedule_checked",
                 "checkpoint_checked", "chain_name_checked"):
        assert result[flag], flag


def test_missing_trust_roots_refuse_to_run():
    out = _lab()
    for overrides in ({"checkpoint": None},
                      {"author_public_key": b"\x00" * 31},
                      {"author_public_key": None},
                      {"chain_name": ""},
                      {"chain_name": "signet"},  # no baked profile
                      {"pow_limit_bits": 0x00800000}):  # negative target
        try:
            _verify(out, **overrides)
        except VerifierConfigError:
            continue
        raise AssertionError(f"accepted bad config {overrides}")


def test_bundle_cannot_supply_trust_roots():
    out = _lab()
    for key in ("author_public_key_hex", "checkpoint",
                "expected_chain", "pow_limit_bits",
                "require_real_anchor_tx"):
        bundle = _bundle(out)
        bundle[key] = "presenter-supplied"
        result = _verify(out, bundle=bundle)
        assert not result["ok"], key
        assert "trust root" in result["reason"], result


def test_bundle_shape_is_strict():
    out = _lab()
    bundle = _bundle(out)
    bundle["surprise"] = 1
    assert not _verify(out, bundle=bundle)["ok"]
    bundle = _bundle(out)
    del bundle["salt_hex"]
    assert not _verify(out, bundle=bundle)["ok"]
    bundle = _bundle(out)
    bundle["format"] = "cronohash-bundle/0"
    assert not _verify(out, bundle=bundle)["ok"]
    bundle = _bundle(out)
    bundle["salt_hex"] = bundle["salt_hex"].upper()
    assert not _verify(out, bundle=bundle)["ok"]


def test_headers_file_accepts_only_height_and_raw_bytes():
    out = _lab()
    entries = _headers_file(out)
    entries[0]["hash"] = "00" * 32  # stated field: never trusted
    try:
        parse_headers_file(entries)
    except VerifierConfigError:
        pass
    else:
        raise AssertionError("accepted stated header field")
    entries = _headers_file(out)
    entries[0]["header_hex"] = entries[0]["header_hex"][:100]
    try:
        parse_headers_file(entries)
    except VerifierConfigError:
        pass
    else:
        raise AssertionError("accepted short header")


def test_tampered_body_and_simulated_anchor_reject():
    out = _lab()
    bundle = _bundle(out)
    bundle["body"] += " (edited after issuance)"
    assert not _verify(out, bundle=bundle)["ok"]
    bundle = _bundle(out)
    del bundle["anchor"]["inclusion"]  # simulated anchor stand-in
    result = _verify(out, bundle=bundle)
    assert not result["ok"], result


def test_wrong_checkpoint_or_chain_rejects():
    out = _lab()
    parsed = parse_headers_file(_headers_file(out))
    result = _verify(out, checkpoint=(out["tip"], b"\x00" * 32))
    assert not result["ok"], result
    # Explicit operator-supplied limit lets signet run, and the
    # regtest bundle then fails chain identity, not configuration.
    result = _verify(out, chain_name="signet",
                     pow_limit_bits=REGTEST_BITS)
    assert not result["ok"], result
    assert parsed  # headers parsed independently of the verdict


def test_cli_exit_codes():
    out = _lab()
    parsed = parse_headers_file(_headers_file(out))
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path = os.path.join(tmp, "bundle.json")
        headers_path = os.path.join(tmp, "headers.json")
        with open(bundle_path, "w", encoding="utf-8") as handle:
            json.dump(_bundle(out), handle)
        with open(headers_path, "w", encoding="utf-8") as handle:
            json.dump(_headers_file(out), handle)
        argv = ["verify", "--bundle", bundle_path,
                "--headers", headers_path,
                "--author-key", out["author_public_key"].hex(),
                "--checkpoint",
                f"{out['tip']}:{parsed[-1]['hash'].hex()}",
                "--chain", "regtest"]
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert main(argv) == 0
        assert json.loads(stdout.getvalue())["ok"]

        bundle = _bundle(out)
        bundle["claimed_send_time"] -= 10 * 365 * 24 * 3600
        with open(bundle_path, "w", encoding="utf-8") as handle:
            json.dump(bundle, handle)
        with contextlib.redirect_stdout(io.StringIO()):
            assert main(argv) == 1  # backdated claim: verdict, not error

        bad = list(argv)
        bad[bad.index("--chain") + 1] = "signet"  # no --pow-limit-bits
        with contextlib.redirect_stderr(io.StringIO()):
            assert main(bad) == 2  # configuration error: no verdict


def test_duplicate_json_keys_reject_in_bundle_and_headers():
    # Round 139: plain json.load keeps the last duplicate key, so
    # a bundle file whose first "body" was tampered text verified
    # ok against the second, signed body -- a first-occurrence
    # reader of the same exhibit saw unverified content under the
    # ok verdict (RFC 8259 section 4: duplicate names are
    # unpredictable). Duplicate keys at any level, including a
    # unicode-escaped spelling, now reject; so do the non-JSON
    # constants NaN/Infinity.
    out = _lab()
    parsed = parse_headers_file(_headers_file(out))
    for text in ('{"body": "tampered", "body": "signed"}',
                 '{"headers": {"from": "a", "from": "b"}}',
                 '{"body": "signed", "bod\\u0079": "tampered"}',
                 '{"claimed_send_time": NaN}'):
        try:
            parse_strict_json(text)
        except ValueError:
            continue
        raise AssertionError(f"accepted {text!r}")
    assert parse_strict_json('{"body": "signed"}') == {"body": "signed"}
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path = os.path.join(tmp, "bundle.json")
        headers_path = os.path.join(tmp, "headers.json")
        bundle_text = json.dumps(_bundle(out))
        with open(bundle_path, "w", encoding="utf-8") as handle:
            handle.write('{"body": "tampered body first", '
                         + bundle_text[1:])
        with open(headers_path, "w", encoding="utf-8") as handle:
            json.dump(_headers_file(out), handle)
        argv = ["verify", "--bundle", bundle_path,
                "--headers", headers_path,
                "--author-key", out["author_public_key"].hex(),
                "--checkpoint",
                f"{out['tip']}:{parsed[-1]['hash'].hex()}",
                "--chain", "regtest"]
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert main(argv) == 1  # malformed bundle verdict
        verdict = json.loads(stdout.getvalue())
        assert not verdict["ok"]
        assert "duplicate" in verdict["reason"], verdict
        # The verifier's own headers file: duplicate key there is
        # a configuration error (exit 2), never a verdict.
        with open(bundle_path, "w", encoding="utf-8") as handle:
            handle.write(bundle_text)
        headers_text = json.dumps(_headers_file(out))
        with open(headers_path, "w", encoding="utf-8") as handle:
            handle.write('[{"height": 999999, ' + headers_text[2:])
        with contextlib.redirect_stderr(io.StringIO()):
            assert main(argv) == 2


def test_regtest_pow_limit_matches_lab_constant():
    assert REGTEST_POW_LIMIT_BITS == REGTEST_BITS
