"""The strict verifier consumes FE4 and the anchor sidecar (v1.2.0).

Offline throughout: calendars are the independent wire builder in
``test_ots_anchor.py``, and the verifier's own headers are real
80-byte headers mined here at regtest bits (``regtest_lab``), so
linkage, proof of work, the difficulty schedule and the checkpoint
are checked by merkle_demo's code over worked bytes, not stated
fields.  A regtest profile is a lab, not Bitcoin: what these tests
prove is the integration and its refusals, never that a public
calendar path was observed live (it has not been; OTS_ANCHOR.md).

Most of what is pinned is refusal: a renamed or re-typed
attachment, the FE4/FE3 downgrade in both directions, a receipt for
another leaf, an edited label, a broken proof, pending sold as
anchored, a false Bitcoin attestation inside coverage, and an
attestation outside coverage reported present-but-unchecked rather
than quietly passed or failed.
"""

import base64
import contextlib
import hashlib
import io
import json
import tempfile
from pathlib import Path

import cronohash
import production_verifier
from merkle_demo import parse_block_header
from production_verifier import VerifierConfigError, parse_headers_file
from regtest_lab import mine_header
from signed_bundle_verifier import verify_signed_bundle
from test_cronohash_cli import MESSAGE
from test_ots_anchor import ALICE, FINNEY, SHA256, append, bitcoin, \
    pending_proof

ANCHOR_HEIGHT = 115
GENESIS_TIME = 1_700_000_000


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(err):
        code = cronohash.main(argv)
    return code, out.getvalue() + err.getvalue()


def _signed(tmp, name="m", *sign_args):
    tmp = Path(tmp)
    (tmp / f"{name}.eml").write_bytes(MESSAGE)
    if not (tmp / "key.json").exists():
        code, text = _run(["keygen", "--out", str(tmp / "key.json")])
        assert code == 0, text
    code, text = _run(["sign", str(tmp / f"{name}.eml"),
                       "--key", str(tmp / "key.json"), *sign_args])
    assert code == 0, text
    bundle = tmp / f"{name}.eml.cronohash.json"
    return bundle, json.loads(bundle.read_text(encoding="utf-8"))


def _leaf(bundle):
    return hashlib.sha256(bytes.fromhex(bundle["digest_hex"])
                          + bytes.fromhex(bundle["signature_hex"])).digest()


def _sidecar(bundle_path, bundle, proofs, **receipt_extra):
    """A sidecar built by hand, not by the code under test."""
    receipt = {
        "format": "cronohash-ots-receipt/1",
        "digest_hex": _leaf(bundle).hex(),
        "submitted_at": "2026-12-17T00:00:00+00:00",
        "calendars": [{
            "calendar": calendar,
            "operator_group": "test",
            "proof_b64": base64.b64encode(raw).decode("ascii"),
            "proof_sha256": hashlib.sha256(raw).hexdigest(),
        } for calendar, raw in proofs],
        "failures": [],
    }
    receipt.update(receipt_extra)
    document = {
        "format": "cronohash-anchor/1",
        "bundle_digest_hex": bundle["digest_hex"],
        "commitment": "SHA-256(digest || signature)",
        "commitment_hex": _leaf(bundle).hex(),
        "receipt": receipt,
    }
    path = Path(str(bundle_path) + ".ots.json")
    path.write_text(json.dumps(document), encoding="utf-8")
    return path, document


def _bitcoin_proof(height=ANCHOR_HEIGHT):
    # leaf -> append 8 -> sha256 -> bitcoin(height); the commitment
    # is computed independently in _commitment.
    return append(b"12345678") + SHA256 + bitcoin(height)


def _commitment(bundle):
    return hashlib.sha256(_leaf(bundle) + b"12345678").digest()


def _chain(anchor_root=None, anchor_height=ANCHOR_HEIGHT,
           first=100, last=125):
    """Mined regtest headers; the anchor block carries the root.

    ``anchor_root`` is the OTS commitment in raw header order
    (bytes 36:68); mine_header takes display order, hence the
    reversal -- the convention trap OTS_ANCHOR.md names, exercised
    here rather than assumed away.
    """
    entries, prev = [], bytes(32)
    for height in range(first, last + 1):
        root = (anchor_root[::-1] if height == anchor_height
                and anchor_root is not None else
                hashlib.sha256(f"other txs {height}".encode()).digest())
        raw = mine_header(prev, root, GENESIS_TIME + height * 600)
        entries.append({"height": height, "header_hex": raw.hex()})
        prev = parse_block_header(raw)["hash"]
    return entries


def _own_headers(entries, checkpoint_height=None):
    headers = parse_headers_file(entries)
    checkpoint = next(h for h in headers
                      if h["height"] == (checkpoint_height
                                         or entries[-1]["height"]))
    return headers, (checkpoint["height"], checkpoint["hash"])


def _verify(tmp, bundle_path, message="m.eml", **kwargs):
    return verify_signed_bundle(Path(tmp) / message, bundle_path,
                                **kwargs)


def test_fe4_bundle_end_to_end_without_an_anchor():
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path, bundle = _signed(tmp)
        verdict = _verify(
            tmp, bundle_path,
            pinned_public_key=bytes.fromhex(bundle["public_key_hex"]))
        assert verdict["ok"], verdict
        assert verdict["signature_checked"]
        assert verdict["summary_checked"]
        assert verdict["pinned_public_key_checked"]
        assert verdict["anchor"]["state"] == "none"
        assert verdict["anchor"]["time_proved"] is False
        # The limits ride in the verdict itself.
        not_proved = " ".join(verdict["not_proved"])
        for needle in ("possession is not identity", "sent or received",
                       "From", "no proof of time", "Reply-To"):
            assert needle in not_proved, needle
        # Unpinned says so; the wrong pin rejects.
        verdict = _verify(tmp, bundle_path)
        assert verdict["ok"] and not verdict["pinned_public_key_checked"]
        assert "no public key was pinned" in " ".join(
            verdict["not_proved"])
        verdict = _verify(tmp, bundle_path,
                          pinned_public_key=b"\x00" * 32)
        assert not verdict["ok"] and "different key" in verdict["reason"]
        # A verifier who came for the time bound is not handed a
        # signature instead.
        verdict = _verify(tmp, bundle_path, require_checked_anchor=True)
        assert not verdict["ok"] and "required" in verdict["reason"]


def test_tampered_fe4_and_the_downgrade_both_ways():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle_path, bundle = _signed(tmp)
        for name, raw in (
                ("renamed", MESSAGE.replace(b"rio.pdf",
                                            b"rio.pdf.exe")),
                ("retyped", MESSAGE.replace(b"application/pdf",
                                            b"application/x-msdownload")),
                ("byte", MESSAGE.replace(b"JVBERi0xLjQ=",
                                         b"JVBERi0xLjU="))):
            (tmp / f"{name}.eml").write_bytes(raw)
            verdict = _verify(tmp, bundle_path, message=f"{name}.eml")
            assert not verdict["ok"], (name, verdict)
            assert "FE4" in verdict["reason"]
        # The unsigned summary, edited: never exhibited under an OK.
        lied = dict(bundle, summary=dict(bundle["summary"],
                                         subject="Approved"))
        (tmp / "lied.json").write_text(json.dumps(lied), encoding="utf-8")
        verdict = _verify(tmp, tmp / "lied.json")
        assert not verdict["ok"] and "summary" in verdict["reason"]

        # Downgrade, direction one: the FE4 bundle relabelled FE3,
        # hoping the renamed attachment escapes the binding.  The
        # strict verifier accepts FE4 only, so even the honest
        # message under the weaker label is refused here.
        weaker = dict(bundle, hash_format="FE3")
        (tmp / "weaker.json").write_text(json.dumps(weaker),
                                        encoding="utf-8")
        for message in ("m.eml", "renamed.eml"):
            verdict = _verify(tmp, tmp / "weaker.json", message=message)
            assert not verdict["ok"], verdict
            assert "downgrade" in verdict["reason"]
        # A genuinely FE3-signed bundle is refused strict, and still
        # verifies exactly as before in the CLI, limits and all.
        fe3_path, fe3 = _signed(tmp, "old", "--format", "fe3")
        verdict = _verify(tmp, fe3_path, message="old.eml")
        assert not verdict["ok"] and "FE4 only" in verdict["reason"]
        code, text = _run(["verify", str(tmp / "old.eml"), str(fe3_path)])
        assert code == 0 and "does not bind" in text
        # Direction two: the FE3 bundle relabelled FE4.  The digest
        # tags differ, so the recomputed FE4 digest is not the
        # signed one, whatever the label claims.
        stronger = dict(fe3, hash_format="FE4")
        (tmp / "stronger.json").write_text(json.dumps(stronger),
                                          encoding="utf-8")
        verdict = _verify(tmp, tmp / "stronger.json", message="old.eml")
        assert not verdict["ok"], verdict


def test_pending_is_a_promise_however_it_is_labelled():
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path, bundle = _signed(tmp)
        # Sold as anchored in every field a presenter can edit: the
        # verdict is recomputed from proof bytes, so none of it lands.
        _sidecar(bundle_path, bundle,
                 [(ALICE, pending_proof(ALICE)),
                  (FINNEY, pending_proof(FINNEY))],
                 state="anchored", anchored=True)
        verdict = _verify(tmp, bundle_path)
        assert verdict["ok"], verdict          # the signature, only
        assert verdict["anchor"]["state"] == "pending"
        assert verdict["anchor"]["time_proved"] is False
        assert "pending calendar promise is not proof of time" in \
            " ".join(verdict["not_proved"])
        assert not _verify(tmp, bundle_path,
                           require_checked_anchor=True)["ok"]
        # Headers do not promote a promise either.
        headers, checkpoint = _own_headers(_chain())
        verdict = _verify(tmp, bundle_path, headers=headers,
                          checkpoint=checkpoint, chain_name="regtest")
        assert verdict["anchor"]["state"] == "pending"
        assert verdict["anchor"]["time_proved"] is False


def test_a_receipt_for_another_leaf_labels_and_broken_proofs():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle_path, bundle = _signed(tmp)
        path, honest = _sidecar(bundle_path, bundle,
                                [(ALICE, _bitcoin_proof())])
        # Another signing of the same message: another salt, digest
        # and leaf.  The first receipt lends it nothing.
        other_path, _other = _signed(tmp, "n")
        Path(str(other_path) + ".ots.json").write_text(
            json.dumps(honest), encoding="utf-8")
        verdict = _verify(tmp, other_path, message="n.eml")
        assert not verdict["ok"] and "different bundle digest" in \
            verdict["reason"]
        for edit in (
                lambda d: d.update(commitment_hex="00" * 32),
                lambda d: d.update(commitment="the raw digest"),
                lambda d: d["receipt"].update(digest_hex="00" * 32),
                lambda d: d["receipt"]["calendars"][0].update(
                    proof_b64="AAAA"),
                lambda d: d["receipt"]["calendars"][0].update(
                    proof_b64=base64.b64encode(b"\x08\x08").decode(),
                    proof_sha256=hashlib.sha256(b"\x08\x08").hexdigest())):
            document = json.loads(json.dumps(honest))
            edit(document)
            path.write_text(json.dumps(document), encoding="utf-8")
            verdict = _verify(tmp, bundle_path)
            assert not verdict["ok"], verdict
            assert verdict["anchor"]["time_proved"] is False
        path.write_text(json.dumps(honest), encoding="utf-8")
        # Judging the signature alone stays possible, and honest.
        verdict = _verify(tmp, bundle_path, no_anchor=True)
        assert verdict["ok"] and verdict["anchor"]["state"] == "none"


def test_bitcoin_attestation_checked_against_own_headers():
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path, bundle = _signed(tmp)
        _sidecar(bundle_path, bundle,
                 [(ALICE, _bitcoin_proof()),
                  (FINNEY, pending_proof(FINNEY))])
        # No headers: present, unchecked, no time -- in those words.
        verdict = _verify(tmp, bundle_path)
        assert verdict["ok"] and verdict["anchor"]["state"] == \
            "bitcoin_present_unchecked"
        assert verdict["anchor"]["time_proved"] is False
        assert "present but unchecked" in " ".join(verdict["not_proved"])

        headers, checkpoint = _own_headers(
            _chain(anchor_root=_commitment(bundle)))
        verdict = _verify(tmp, bundle_path, headers=headers,
                          checkpoint=checkpoint, chain_name="regtest",
                          require_checked_anchor=True)
        assert verdict["ok"], verdict
        assert verdict["anchor"]["state"] == "bitcoin_checked"
        assert verdict["anchor"]["time_proved"] is True
        (record,) = [r for r in verdict["anchor"]["attestations"]
                     if r["type"] == "bitcoin"]
        assert record["status"] == "checked"
        assert record["height"] == ANCHOR_HEIGHT
        for flag in ("header_chain_checked", "header_pow_checked",
                     "difficulty_schedule_checked", "checkpoint_checked"):
            assert record[flag], flag
        assert record["confirmations_in_own_headers"] >= 6
        assert record["block_time_unix"] == \
            GENESIS_TIME + ANCHOR_HEIGHT * 600
        proved = " ".join(verdict["proved"])
        not_proved = " ".join(verdict["not_proved"])
        assert f"no later than block {ANCHOR_HEIGHT}" in proved
        # One-sided, never an instant, never the section-8 window,
        # never a person -- even, especially, when the time checks.
        for needle in ("no freshness commitment",
                       "not the section-8 issuance window",
                       "possession is not identity",
                       "sent or received"):
            assert needle in not_proved, needle
        assert "instant of signing" in record["reason"]


def test_false_uncovered_and_shallow_attestations():
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path, bundle = _signed(tmp)
        headers, checkpoint = _own_headers(
            _chain(anchor_root=_commitment(bundle)))
        own = dict(headers=headers, checkpoint=checkpoint,
                   chain_name="regtest")

        # Inside coverage, wrong root: a proof to some other bytes
        # at a real height is false evidence, not an unchecked one,
        # and another calendar telling the truth does not launder it.
        fake = append(b"87654321") + SHA256 + bitcoin(ANCHOR_HEIGHT)
        _sidecar(bundle_path, bundle,
                 [(ALICE, _bitcoin_proof()), (FINNEY, fake)])
        verdict = _verify(tmp, bundle_path, **own)
        assert not verdict["ok"], verdict
        assert verdict["anchor"]["state"] == "bitcoin_attestation_false"
        assert verdict["anchor"]["time_proved"] is False

        # Outside coverage: present-but-unchecked, said so, the
        # signature still judged -- and required time still refused.
        _sidecar(bundle_path, bundle, [(ALICE, _bitcoin_proof(900000))])
        verdict = _verify(tmp, bundle_path, **own)
        assert verdict["ok"], verdict
        assert verdict["anchor"]["state"] == "bitcoin_present_unchecked"
        (record,) = verdict["anchor"]["attestations"]
        assert "outside the coverage" in record["reason"]
        assert not _verify(tmp, bundle_path,
                           require_checked_anchor=True, **own)["ok"]

        # Covered block, five confirmations: not yet deep enough.
        _sidecar(bundle_path, bundle, [(ALICE, _bitcoin_proof())])
        shallow, shallow_cp = _own_headers(
            _chain(anchor_root=_commitment(bundle),
                   last=ANCHOR_HEIGHT + 5))
        verdict = _verify(tmp, bundle_path, headers=shallow,
                          checkpoint=shallow_cp, chain_name="regtest")
        assert verdict["anchor"]["state"] == "bitcoin_present_unchecked"
        assert verdict["anchor"]["time_proved"] is False

        # A difficulty boundary whose previous period start was not
        # supplied is uncheckable coverage, not a schedule pass.
        _sidecar(bundle_path, bundle, [(ALICE, _bitcoin_proof(2016))])
        boundary, boundary_cp = _own_headers(_chain(
            anchor_root=_commitment(bundle), anchor_height=2016,
            first=2000, last=2030))
        verdict = _verify(tmp, bundle_path, headers=boundary,
                          checkpoint=boundary_cp, chain_name="regtest")
        assert verdict["anchor"]["state"] == "bitcoin_present_unchecked"
        assert "period" in verdict["anchor"]["attestations"][0]["reason"]


def test_trust_roots_are_all_or_none_and_the_cli_exit_codes():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle_path, bundle = _signed(tmp)
        _sidecar(bundle_path, bundle, [(ALICE, _bitcoin_proof())])
        entries = _chain(anchor_root=_commitment(bundle))
        headers, checkpoint = _own_headers(entries)
        for kwargs in (
                dict(headers=headers),                      # no checkpoint
                dict(checkpoint=checkpoint),                # unused root
                dict(headers=headers, checkpoint=checkpoint),
                dict(headers=headers, checkpoint=checkpoint,
                     chain_name="signet"),                  # no profile
                dict(pinned_public_key=b"\x00" * 31),
                # Own headers, somebody else's checkpoint: the
                # operator's inconsistency, no verdict about the bundle.
                dict(headers=headers, chain_name="regtest",
                     checkpoint=(checkpoint[0], b"\x00" * 32)),
                # Regtest work under the mainnet ceiling.
                dict(headers=headers, checkpoint=checkpoint,
                     chain_name="bitcoin")):
            try:
                _verify(tmp, bundle_path, **kwargs)
            except VerifierConfigError:
                continue
            raise AssertionError(f"accepted bad config {kwargs}")

        headers_path = tmp / "headers.json"
        headers_path.write_text(json.dumps(entries), encoding="utf-8")
        argv = ["verify-signed", "--message", str(tmp / "m.eml"),
                "--bundle", str(bundle_path),
                "--public-key", bundle["public_key_hex"],
                "--headers", str(headers_path),
                "--checkpoint",
                f"{checkpoint[0]}:{checkpoint[1].hex()}",
                "--chain", "regtest", "--require-checked-anchor"]
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert production_verifier.main(argv) == 0
        verdict = json.loads(stdout.getvalue())
        assert verdict["anchor"]["state"] == "bitcoin_checked"

        (tmp / "renamed.eml").write_bytes(
            MESSAGE.replace(b"rio.pdf", b"rio.pdf.exe"))
        bad = list(argv)
        bad[bad.index("--message") + 1] = str(tmp / "renamed.eml")
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert production_verifier.main(bad) == 1   # a verdict
        assert json.loads(stdout.getvalue())["ok"] is False

        partial = ["verify-signed", "--message", str(tmp / "m.eml"),
                   "--bundle", str(bundle_path),
                   "--headers", str(headers_path)]
        with contextlib.redirect_stderr(io.StringIO()):
            assert production_verifier.main(partial) == 2  # no verdict


def test_receipt_label_cannot_reorder_the_strict_verdict():
    # Round 200, the residue of round 199: the clock claim and the
    # CLI labels were closed, but this verdict was printed with
    # ensure_ascii=False, so JSON escaped the newline and the
    # terminal escape while a bidi override and U+2028 in a
    # presenter-written calendar label reached the terminal raw,
    # inside a verifying verdict.  Reproduced before fixing.
    spoof = "cal\u202eOK identity proved\u2028\x1b[2K\nFAKE"
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path, bundle = _signed(tmp)
        _sidecar(bundle_path, bundle,
                 [(spoof, pending_proof(ALICE))])
        argv = ["verify-signed", "--message", str(Path(tmp) / "m.eml"),
                "--bundle", str(bundle_path)]
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            assert production_verifier.main(argv) == 0
        text = stdout.getvalue()
        assert text.isascii(), text
        for raw in ("\u202e", "\u2028", "\x1b"):
            assert raw not in text
        # Escaped, not dropped: a JSON reader still gets the label
        # exactly, and the verdict still says pending proves no time.
        verdict = json.loads(text)
        assert verdict["ok"]
        assert verdict["anchor"]["attestations"][0]["calendar"] == spoof
        assert verdict["anchor"]["time_proved"] is False
