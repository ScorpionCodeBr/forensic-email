"""cronohash.py anchor / anchor-upgrade, offline, calendars mocked.

No test here touches the network: the transport is injected through
``cronohash.main(..., transport=...)`` (the command line cannot set
it), and one test bans sockets outright while keygen, sign and
verify run.  The wire bytes come from the independent builder in
``test_ots_anchor.py``, so this file cannot agree with the client
on a shared mistake about the format.  The live measurement already
exists (OTS_ANCHOR.md, four calendars, pending); nothing is
submitted live again here.

What is being pinned is mostly honesty: only 32 bytes leave, they
are the signature-bound leaf and not the raw digest, confirmation
comes before any request, pending is never called proof, an
unchecked Bitcoin attestation is never called proof either, and a
receipt made for another digest is refused instead of displayed.
"""

import builtins
import contextlib
import hashlib
import io
import json
import socket
import tempfile
import urllib.request
from pathlib import Path

import cronohash
from test_cronohash_cli import MESSAGE
from test_ots_anchor import ALICE, BOB, FINNEY, SHA256, append, bitcoin, \
    pending_proof

CALENDARS = ["--calendar", ALICE, "--calendar", FINNEY]


def _run(argv, transport=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(err):
        code = cronohash.main(argv, transport=transport)
    return code, out.getvalue() + err.getvalue()


def _signed(tmp, name="m"):
    tmp = Path(tmp)
    (tmp / f"{name}.eml").write_bytes(MESSAGE)
    if not (tmp / "key.json").exists():
        code, text = _run(["keygen", "--out", str(tmp / "key.json")])
        assert code == 0, text
    code, text = _run(["sign", str(tmp / f"{name}.eml"),
                       "--key", str(tmp / "key.json")])
    assert code == 0, text
    bundle = tmp / f"{name}.eml.cronohash.json"
    return bundle, json.loads(bundle.read_text(encoding="utf-8"))


def _leaf(bundle):
    return hashlib.sha256(bytes.fromhex(bundle["digest_hex"])
                          + bytes.fromhex(bundle["signature_hex"])).digest()


class Transport:
    """Records every request; answers by URL, or by a handler."""

    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def __call__(self, method, url, body, timeout):
        self.calls.append((method, url, body))
        return self.handler(method, url, body)


def _pending_calendars():
    def handler(method, url, body):
        assert method == "POST" and url.endswith("/digest"), url
        return 200, pending_proof(url[:-len("/digest")])
    return Transport(handler)


def _anchored(tmp):
    bundle_path, bundle = _signed(tmp)
    transport = _pending_calendars()
    code, text = _run(["anchor", str(bundle_path), "--yes", *CALENDARS],
                      transport)
    assert code == 0, text
    return bundle_path, bundle, transport, text


def test_anchor_sends_only_the_signature_bound_leaf_and_says_so_first():
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path, bundle, transport, text = _anchored(tmp)
        # The disclosure names the bytes, the destinations and the
        # leak that remains, before any of it happens.
        for needle in ("What will leave this machine, exactly",
                       "32 bytes: SHA-256(digest || signature)",
                       "What will NOT leave", ALICE, FINNEY,
                       "your IP address", "PENDING promise",
                       "Pending is not proof of time"):
            assert needle in text, needle
        # Exactly one request per calendar, 32 bytes each: the
        # signature-bound leaf of ARCHITECTURE.md section 5.1, never
        # the raw digest a later-obtained key could sign, and never
        # the salt, the signature or a byte of the message.
        assert len(transport.calls) == 2
        for _method, _url, body in transport.calls:
            assert body == _leaf(bundle) and len(body) == 32
            assert body != bytes.fromhex(bundle["digest_hex"])
        sidecar = Path(str(bundle_path) + ".ots.json")
        document = json.loads(sidecar.read_text(encoding="utf-8"))
        assert document["bundle_digest_hex"] == bundle["digest_hex"]
        assert document["commitment_hex"] == _leaf(bundle).hex()
        # The bundle itself was not edited: an old bundle, or this
        # one without its sidecar, is the same file it always was.
        assert json.loads(bundle_path.read_text(encoding="utf-8")) == bundle

        code, text = _run(["verify", str(Path(tmp) / "m.eml"),
                           str(bundle_path)])
        assert code == 0, text
        assert "PENDING -- a calendar promise, NOT proof of time" in text
        assert "Possession is not identity" in text
        assert "anchored" not in text.lower().replace(
            "after anchoring", ""), text
        # Judging the signature alone stays possible, and honest.
        code, text = _run(["verify", str(Path(tmp) / "m.eml"),
                           str(bundle_path), "--no-anchor"])
        assert code == 0 and "no proof of time" in text
        assert "PENDING" not in text


def test_no_confirmation_no_request():
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path, _bundle = _signed(tmp)
        for answer in ("no", "", EOFError):
            transport = _pending_calendars()
            original = builtins.input

            def fake(_prompt="", answer=answer):
                if answer is EOFError:
                    raise EOFError
                return answer

            builtins.input = fake
            try:
                code, text = _run(["anchor", str(bundle_path),
                                   *CALENDARS], transport)
            finally:
                builtins.input = original
            assert code == 2, text
            assert "nothing was sent" in text
            assert transport.calls == []       # not one byte left
        assert not Path(str(bundle_path) + ".ots.json").exists()


def test_upgrade_waits_then_reports_an_unchecked_block_not_a_proof():
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path, _bundle, _t, _text = _anchored(tmp)

        # Batch not mined yet: 404 keeps the promise, exit 0, and the
        # output says waiting proves and disproves nothing.
        transport = Transport(lambda m, u, b: (404, b""))
        code, text = _run(["anchor-upgrade", str(bundle_path), "--yes"],
                          transport)
        assert code == 0 and "Still pending" in text, text
        assert all(body is None for _m, _u, body in transport.calls)
        assert all("/timestamp/" in url for _m, url, _b in transport.calls)

        # Hours later the calendars return a path ending in a height.
        def mined(method, url, body):
            assert method == "GET"
            return 200, append(b"87654321") + SHA256 + bitcoin(912345)

        code, text = _run(["upgrade", str(bundle_path), "--yes"],
                          Transport(mined))
        assert code == 0, text
        code, text = _run(["verify", str(Path(tmp) / "m.eml"),
                           str(bundle_path)])
        assert code == 0, text
        assert "BITCOIN ATTESTATION PRESENT, BLOCK NOT CHECKED" in text
        assert "912345" in text
        # The sentence this integration exists not to cross: no header
        # was checked here, so no time is declared proved, and even a
        # checked block gives no later than, a window, not an instant.
        assert "not yet proof of time in this tool" in text
        assert "no later than the block" in text
        assert "production_verifier.py verify-signed" in text
        assert "When it was signed, yet" in text


def test_a_receipt_for_another_digest_is_refused():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle_path, _bundle, _t, _text = _anchored(tmp)
        sidecar = Path(str(bundle_path) + ".ots.json")
        honest = sidecar.read_text(encoding="utf-8")

        # A second signing of the same message has another salt,
        # digest and signature; the first receipt beside it must not
        # lend it a time claim.
        other_path, _other = _signed(tmp, "n")
        Path(str(other_path) + ".ots.json").write_text(honest,
                                                       encoding="utf-8")
        code, text = _run(["verify", str(tmp / "n.eml"), str(other_path)])
        assert code == 1 and "different bundle digest" in text, text

        # Editing the labels does not help: the commitment is
        # recomputed from the bundle, and the proof bytes are replayed
        # from it, so a rewritten receipt digest is caught too.
        for edit in (
                lambda d: d.update(commitment_hex="00" * 32),
                lambda d: d["receipt"].update(digest_hex="00" * 32),
                lambda d: d.update(commitment="the raw digest"),
                lambda d: d["receipt"]["calendars"][0].update(
                    proof_b64="AAAA"),
                lambda d: d["receipt"].update(failures="boom"),
                lambda d: d["receipt"].update(calendars=["boom"])):
            document = json.loads(honest)
            edit(document)
            sidecar.write_text(json.dumps(document), encoding="utf-8")
            code, text = _run(["verify", str(tmp / "m.eml"),
                               str(bundle_path)])
            assert code == 1, text
            assert "signature itself verifies" in text
        sidecar.write_text(honest, encoding="utf-8")
        code, _text = _run(["verify", str(tmp / "m.eml"), str(bundle_path)])
        assert code == 0


def test_keygen_sign_and_verify_touch_no_network():
    def banned(*_args, **_kwargs):
        raise AssertionError("a socket was opened")

    saved = (socket.socket, socket.create_connection,
             urllib.request.urlopen)
    socket.socket = socket.create_connection = banned
    urllib.request.urlopen = banned
    try:
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path, _bundle = _signed(tmp)
            code, text = _run(["verify", str(Path(tmp) / "m.eml"),
                               str(bundle_path)])
            assert code == 0 and "no proof of time" in text
            code, _text = _run(["public-key", "--key",
                                str(Path(tmp) / "key.json")])
            assert code == 0
            # Checking a receipt is offline too: the proof bytes are
            # replayed from the sidecar, no calendar is asked.
            code, _text = _run(["anchor", str(bundle_path), "--yes",
                                *CALENDARS], _pending_calendars())
            assert code == 0
            code, text = _run(["verify", str(Path(tmp) / "m.eml"),
                               str(bundle_path)])
            assert code == 0 and "PENDING" in text
    finally:
        (socket.socket, socket.create_connection,
         urllib.request.urlopen) = saved


def test_refusals_before_and_around_the_network_are_sentences():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle_path, bundle = _signed(tmp)

        code, text = _run(["anchor-upgrade", str(bundle_path), "--yes"],
                          _pending_calendars())
        assert code == 2 and "no anchor receipt" in text

        # A bundle whose signature does not verify is not submitted.
        broken = dict(bundle, signature_hex="00" * 64)
        (tmp / "broken.json").write_text(json.dumps(broken),
                                         encoding="utf-8")
        transport = _pending_calendars()
        code, text = _run(["anchor", str(tmp / "broken.json"), "--yes"],
                          transport)
        assert code == 2 and "nothing here worth anchoring" in text
        assert transport.calls == []

        # alice and bob are one operator: the receipt is kept, named
        # partial, and the exit code does not call it a submission
        # that met the rule.
        code, text = _run(["anchor", str(bundle_path), "--yes",
                           "--calendar", ALICE, "--calendar", BOB],
                          _pending_calendars())
        assert code == 1, text
        assert "does NOT meet the two-independent-calendars rule" in text
        assert Path(str(bundle_path) + ".ots.json").exists()

        # And an existing receipt is not silently replaced.
        transport = _pending_calendars()
        code, text = _run(["anchor", str(bundle_path), "--yes",
                           *CALENDARS], transport)
        assert code == 2 and "already exists" in text
        assert transport.calls == []
