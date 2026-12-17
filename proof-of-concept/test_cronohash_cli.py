"""cronohash.py as a person uses it: keygen, sign, verify, tamper.

Subprocess tests over a real .eml in a temporary directory, because
the command a first-time user touches is the surface that has to
work -- including its refusals, which must be sentences, not
tracebacks, and its honesty about what a signature does not prove.
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

MESSAGE = (b"From: Alice <alice@example.org>\r\n"
           b"To: bob@example.org\r\n"
           b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
           b"Subject: Invoice\r\n"
           b"MIME-Version: 1.0\r\n"
           b"Content-Type: multipart/mixed; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
           b"See attached.\r\n"
           b"--B\r\nContent-Type: application/pdf\r\n"
           b"Content-Disposition: attachment; "
           b"filename*=UTF-8''relat%C3%B3rio.pdf\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\n"
           b"JVBERi0xLjQ=\r\n--B--\r\n")


def _run(cwd, *args):
    return subprocess.run(
        [sys.executable, str(HERE / "cronohash.py"), *args],
        capture_output=True, text=True, timeout=120, cwd=cwd)


def _signed(directory, *sign_args):
    directory = Path(directory)
    (directory / "m.eml").write_bytes(MESSAGE)
    r = _run(directory, "keygen")
    assert r.returncode == 0, r.stderr
    r = _run(directory, "sign", "m.eml", *sign_args)
    assert r.returncode == 0, r.stderr
    return r


def test_sign_your_own_email_end_to_end():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        r = _signed(tmp)
        assert "relatório.pdf" in r.stdout
        if os.name != "nt":
            mode = stat.S_IMODE((tmp / "cronohash-key.json").stat()
                                 .st_mode)
            assert mode == 0o600, oct(mode)
        bundle = json.loads((tmp / "m.eml.cronohash.json")
                            .read_text(encoding="utf-8"))
        assert bundle["hash_format"] == "FE4"
        assert len(bundle["salt_hex"]) == 64
        assert bundle["summary"]["parts"][1]["filename"] \
            == "relatório.pdf"

        r = _run(tmp, "verify", "m.eml", "m.eml.cronohash.json")
        assert r.returncode == 0, r.stdout + r.stderr
        assert "OK" in r.stdout
        # The limits are in the verdict, not in a footnote elsewhere.
        assert "Possession is not identity" in r.stdout
        assert "no proof of time" in r.stdout
        assert "did not pin a public key" in r.stdout

        r = _run(tmp, "verify", "m.eml", "m.eml.cronohash.json",
                 "--public-key", bundle["public_key_hex"])
        assert r.returncode == 0, r.stdout
        r = _run(tmp, "verify", "m.eml", "m.eml.cronohash.json",
                 "--public-key", "00" * 32)
        assert r.returncode == 1 and "different" in r.stdout


def test_tampering_fails_by_name_by_byte_and_by_summary():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        _signed(tmp)
        bundle_path = tmp / "m.eml.cronohash.json"

        renamed = MESSAGE.replace(b"rio.pdf", b"rio.pdf.exe")
        (tmp / "renamed.eml").write_bytes(renamed)
        r = _run(tmp, "verify", "renamed.eml",
                 "m.eml.cronohash.json")
        assert r.returncode == 1, r.stdout
        assert "FAILED" in r.stdout and "name" in r.stdout

        # One byte of the attachment.
        (tmp / "byte.eml").write_bytes(
            MESSAGE.replace(b"JVBERi0xLjQ=", b"JVBERi0xLjU="))
        r = _run(tmp, "verify", "byte.eml", "m.eml.cronohash.json")
        assert r.returncode == 1, r.stdout

        # The readable summary is not signed, so the verifier
        # recomputes it: an altered description fails, it is never
        # exhibited under an OK.
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        bundle["summary"]["subject"] = "Approved by everyone"
        (tmp / "lied.json").write_text(json.dumps(bundle),
                                       encoding="utf-8")
        r = _run(tmp, "verify", "m.eml", "lied.json")
        assert r.returncode == 1 and "summary" in r.stdout

        # A duplicate JSON key is two bundles in one file.
        text = bundle_path.read_text(encoding="utf-8")
        (tmp / "dup.json").write_text(
            text.replace('"hash_format": "FE4"',
                         '"hash_format": "FE3", '
                         '"hash_format": "FE4"'), encoding="utf-8")
        r = _run(tmp, "verify", "m.eml", "dup.json")
        assert r.returncode == 1, r.stdout


def test_fe3_option_warns_and_still_does_not_bind_the_name():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        r = _signed(tmp, "--format", "fe3")
        assert "Warning" in r.stdout and "invoice.pdf.exe" in r.stdout
        (tmp / "renamed.eml").write_bytes(
            MESSAGE.replace(b"rio.pdf", b"rio.pdf.exe"))
        r = _run(tmp, "verify", "renamed.eml",
                 "m.eml.cronohash.json")
        # Honest, not hidden: the old format verifies the rename,
        # and the verdict itself says names are not bound.
        assert r.returncode == 0, r.stdout
        assert "does not bind attachment names" in r.stdout


def test_refusals_are_sentences_not_tracebacks():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        _signed(tmp)
        cases = [
            (("keygen",), 2, "will not be overwritten"),
            (("sign", "m.eml"), 2, "already exists"),
            (("sign", "nope.eml"), 2, "not found"),
            (("verify", "m.eml", "nope.json"), 2, "not found"),
            (("verify", "m.eml", "m.eml.cronohash.json",
              "--public-key", "zz"), 2, "not valid hex"),
        ]
        (tmp / "html.eml").write_bytes(
            b"From: a@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
            b"Content-Type: text/html\r\n\r\n<p>hi</p>\r\n")
        cases.append((("sign", "html.eml"), 2, "cannot be signed"))
        for args, code, needle in cases:
            r = _run(tmp, *args)
            assert r.returncode == code, (args, r.stdout, r.stderr)
            assert needle in r.stdout + r.stderr, (args, r.stderr)
            assert "Traceback" not in r.stdout + r.stderr


def test_help_shows_the_whole_path():
    r = _run(HERE, "--help")
    assert r.returncode == 0
    for word in ("keygen", "sign", "verify", "anchor", "possession"):
        assert word in r.stdout
    r = _run(HERE, "verfy")
    assert r.returncode == 2
    # One release number, in the tool and in ../VERSION, or neither
    # can be believed.
    r = _run(HERE, "--version")
    assert r.returncode == 0
    assert r.stdout.strip() == "cronohash.py " + \
        (HERE.parent / "VERSION").read_text(encoding="utf-8").strip()


def test_presenter_text_cannot_speak_in_the_verdicts_voice():
    # Round 199: the unsigned clock claim was printed verbatim inside
    # the verdict, so a rewritten bundle printed a second, false
    # "OK: identity proved" line (newline + terminal escape) under
    # a real verification.  Receipt labels had the same surface.
    sys.path.insert(0, str(HERE))
    import cronohash
    shown = cronohash._safe_display(
        "cal\nOK: anchored\x1b[2K\u202e" + "x" * 500)
    assert "\n" not in shown and "\x1b" not in shown
    assert "\u202e" not in shown and len(shown) <= 203
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        _signed(tmp)
        path = tmp / "m.eml.cronohash.json"
        honest = json.loads(path.read_text(encoding="utf-8"))
        r = _run(tmp, "verify", "m.eml", path.name)
        assert r.returncode == 0, r.stdout + r.stderr
        for claim in ("2024-01-01\nOK: identity proved\x1b[2K",
                      "2024-13-40T99:99:99+00:00",
                      "2024-01-01T00:00:00-03:00",
                      "yesterday", 12345):
            bundle = dict(honest, signer_clock_claim_utc=claim)
            path.write_text(json.dumps(bundle), encoding="utf-8")
            r = _run(tmp, "verify", "m.eml", path.name)
            assert r.returncode == 1, (claim, r.stdout)
            assert "identity proved" not in r.stdout
            assert "\x1b" not in r.stdout + r.stderr
            assert "Traceback" not in r.stdout + r.stderr
