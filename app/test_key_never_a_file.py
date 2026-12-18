#!/usr/bin/env python3
"""Round 210: signing in the app creates no key file, at all.

The app used to write the private key into a per-user temporary
directory for the length of a request, because the core's strict
reader took a path.  The core now reads a key in memory with the
exact same strictness (proof-of-concept/test_key_in_memory.py),
so the seed never exists as a file of ours.  This file pins the
app half of that claim two independent ways, because "we removed
the call" is not evidence:

* traps -- every ordinary Python door to creating a file or a
  temporary directory raises while a key is inspected, a message
  is signed, and bad keys are refused;
* a watched empty directory -- the process's temporary directory
  and working directory both point at it, and it is still empty
  afterwards, which also catches a file created and deleted
  through some door the traps did not name only if it lingered;
  the traps are the half that catches create-and-delete.

Honest limits, in the same breath: this watches this process's
Python, not the operating system.  The seed lives in memory while
the request holds it, bytes are immutable so nothing here wipes
it, and swap or a core dump are the operating system's business.
The window also held the key file its owner chose -- that file is
theirs, made when they saved it.  And a signature proves
possession of a key, never which person held it.
"""

import builtins
import io
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "proof-of-concept"))

import cronohash_app as app                      # noqa: E402

MESSAGE = (
    b"From: remetente@exemplo.com.br\r\n"
    b"To: destinatario@exemplo.com.br\r\n"
    b"Date: Thu, 17 Dec 2026 14:32:00 -0300\r\n"
    b"Subject: Proposta\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
    b"Segue a proposta combinada.\r\n")


@contextmanager
def _no_file_may_be_created():
    """Raise on any ordinary attempt to create a file or directory.

    Reads stay allowed -- the claim is about writing the key, not
    about the interpreter touching the disk -- but a write mode, a
    creating flag, a temporary anything, or the app's own
    temporary-directory helper all fail the test on the spot.
    """
    def trap(name):
        def blocked(*_args, **_kw):
            raise AssertionError(f"{name} called while a key was held")
        return blocked

    real_open, real_os_open = builtins.open, os.open

    def guarded_open(file, mode="r", *args, **kw):
        if any(flag in mode for flag in "wax+"):
            raise AssertionError(
                f"open({file!r}, {mode!r}) while a key was held")
        return real_open(file, mode, *args, **kw)

    def guarded_os_open(path, flags, *args, **kw):
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
                    | os.O_APPEND):
            raise AssertionError(
                f"os.open({path!r}, creating flags) while a key "
                "was held")
        return real_os_open(path, flags, *args, **kw)

    patched = [
        (builtins, "open", guarded_open),
        (io, "open", guarded_open),
        (os, "open", guarded_os_open),
        (app, "_TempFiles", trap("the app's _TempFiles")),
    ]
    patched += [(tempfile, name, trap(f"tempfile.{name}"))
                for name in ("TemporaryDirectory", "NamedTemporaryFile",
                             "TemporaryFile", "SpooledTemporaryFile",
                             "mkstemp", "mkdtemp")]
    patched += [(Path, name, trap(f"Path.{name}"))
                for name in ("write_bytes", "write_text", "mkdir",
                             "touch", "rename", "replace")]
    patched += [(os, name, trap(f"os.{name}"))
                for name in ("mkdir", "makedirs", "rename", "replace")]
    saved = [(obj, name, getattr(obj, name)) for obj, name, _n in patched]
    try:
        for obj, name, new in patched:
            setattr(obj, name, new)
        yield
    finally:
        for obj, name, old in saved:
            setattr(obj, name, old)


def _code_and_detail(fn):
    try:
        fn()
    except app.AppError as exc:
        return exc.code, exc.detail
    raise AssertionError("no AppError raised")


def _bad_keys(key):
    data = json.loads(key["key_text"])
    inconsistent = dict(data, public_key_hex="00" * 32)
    duplicate = (key["key_text"].rstrip()[:-1]
                 + ', "seed_hex": "%s"}' % ("00" * 32))
    # Each with the words its refusal must carry: the fixed label
    # where a path would have stood, and the hex rule that never
    # named a source in either reader.
    return ((b'{"format": "nope"}', "<key in memory> is not a"),
            (json.dumps(inconsistent).encode(),
             "key file <key in memory> is inconsistent"),
            (duplicate.encode(),
             "key file <key in memory> is not valid strict JSON"),
            (json.dumps(dict(data, extra=1)).encode(),
             "key file <key in memory> has unexpected"),
            (json.dumps(dict(data, seed_hex=data["seed_hex"].upper())
                        ).encode(),
             "key seed is not 32 bytes of lowercase hex"))


def test_signing_and_inspecting_a_key_create_no_file():
    key = app.make_key()
    key_raw = key["key_text"].encode()
    # Asked before the traps: gettempdir() itself probes by
    # creating a file the first time a process calls it.
    temp_root = tempfile.gettempdir()
    with _no_file_may_be_created():
        info = app.key_info(key_raw)
        signed = app.sign_email(MESSAGE, key_raw)
        # Refusals write nothing either, and keep their sentences.
        for raw, words in _bad_keys(key):
            for flow in (lambda r=raw: app.key_info(r),
                         lambda r=raw: app.sign_email(MESSAGE, r)):
                code, detail = _code_and_detail(flow)
                assert code == "key_invalid", (code, detail)
                assert words in detail, detail
                assert temp_root not in detail, detail
                # The seed never comes back out in a refusal.
                assert json.loads(key["key_text"])["seed_hex"] \
                    not in detail
        assert _code_and_detail(lambda: app.key_info(b"not json"))[0] \
            == "key_not_json"
        assert _code_and_detail(
            lambda: app.key_info(signed["bundle_text"].encode()))[0] \
            == "that_is_a_bundle"
    assert info["fingerprint"] == key["fingerprint"]
    assert signed["fingerprint"] == key["fingerprint"]
    # The bundle made without touching the disk is an ordinary
    # bundle: it verifies, through the flows that may use paths
    # for bundles (a bundle is not a secret).
    verdict = app.verify_email(MESSAGE, signed["bundle_text"].encode())
    assert verdict["verdict"] == "ok", verdict
    assert verdict["fingerprint"] == key["fingerprint"]


def test_the_temporary_and_working_directories_stay_empty():
    key = app.make_key()
    key_raw = key["key_text"].encode()
    with tempfile.TemporaryDirectory() as watched:
        old_tempdir, old_cwd = tempfile.tempdir, os.getcwd()
        old_env = {name: os.environ.get(name)
                   for name in ("TMPDIR", "TEMP", "TMP")}
        try:
            tempfile.tempdir = watched
            os.environ.update({name: watched for name in old_env})
            os.chdir(watched)
            app.key_info(key_raw)
            app.sign_email(MESSAGE, key_raw)
            for raw, _words in _bad_keys(key):
                _code_and_detail(lambda r=raw: app.sign_email(MESSAGE, r))
            assert list(Path(watched).rglob("*")) == []
        finally:
            os.chdir(old_cwd)
            tempfile.tempdir = old_tempdir
            for name, value in old_env.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value


def test_the_traps_themselves_bite():
    # A trap nobody tested is a decoration: the old behaviour --
    # a temporary directory with the key in it -- must fail here.
    with _no_file_may_be_created():
        for attempt in (
                lambda: tempfile.TemporaryDirectory(),
                lambda: app._TempFiles(),
                lambda: open("key.json", "w"),
                lambda: os.open("key.json",
                                os.O_WRONLY | os.O_CREAT, 0o600),
                lambda: Path("key.json").write_bytes(b"{}")):
            try:
                attempt()
            except AssertionError:
                pass
            else:
                raise AssertionError("a file could be created")
