#!/usr/bin/env python3
"""Round 211: what the hidden clients found, pinned as regressions.

A rigorous technician, a manual-only user and a hurried user each
walked the finished tool.  Every defect below was reproduced
before it was fixed: ``sign --force`` destroying its own private
key with exit 0, an unsigned written date described as if the
signer had vouched for it, a stale verdict under changed inputs,
a dead local server swallowed in silence, a size cap with no way
out named, wrong-typed uploads as a 500, usage errors spending
verdict vocabulary, and a "not proved" column silent about the
headers the signature does not cover.  No network: the anchor
tests prove the guard fires before any transport is touched.
"""

import contextlib
import io
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "app"))

import cronohash                                  # noqa: E402
import cronohash_app as app                       # noqa: E402

MESSAGE = (b"From: Alice <alice@example.org>\r\n"
           b"To: bob@example.org\r\n"
           b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
           b"Subject: Invoice\r\n"
           b"MIME-Version: 1.0\r\n"
           b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
           b"See attached.\r\n")
UI = (HERE.parent / "app" / "ui.html").read_text(encoding="utf-8")


def _run(argv, transport=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(err):
        code = cronohash.main([str(a) for a in argv],
                              transport=transport)
    return code, out.getvalue() + err.getvalue()


def _signed(tmp):
    tmp = Path(tmp)
    (tmp / "m.eml").write_bytes(MESSAGE)
    code, text = _run(["keygen", "--out", tmp / "key.json"])
    assert code == 0, text
    code, text = _run(["sign", tmp / "m.eml", "--key", tmp / "key.json"])
    assert code == 0, text
    return tmp / "m.eml.cronohash.json"


def _no_network(*_args):
    raise AssertionError("the network was touched")


def test_an_output_never_destroys_its_own_input():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle = _signed(tmp)
        key_before = (tmp / "key.json").read_bytes()
        bundle_before = bundle.read_bytes()
        for target, named in ((tmp / "key.json", "private key file"),
                              (tmp / "m.eml", "message")):
            code, text = _run(["sign", tmp / "m.eml", "--key",
                               tmp / "key.json", "--out", target,
                               "--force"])
            assert code == 2 and named in text, (target, code, text)
            assert "--force does not override" in text
        # Identity, not spelling: a symlink and a hardlink to the
        # key are the key.  (Skipped only where the platform
        # refuses to make them at all.)
        for make, name in ((lambda p: p.symlink_to(tmp / "key.json"),
                            "link.json"),
                           (lambda p: os.link(tmp / "key.json", p),
                            "hard.json")):
            try:
                make(tmp / name)
            except OSError:
                continue
            code, text = _run(["sign", tmp / "m.eml", "--key",
                               tmp / "key.json", "--out", tmp / name,
                               "--force"])
            assert code == 2, (name, code, text)
        # Anchor and upgrade: the bundle is protected, and the
        # refusal lands before any network step.
        code, text = _run(["anchor", bundle, "--out", bundle,
                           "--force", "--yes"], _no_network)
        assert code == 2 and "bundle" in text, (code, text)
        code, text = _run(["anchor-upgrade", bundle, "--anchor",
                           bundle, "--yes"], _no_network)
        assert code == 2 and "bundle" in text, (code, text)
        assert (tmp / "key.json").read_bytes() == key_before
        assert (tmp / "m.eml").read_bytes() == MESSAGE
        assert bundle.read_bytes() == bundle_before


def test_the_written_date_is_not_signed_and_says_so():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle = _signed(tmp)
        data = json.loads(bundle.read_text(encoding="utf-8"))
        # The reproduction: anyone holding the file rewrites the
        # date to 2010 and verification still passes -- so the
        # verdict may not call it the signer's clock as if the
        # signer had vouched for these bytes.
        data["signer_clock_claim_utc"] = "2010-01-01T00:00:00+00:00"
        bundle.write_text(json.dumps(data), encoding="utf-8")
        code, text = _run(["verify", tmp / "m.eml", bundle])
        assert code == 0, text
        assert "that date is NOT signed" in text
        assert "anyone holding the" in text
        assert "at most it was the" in text
        assert "only the signer's clock" not in text
    for needle in ("não é assinada",
                   "qualquer pessoa com o arquivo pode mudá-la",
                   "no máximo ela foi o relógio de quem assinou",
                   "not signed",
                   "anyone holding the file can change it",
                   "at most it was the signer's clock"):
        assert needle in UI, needle
    manual = (HERE.parent / "app" / "MANUAL.pt-BR.md") \
        .read_text(encoding="utf-8")
    assert "não é assinada" in manual


def test_changed_inputs_clear_the_verdict_and_silence_is_a_sentence():
    # The behaviour itself was exercised in a JS runtime when this
    # was written; the suite has no JS runtime to depend on, so
    # what is pinned here is the wiring, in the style of the
    # other screen tests -- each line is the exact defect.
    assert '"v-anchor":f=>{S.verify.anchor=f;S.verify.result=null;' \
           'S.verify.err=null}' in UI
    assert '"s-key":async f=>{S.sign.result=null;S.sign.err=null;' in UI
    assert "if(S.verify.result||S.verify.err){S.verify.result=null;" \
           "S.verify.err=null;" in UI          # the pinned key input
    assert "S.time.submitErr=null;S.time.statusErr=null;" in UI
    # No empty catch: a dead local server lands as a named code
    # in the tab that asked, in both languages, and the time
    # commands do not claim the 32 bytes never left.
    assert "catch(e){/* the views carry their own errors */}" not in UI
    assert 'code:code||"no_answer"' in UI
    assert 'TAKE_ERR[id]({ok:false,code:"no_answer"})' in UI
    assert UI.count('"no_answer_time"') >= 2
    for needle in ("O programa não respondeu — nada foi assinado "
                   "nem enviado",
                   "The program did not answer — nothing was signed "
                   "or sent",
                   "podem ou não ter chegado aos calendários",
                   "may or may not have reached the calendars"):
        assert needle in UI, needle


def test_the_size_cap_names_its_way_out():
    manual = (HERE.parent / "app" / "MANUAL.pt-BR.md") \
        .read_text(encoding="utf-8")
    assert "25 MB" in manual and "cronohash.py" in manual
    assert "não tem esse teto" in UI and "no such cap" in UI
    # And the claim is true: the command line's reader has no cap.
    assert "MAX" not in (HERE / "cronohash.py").read_text(
        encoding="utf-8").split("def _read_file")[1].split("def ")[0]


def test_wrong_typed_uploads_are_a_sentence_not_a_500():
    for data in (123, None, ["eA=="], {"x": 1}, 1.5, True):
        try:
            app._file({"email": {"data": data, "name": "m.eml"}},
                      "email")
        except app.AppError as exc:
            assert exc.code == "upload_broken", (data, exc.code)
        else:
            raise AssertionError(f"accepted {data!r}")


def test_usage_errors_do_not_speak_in_the_verdicts_voice():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle = _signed(tmp)
        (tmp / "garbage.json").write_bytes(b"not json at all {")
        (tmp / "receipt.json").write_text(json.dumps(
            {"format": "cronohash-anchor/1"}), encoding="utf-8")
        usage = [
            (["verify", tmp / "m.eml", tmp / "garbage.json"],
             "not valid JSON"),
            (["verify", tmp / "m.eml", tmp / "m.eml"],
             "not valid JSON"),
            (["verify", tmp / "m.eml", tmp / "key.json"],
             "private key file"),
            (["verify", tmp / "m.eml", tmp / "receipt.json"],
             "anchor receipt"),
            (["verify", bundle, bundle], "look swapped"),
        ]
        for argv, needle in usage:
            code, text = _run(argv)
            assert code == 2 and needle in text, (argv, code, text)
            assert "FAILED" not in text, (argv, text)
            assert "nothing was verified" in text.lower() \
                or "Nothing was" in text
        # A broken exhibit that still claims to be a bundle stays
        # a verdict: duplicate keys, and an edited summary.
        text = bundle.read_text(encoding="utf-8")
        (tmp / "dup.json").write_text(
            text.replace('"hash_format": "FE4"',
                         '"hash_format": "FE3", "hash_format": "FE4"'),
            encoding="utf-8")
        code, out = _run(["verify", tmp / "m.eml", tmp / "dup.json"])
        assert code == 1 and "FAILED" in out, (code, out)
        data = json.loads(text)
        data["summary"]["subject"] = "Approved by everyone"
        (tmp / "lied.json").write_text(json.dumps(data),
                                       encoding="utf-8")
        code, out = _run(["verify", tmp / "m.eml", tmp / "lied.json"])
        assert code == 1 and "FAILED" in out, (code, out)
        # A missing key: the next step, whole.
        code, out = _run(["sign", tmp / "m.eml", "--key",
                          tmp / "gone.json"])
        assert code == 2 and "FAILED" not in out
        for needle in ("no recovery", "stays",
                       "verifiable", "different key",
                       "identity", "keygen"):
            assert needle in out, needle


def test_uncovered_headers_are_named_because_they_really_are_free():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bundle = _signed(tmp)
        # The fact under the sentence: Reply-To, a transport
        # header and an X- field added after signing still verify.
        dressed = MESSAGE.replace(
            b"MIME-Version:",
            b"Reply-To: someone-else@example.org\r\n"
            b"Received: from nowhere.example by mx.example\r\n"
            b"X-Priority: 1\r\nMIME-Version:")
        (tmp / "dressed.eml").write_bytes(dressed)
        code, text = _run(["verify", tmp / "dressed.eml", bundle])
        assert code == 0, text
        assert "other headers are the original ones" in text
        assert "Reply-To, Bcc, transport headers, X- fields" in text
        assert "may" in text and "have been added or changed" in text
    for needle in ("Que os outros cabeçalhos sejam os originais",
                   "podem ter sido acrescentados ou mudados depois",
                   "That the other headers are the original ones",
                   "may have been added or changed afterwards",
                   # "one byte" is only true of what is covered
                   "Um byte diferente no que é coberto",
                   "One different byte in what is covered"):
        assert needle in UI, needle
    assert 't("n_headers")' in UI       # actually in the column
