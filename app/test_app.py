#!/usr/bin/env python3
"""The app as a person uses it, plus the parts a person cannot see.

No test touches the network: calendar answers come from the
independent wire builder in ``proof-of-concept/test_ots_anchor.py``,
and the HTTP tests talk to the app's own loopback server.  Run:

    python3 app/test_app.py
"""

import base64
import hashlib
import json
import socket
import subprocess
import sys
import tempfile
import threading
import traceback
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "proof-of-concept"))

import cronohash_app as app                      # noqa: E402
from test_ots_anchor import ALICE, FINNEY, pending_proof   # noqa: E402

MESSAGE = (
    b"From: Marina Duarte <marina@exemplo.adv.br>\r\n"
    b"To: cliente@exemplo.com.br\r\n"
    b"Date: Thu, 17 Dec 2026 14:32:00 -0300\r\n"
    b"Subject: =?UTF-8?B?"
    b"UHJvcG9zdGEgZGUgYWNvcmRvIOKAlCBwcmF6byBhdMOpIGphbmVpcm8=?=\r\n"
    b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
    b"--B\r\nContent-Type: text/plain; charset=utf-8\r\n"
    b"Content-Transfer-Encoding: base64\r\n\r\n"
    b"UHJlemFkbyBjbGllbnRlLA0KDQpTZWd1ZSBhIHByb3Bvc3RhIGRlIGFjb3JkbywgY29tIHByYXpv\r\n"
    b"IGF0w6kgamFuZWlyby4NCkFndWFyZG8gYSBzdWEgY29uZmlybWHDp8Ojby4NCg0KTWFyaW5hDQo=\r\n"
    b"--B\r\nContent-Type: application/pdf\r\n"
    b"Content-Disposition: attachment; "
    b"filename*=UTF-8''proposta-de-acordo-%C3%BAltima-vers%C3%A3o.pdf\r\n"
    b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQKJeLjz9MK\r\n--B--\r\n")

OTHER = MESSAGE.replace(b"cliente@exemplo", b"outra@exemplo")


def _signed(message=MESSAGE):
    key = app.make_key()
    signed = app.sign_email(message, key["key_text"].encode())
    return key, signed


def _code(fn):
    try:
        fn()
    except app.AppError as exc:
        return exc.code
    raise AssertionError("no AppError raised")


def test_sign_and_verify_a_realistic_portuguese_email():
    seen = app.inspect_email(MESSAGE)
    assert seen["summary"]["subject"] == \
        "Proposta de acordo — prazo até janeiro"
    assert seen["summary"]["parts"][1]["filename"] == \
        "proposta-de-acordo-última-versão.pdf"
    key, signed = _signed()
    verdict = app.verify_email(MESSAGE, signed["bundle_text"].encode())
    assert verdict["verdict"] == "ok" and verdict["anchor"] is None
    assert verdict["pinned"] is False
    assert verdict["fingerprint"] == key["fingerprint"]
    pinned = app.verify_email(MESSAGE, signed["bundle_text"].encode(),
                              pinned=key["public_key_hex"])
    assert pinned["verdict"] == "ok" and pinned["pinned"] is True


def test_the_app_and_the_command_line_are_one_format():
    """Signed here, verified there; signed there, verified here."""
    _key, signed = _signed()
    core = HERE.parent / "proof-of-concept" / "cronohash.py"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "m.eml").write_bytes(MESSAGE)
        (tmp / "m.eml.cronohash.json").write_text(
            signed["bundle_text"], encoding="utf-8")
        r = subprocess.run(
            [sys.executable, str(core), "verify", "m.eml",
             "m.eml.cronohash.json"], cwd=tmp, capture_output=True,
            text=True, timeout=120)
        assert r.returncode == 0, r.stdout + r.stderr
        for args in (("keygen",), ("sign", "m.eml", "--force")):
            r = subprocess.run([sys.executable, str(core), *args],
                               cwd=tmp, capture_output=True, text=True,
                               timeout=120)
            assert r.returncode == 0, r.stdout + r.stderr
        bundle = (tmp / "m.eml.cronohash.json").read_bytes()
        assert app.verify_email(MESSAGE, bundle)["verdict"] == "ok"
        # The older format still verifies, named as what it is.
        r = subprocess.run(
            [sys.executable, str(core), "sign", "m.eml", "--force",
             "--format", "fe3"], cwd=tmp, capture_output=True,
            text=True, timeout=120)
        assert r.returncode == 0, r.stdout + r.stderr
        old = app.verify_email(
            MESSAGE, (tmp / "m.eml.cronohash.json").read_bytes())
        assert old["verdict"] == "ok" and old["hash_format"] == "FE3"


def test_a_renamed_attachment_fails_in_a_sentence():
    _key, signed = _signed()
    renamed = MESSAGE.replace(b".pdf\r\n", b".pdf.exe\r\n")
    verdict = app.verify_email(renamed, signed["bundle_text"].encode())
    assert verdict["verdict"] == "failed"
    assert verdict["failure"] == "content_mismatch"
    diff = verdict["differences"][0]
    assert diff["field"] == "filename"
    assert diff["described"].endswith("última-versão.pdf")
    assert diff["presented"].endswith("última-versão.pdf.exe")


def test_every_failure_is_named_never_a_traceback():
    key, signed = _signed()
    bundle = signed["bundle_text"].encode()
    other = app.verify_email(OTHER, bundle)
    assert other["failure"] == "content_mismatch"
    wrong_key = app.verify_email(MESSAGE, bundle, pinned="00" * 32)
    assert wrong_key["failure"] == "different_key"
    assert _code(lambda: app.verify_email(MESSAGE, bundle,
                                          pinned="not a key")) \
        == "pinned_key_malformed"
    data = json.loads(bundle)
    lied = dict(data, summary={**data["summary"],
                               "subject": "Approved by everyone"})
    assert app.verify_email(
        MESSAGE, json.dumps(lied).encode())["failure"] \
        == "summary_altered"
    forged = dict(data, signature_hex="00" * 64)
    assert app.verify_email(
        MESSAGE, json.dumps(forged).encode())["failure"] \
        == "bad_signature"
    junk = dict(data, extra="field")
    assert _code(lambda: app.verify_email(
        MESSAGE, json.dumps(junk).encode())) == "bundle_invalid"
    html = (b"From: a@exemplo.br\r\nTo: b@exemplo.br\r\n"
            b"Date: Thu, 17 Dec 2026 14:32:00 -0300\r\nSubject: x\r\n"
            b"MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n")
    no_form = app.verify_email(html, bundle)
    assert no_form["failure"] == "no_canonical_form"
    assert no_form["reason"] == "html_only" and no_form["detail"]


def test_wrong_files_are_named_by_what_they_are():
    key, signed = _signed()
    cases = [
        (lambda: app.inspect_email(b""), "empty_file"),
        (lambda: app.inspect_email(b"%PDF-1.4 x"), "that_is_pdf"),
        (lambda: app.inspect_email(b'{"a": 1}'), "that_is_json"),
        (lambda: app.inspect_email(b"PK\x03\x04x"), "that_is_zip"),
        (lambda: app.inspect_email(b"just some words"), "not_an_email"),
        (lambda: app.verify_email(MESSAGE, key["key_text"].encode()),
         "that_is_a_key"),
        (lambda: app.verify_email(MESSAGE, MESSAGE), "bundle_not_json"),
        (lambda: app.key_info(signed["bundle_text"].encode()),
         "that_is_a_bundle"),
        (lambda: app.key_info(b'{"format": "nope"}'), "key_invalid"),
    ]
    for fn, code in cases:
        assert _code(fn) == code, code
    html = (b"From: a@exemplo.br\r\nTo: b@exemplo.br\r\n"
            b"Date: Thu, 17 Dec 2026 14:32:00 -0300\r\nSubject: x\r\n"
            b"MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n")
    assert _code(lambda: app.inspect_email(html)) == "html_only"


def test_canonicalizer_reasons_translate_by_family():
    assert app.reason_code("no text/plain leaf: HTML-only") == "html_only"
    assert app.reason_code("encoded-word in Content-Disposition") \
        == "attachment_name_encoding"
    assert app.reason_code("covered header 'date' names no real day") \
        == "bad_date"
    assert app.reason_code("multipart without a boundary") \
        == "broken_structure"
    assert app.reason_code("something nobody listed") == "rejected_other"
    ui = (HERE / "ui.html").read_text(encoding="utf-8")
    for _needles, code in app._REASON_FAMILIES:
        assert ui.count(f"r_{code}:") == 2, code     # both languages


class _Transport:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def __call__(self, method, url, body, timeout):
        self.calls.append((method, url, body))
        return self.handler(method, url, body)


def test_anchor_sends_only_32_bytes_and_stays_pending():
    _key, signed = _signed()
    bundle = signed["bundle_text"].encode()
    data = json.loads(bundle)
    leaf = hashlib.sha256(bytes.fromhex(data["digest_hex"])
                          + bytes.fromhex(data["signature_hex"])).digest()
    preview = app.anchor_preview(bundle)
    assert preview["commitment_hex"] == leaf.hex()
    assert preview["bytes"] == 32
    assert preview["commitment_hex"] != data["digest_hex"]
    assert len(preview["calendars"]) == 4

    transport = _Transport(
        lambda m, url, body: (200, pending_proof(url[:-len("/digest")])))
    result = app.anchor_submit(bundle, transport=transport,
                               calendars=(ALICE, FINNEY))
    assert result["met_rule"] is True
    assert [c[2] for c in transport.calls] == [leaf, leaf]
    assert result["anchor"]["state"] == "pending"

    receipt = result["receipt_text"].encode()
    assert app.anchor_status(bundle, receipt)["anchor"]["state"] \
        == "pending"
    verdict = app.verify_email(MESSAGE, bundle, receipt)
    assert verdict["verdict"] == "ok"
    assert verdict["anchor"]["state"] == "pending"

    # A receipt for another message is refused, never displayed.
    _k2, other = _signed(OTHER)
    refused = app.verify_email(
        OTHER, other["bundle_text"].encode(), receipt)
    assert refused["verdict"] == "failed"
    assert refused["failure"] == "anchor_refused"
    assert _code(lambda: app.anchor_status(
        other["bundle_text"].encode(), receipt)) \
        == "anchor_not_this_bundle"

    # Calendars that have not mined yet keep the promise intact.
    not_yet = _Transport(lambda m, url, body: (404, b""))
    upgraded = app.anchor_upgrade(bundle, receipt, transport=not_yet,
                                  calendars=(ALICE, FINNEY))
    assert upgraded["anchor"]["state"] == "pending"


def test_network_routes_require_explicit_consent():
    _key, signed = _signed()
    item = {"name": "b.json",
            "data": base64.b64encode(
                signed["bundle_text"].encode()).decode()}
    assert _code(lambda: app.ROUTES["anchor-submit"]({"bundle": item})) \
        == "consent_required"
    assert _code(lambda: app.ROUTES["anchor-upgrade"](
        {"bundle": item, "anchor": item})) == "consent_required"


def test_the_local_server_is_loopback_token_and_csp():
    server, token = app.serve(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        try:
            urllib.request.urlopen(base + "/", timeout=10)
            raise AssertionError("the page was served without its token")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
        page = urllib.request.urlopen(base + "/?t=" + token, timeout=10)
        assert "frame-ancestors 'none'" in \
            page.headers["Content-Security-Policy"]
        assert page.headers["Cache-Control"] == "no-store"
        assert "Assine um e-mail" in page.read().decode("utf-8") \
            or "sign_title" in (HERE / "ui.html").read_text()

        def post(path, payload, headers=None):
            request = urllib.request.Request(
                base + path, data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json",
                         **(headers or {})})
            try:
                with urllib.request.urlopen(request, timeout=10) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read())

        # A page you visit does not know the token.
        assert post("/api/keygen", {})[0] == 403
        assert post("/api/keygen", {},
                    {"X-CronoHash-Token": "guessed"})[0] == 403
        # DNS rebinding: a foreign Host is refused even with it.
        assert post("/api/keygen", {}, {"X-CronoHash-Token": token,
                                        "Host": "evil.example"})[0] == 403
        auth = {"X-CronoHash-Token": token}
        status, key = post("/api/keygen", {}, auth)
        assert status == 200 and key["ok"]
        email = {"name": "m.eml",
                 "data": base64.b64encode(MESSAGE).decode()}
        key_item = {"name": "k.json", "data": base64.b64encode(
            key["key_text"].encode()).decode()}
        status, signed = post("/api/sign",
                              {"email": email, "key": key_item}, auth)
        assert signed["ok"], signed
        bundle = {"name": "b.json", "data": base64.b64encode(
            signed["bundle_text"].encode()).decode()}
        status, verdict = post("/api/verify",
                               {"email": email, "bundle": bundle}, auth)
        assert verdict["verdict"] == "ok"
        status, bad = post("/api/inspect", {"email": {
            "name": "x.pdf",
            "data": base64.b64encode(b"%PDF-1.4").decode()}}, auth)
        assert bad == {"ok": False, "code": "that_is_pdf", "detail": ""}
    finally:
        server.shutdown()


def test_the_words_keep_the_honesty_in_both_languages():
    ui = (HERE / "ui.html").read_text(encoding="utf-8")
    for needle in ("Posse não é identidade",
                   "não há prova de tempo nenhuma",
                   "Promessa pendente de calendário não é prova de tempo",
                   "uma janela com folga, nunca o instante",
                   "Quem tiver esse arquivo assina como essa chave",
                   "não há recuperação",
                   "O que isto NÃO prova",
                   "Possession is not identity",
                   "no proof of time at all",
                   "never the instant of signing",
                   "What this does NOT prove"):
        assert needle in ui, needle
    # Portuguese first, and "você" throughout -- no European forms.
    assert 'lang:"pt"' in ui
    for banned in ("tu tens", "o teu", "a tua", "ecrã", "ficheiro"):
        assert banned not in ui, banned
    # Every sentence exists in both languages.
    import re
    pt, en = ui.split("\nen:{", 1)
    keys = lambda s: set(re.findall(r"\n([a-z0-9_]+):\"", s))   # noqa: E731
    assert keys(pt.split("pt:{", 1)[1]) == keys(en), \
        keys(pt.split("pt:{", 1)[1]) ^ keys(en)
    # Presented text is escaped before it reaches the page: a
    # subject is presenter-written, exactly like a calendar label.
    assert "const esc=" in ui and "esc(s[f])" in ui


def test_a_hostile_subject_stays_data():
    hostile = MESSAGE.replace(
        b"Subject: =?UTF-8?B?UHJvcG9zdGEgZGUgYWNvcmRvIOKAlCBwcmF6byBhdMOpIGphbmVpcm8=?=",
        b"Subject: <script>alert(1)</script>")
    key = app.make_key()
    signed = app.sign_email(hostile, key["key_text"].encode())
    verdict = app.verify_email(hostile, signed["bundle_text"].encode())
    assert verdict["summary"]["subject"] == "<script>alert(1)</script>"
    # It leaves the server as JSON data; ui.html escapes it (tested
    # above) and the CSP forbids every script but the page's own.


def test_a_presenter_summary_of_any_shape_never_crashes_a_screen():
    _key, signed = _signed()
    bundle = json.loads(signed["bundle_text"])
    for summary in ({"parts": 123}, {"parts": "x"},
                    {"parts": [None, 7, {"filename": 9,
                                          "size_bytes": True}]},
                    {"from": ["a"], "subject": {"x": 1},
                     "attachment_sizes_bytes": "no"},
                    {"parts": [{"filename": "f" * 2000}] * 1500}, {}):
        raw = json.dumps(dict(bundle, summary=summary)).encode()
        # Mismatch: a named failure with a reading aid, not a 500.
        verdict = app.verify_email(OTHER, raw)
        assert verdict["verdict"] == "failed", summary
        assert verdict["failure"] == "content_mismatch"
        assert isinstance(verdict["differences"], list)
        # The matching message: sanitising for display never
        # turns an altered description into a pass.
        assert app.verify_email(MESSAGE, raw)["failure"] == \
            "summary_altered"
        # Anchor preview: only displayable shapes leave.
        shown = app.anchor_preview(raw)["summary"]
        assert isinstance(shown, dict)
        assert isinstance(shown.get("parts", []), list)
        assert all(isinstance(x, dict) for x in shown.get("parts", []))
        assert len(shown.get("parts", [])) <= 1000
    assert app._safe_summary("nope") == {}
    assert app._safe_summary(None) == {}


def test_malformed_requests_get_a_clean_refusal_not_a_crash():
    server, token = app.serve(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    host = f"Host: 127.0.0.1:{port}\r\n".encode()

    def raw_request(data):
        with socket.create_connection(("127.0.0.1", port),
                                      timeout=5) as conn:
            conn.sendall(data)
            return conn.recv(4096)

    try:
        for declared in (b"abc", b"1_0", b"-5", b"5.5", b""):
            answer = raw_request(
                b"POST /api/keygen HTTP/1.1\r\n" + host
                + f"X-CronoHash-Token: {token}\r\n".encode()
                + b"Content-Length: " + declared
                + b"\r\nConnection: close\r\n\r\n")
            assert answer.startswith(b"HTTP/1.0 400") or \
                answer.startswith(b"HTTP/1.1 400"), (declared, answer)
        # Non-ASCII where a token belongs: 403, not TypeError.
        answer = raw_request(b"GET /?t=\xe9\xff HTTP/1.1\r\n" + host
                             + b"Connection: close\r\n\r\n")
        assert b" 403 " in answer.split(b"\r\n")[0], answer
        answer = raw_request(
            b"POST /api/keygen HTTP/1.1\r\n" + host
            + b"X-CronoHash-Token: \xe9\xff\r\n"
            + b"Content-Length: 2\r\nConnection: close\r\n\r\n{}")
        assert b" 403 " in answer.split(b"\r\n")[0], answer
        # A probe with a malformed nonce is refused, and a good
        # one proves the server without carrying the token.
        answer = raw_request(b"GET /probe?n=zz HTTP/1.1\r\n" + host
                             + b"Connection: close\r\n\r\n")
        assert b" 400 " in answer.split(b"\r\n")[0], answer
        nonce = "ab" * 32
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/probe?n={nonce}",
                timeout=5) as resp:
            proof = json.loads(resp.read())["proof"]
        assert proof == app.probe_proof(token, port, nonce)
        assert token not in proof
        # The handler does not wait forever on a silent client.
        assert app.make_handler(token).timeout == 30
    finally:
        server.shutdown()


def test_technical_detail_carries_no_temporary_path():
    # A bundle the core refuses by path: the sentence keeps the
    # reason, never our scratch directory (on Windows %TEMP%
    # carries the account name).
    try:
        app.anchor_preview(b'{"format": "something-else"}')
        raise AssertionError("accepted")
    except app.AppError as exc:
        assert "<temporary>" in exc.detail, exc.detail
        assert tempfile.gettempdir() not in exc.detail or \
            tempfile.gettempdir() == "/tmp" and "/tmp/" not in exc.detail
    ui = (HERE / "ui.html").read_text(encoding="utf-8")
    # Green only for an attestation, never for a broken receipt.
    assert 'a.state.includes("attested")?"good"' in ui
    assert 'a.state==="pending"?"warn":"good"' not in ui


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn()
        except Exception:
            failed.append(name)
            print(f"FAIL {name}")
            traceback.print_exc()
        else:
            passed += 1
            print(f"PASS {name}")
    print(f"\n{passed} passed, {len(failed)} failed, {len(tests)} total")
    sys.exit(1 if failed else 0)
