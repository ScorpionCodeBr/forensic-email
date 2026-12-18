#!/usr/bin/env python3
"""The Windows installer, as far as Linux can prove it.

What is pinned here: the payload is exactly the app's import
closure plus the manual and the license; the interpreter is
pinned by hash and unverified bytes are refused; the launcher
reuses a live session, never logs the token, falls back in
Portuguese and shows its failures; the wizard is Brazilian
Portuguese, per-user, with a desktop icon and an uninstaller
that touches nothing of the person's; one version everywhere.

What is NOT proved here, and is said wherever the installer is
offered: a real Windows 11 machine.  Round 207 records the
exact artifact installed and driven as a user under Wine in
Windows 11 mode; the author's real-Windows retest is the final
proof and has not happened yet.
"""

import ast
import hashlib
import importlib.util
import io
import json
import re
import sys
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WINDOWS = ROOT / "packaging" / "windows"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "proof-of-concept"))

import cronohash_app as app                      # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_loader(
        name, importlib.machinery.SourceFileLoader(name, str(path)))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = _load("cronohash_build_installer",
                WINDOWS / "build_installer.py")
launcher = _load("cronohash_launcher",
                 WINDOWS / "cronohash_launcher.pyw")


def test_payload_is_the_apps_import_closure_and_nothing_else():
    # Walk the imports of the app through the core, so a new core
    # dependency breaks this test instead of shipping a broken
    # installer.
    core = ROOT / "proof-of-concept"
    seen, queue = set(), [HERE / "cronohash_app.py"]
    while queue:
        path = queue.pop()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module.split(".")[0]]
            for name in names:
                candidate = core / f"{name}.py"
                if candidate.is_file() and name not in seen:
                    seen.add(name)
                    queue.append(candidate)
    payload_core = {Path(dest).stem for _src, dest
                    in builder.PAYLOAD_FILES
                    if dest.startswith("proof-of-concept/")}
    assert payload_core == seen, (payload_core, seen)
    for source, _dest in builder.PAYLOAD_FILES:
        assert (ROOT / source).is_file(), source
        assert "test_" not in source and "research" not in source
    dests = [dest for _src, dest in builder.PAYLOAD_FILES]
    assert len(dests) == len(set(dests))
    for needed in ("cronohash_launcher.pyw", "app/ui.html",
                   "app/icon.svg", "MANUAL.pt-BR.md", "LICENSE",
                   "VERSION"):
        assert needed in dests


def test_interpreter_is_pinned_and_unverified_bytes_refused():
    assert re.fullmatch(r"[0-9a-f]{64}", builder.EMBED_PYTHON_SHA256)
    assert builder.EMBED_PYTHON_VERSION in builder.EMBED_PYTHON_URL
    assert builder.EMBED_PYTHON_FILENAME in builder.EMBED_PYTHON_URL
    try:
        builder._check_embed_bytes(b"not the interpreter")
    except builder.BuildError as exc:
        assert "refusing to bundle unverified" in str(exc)
    else:
        raise AssertionError("unverified bytes were bundled")
    # A zip missing what the app needs is refused by name.
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("python.exe", b"MZ")
    try:
        builder.embed_files(buffer.getvalue())
    except builder.BuildError as exc:
        assert "pythonw.exe" in str(exc)
    else:
        raise AssertionError("an incomplete interpreter passed")
    # The ._pth keeps the install root importable, no site.
    assert ".." in builder._PTH_CONTENT
    assert "import site" not in builder._PTH_CONTENT


def test_one_version_version_cli_app_installer():
    release = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert builder.read_version(ROOT) == release
    assert app.core.__version__ == release
    nsi = (WINDOWS / "cronohash.nsi").read_text(encoding="utf-8")
    assert f'!define VERSION "{release}"' in nsi
    assert "${VERSION}" in nsi and "DisplayVersion" in nsi
    manual = (HERE / "MANUAL.pt-BR.md").read_text(encoding="utf-8")
    assert f"CronoHash-Setup-{release}.exe" in manual
    # The window itself says which version it is.
    ui = (HERE / "ui.html").read_text(encoding="utf-8")
    assert "__CRONOHASH_VERSION__" in ui
    server, token = app.serve(0, token="t" * 20)
    try:
        import threading
        import urllib.request
        threading.Thread(target=server.serve_forever,
                         daemon=True).start()
        url = (f"http://127.0.0.1:{server.server_address[1]}"
               f"/?t={token}")
        page = urllib.request.urlopen(url, timeout=5).read(
        ).decode("utf-8")
        assert f"CronoHash {release}" in page
        assert "__CRONOHASH_VERSION__" not in page
    finally:
        server.shutdown()
        server.server_close()


def test_wizard_is_portuguese_per_user_with_a_desktop_icon():
    nsi = (WINDOWS / "cronohash.nsi").read_text(encoding="utf-8")
    assert 'MUI_LANGUAGE "PortugueseBR"' in nsi
    assert "RequestExecutionLevel user" in nsi
    assert 'InstallDir "$LOCALAPPDATA\\Programs\\CronoHash"' in nsi
    assert '"$DESKTOP\\CronoHash.lnk"' in nsi
    assert "pythonw.exe" in nsi and "cronohash_launcher.pyw" in nsi
    assert "cronohash.ico" in nsi
    assert "Desinstalar.exe" in nsi
    assert "Target amd64-unicode" in nsi
    # The honesty travels into the wizard, and the uninstaller
    # says what it never touches.
    assert "Posse de chave não é identidade" in nsi
    assert "NÃO serão apagados" in nsi
    # No console launcher, no address to type, on first run.
    assert ".cmd" not in nsi and "127.0.0.1" not in nsi
    # Closing a running copy is scoped to the install folder.
    assert "CRONOHASH_INSTDIR" in nsi and "StartsWith" in nsi
    # Found by installing it (round 207): without this define the
    # "open now" box never appears, and the button says Próximo,
    # so the text must not say Avançar.
    assert '!define MUI_FINISHPAGE_RUN ""' in nsi
    assert "Clique em Próximo" in nsi and "Avançar" not in nsi
    # MUI2 has no MUI_UNWELCOMEPAGE_*: the uninstaller's own
    # words only appear if the same defines are redefined first.
    assert "MUI_UNWELCOMEPAGE" not in nsi.replace(
        "não tem MUI_UNWELCOMEPAGE_*", "")
    assert nsi.count("MUI_WELCOMEPAGE_TITLE") == 2
    licenca = (WINDOWS / "LICENCA.txt").read_text(encoding="utf-8")
    assert licenca.startswith("CronoHash — licença, em português")
    assert "MIT License" in licenca
    for asset in ("cronohash.ico", "wizard-welcome.bmp",
                  "wizard-header.bmp"):
        assert (WINDOWS / asset).stat().st_size > 1000, asset
    assert (WINDOWS / "cronohash.ico").read_bytes()[:4] == \
        b"\x00\x00\x01\x00"


def test_own_window_command_is_an_app_not_a_tab():
    command = app.own_window_command(
        "browser.exe", "http://127.0.0.1:9/?t=x",
        profile=Path("dados/cronohash-janela"))
    assert command[0] == "browser.exe"
    assert "--app=http://127.0.0.1:9/?t=x" in command
    assert any(c.startswith("--user-data-dir=") for c in command)
    assert "--no-first-run" in command
    assert not any(c.startswith("--app-id") for c in command)
    # On Windows the stock locations come before PATH, (x86) first.
    candidates = app._app_mode_candidates(
        env={"ProgramFiles(x86)": "X86", "ProgramFiles": "PF",
             "LocalAppData": "LA"},
        os_name="nt", which=lambda name: f"path/{name}")
    assert candidates[0].startswith("X86")
    assert candidates.index("path/msedge") > 5
    linux = app._app_mode_candidates(env={}, os_name="posix",
                                     which=lambda name: name)
    assert "chromium" in linux and not any("msedge.exe" in c
                                           for c in linux)


def test_launcher_reuses_a_live_session_and_never_logs_the_token():
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp)
        token = "segredo-da-sessao-123"
        (data / launcher.STATE_NAME).write_text(json.dumps(
            {"port": 45678, "token": token, "pid": 1}),
            encoding="utf-8")
        seen = []
        url = launcher.find_running(
            data, probe_fn=lambda u, timeout=1.5: seen.append(u) or True)
        assert url == f"http://127.0.0.1:45678/?t={token}"
        # A stale or foreign session never counts.
        assert launcher.find_running(
            data, probe_fn=lambda u, timeout=1.5: False) is None
        (data / launcher.STATE_NAME).write_text(
            json.dumps({"port": "x", "token": token}),
            encoding="utf-8")
        assert launcher.find_running(
            data, probe_fn=lambda u, timeout=1.5: True) is None
        (data / launcher.STATE_NAME).write_text(
            json.dumps({"port": 45678, "token": "../etc"}),
            encoding="utf-8")
        assert launcher.find_running(
            data, probe_fn=lambda u, timeout=1.5: True) is None


def test_launcher_starts_the_real_app_and_a_second_click_reuses_it():
    with tempfile.TemporaryDirectory() as tmp:
        env = {"CRONOHASH_DATA": tmp}
        opened = []

        class FakeWindow:
            serve = staticmethod(app.serve)

            @staticmethod
            def open_own_window(url, profile=None):
                opened.append((url, str(profile)))
                return True

        # serve_forever=False: the session thread keeps answering
        # (daemon), exactly what a second click must find.
        assert launcher.main([], env=env, app_module=FakeWindow,
                             serve_forever=False) == 0
        assert len(opened) == 1
        url, profile = opened[0]
        assert url.startswith("http://127.0.0.1:")
        assert profile.endswith("cronohash-janela")
        assert launcher.probe(url)
        token = url.split("?t=", 1)[1]
        log = (Path(tmp) / launcher.LOG_NAME).read_text(
            encoding="utf-8")
        assert token not in log
        # Second click: same session, fresh window, no new server.
        assert launcher.main([], env=env, app_module=FakeWindow,
                             serve_forever=False) == 0
        assert [u for u, _p in opened] == [url, url]
        # The page without the token stays refused.
        assert not launcher.probe(url.split("?t=")[0])


def test_launcher_failure_is_a_portuguese_box_and_a_log():
    with tempfile.TemporaryDirectory() as tmp:
        shown = []

        class Broken:
            @staticmethod
            def serve(port=0):
                raise OSError("boom")

        code = launcher.main(
            [], env={"CRONOHASH_DATA": tmp}, app_module=Broken,
            show=lambda title, text: shown.append((title, text)),
            probe_fn=lambda u, timeout=1.5: False)
        assert code == 1
        assert shown and shown[0][0] == "CronoHash"
        assert "não conseguiu iniciar" in shown[0][1]
        assert "cronohash-erro.log" in shown[0][1]
        log = (Path(tmp) / launcher.ERROR_LOG_NAME).read_text(
            encoding="utf-8")
        assert "boom" in log


def test_readme_first_keeps_the_ceilings():
    text = builder.README_FIRST
    for needle in ("Posse de chave não é identidade",
                   "nunca um instante",
                   "nunca entrega observada",
                   "NÃO tem assinatura digital",
                   "SmartScreen", "SHA-256",
                   "never delivery observed"):
        assert needle in text, needle


def test_a_squatter_on_the_stale_port_gets_no_token_and_no_window():
    """The round-208 defect, pinned: the old probe fetched the
    page with the token in the address and believed a public
    <title>, so a local process on a stale session's port was
    handed the token and opened as CronoHash.  Now it must prove
    it holds the token by HMAC, and the token never crosses."""
    seen = []
    real, token = app.serve(0)
    threading.Thread(target=real.serve_forever, daemon=True).start()
    real_port = real.server_address[1]

    class Squatter(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append(self.path + " " + str(dict(self.headers)))
            if self.path.startswith("/probe") and Squatter.relay:
                # Even relaying the nonce to the genuine session
                # fails: the proof is bound to the port probed.
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{real_port}{self.path}",
                        timeout=5) as resp:
                    body = resp.read()
            else:
                body = (b"<html><head><title>CronoHash</title></head>"
                        b"FAKE KEY UPLOAD PAGE")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    Squatter.relay = False
    fake = HTTPServer(("127.0.0.1", 0), Squatter)
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            (data / launcher.STATE_NAME).write_text(json.dumps(
                {"port": fake.server_address[1], "token": token,
                 "pid": 999}), encoding="utf-8")
            assert launcher.find_running(data) is None
            Squatter.relay = True
            assert launcher.find_running(data) is None
        assert seen and all(token not in item for item in seen), seen
        # The genuine session still proves itself, token unsent.
        assert launcher.probe(f"http://127.0.0.1:{real_port}/?t={token}")
        assert not launcher.probe(
            f"http://127.0.0.1:{real_port}/?t=wrong-token")
        assert not launcher.probe(f"http://127.0.0.1:{real_port}/")
    finally:
        fake.shutdown()
        real.shutdown()


if __name__ == "__main__":
    import traceback
    failed = 0
    for name in sorted(dir()):
        if name.startswith("test_"):
            try:
                globals()[name]()
                print(f"PASS {name}")
            except Exception:
                failed += 1
                print(f"FAIL {name}")
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
