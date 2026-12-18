"""Windowless CronoHash launcher for Windows (no terminal, ever).

The desktop and Start Menu shortcuts run the bundled
``pythonw.exe`` on this file.  It starts the local app
(``app/cronohash_app.py``, the exact same code the source tree
runs), waits until the app actually answers on 127.0.0.1, and
only then opens CronoHash in its own application window: own
name, own icon, no address bar, no tabs, a window profile of
its own.  Only when no Chromium-family browser offers an app
mode does it fall back to the default browser, and it records
that fallback in the log -- the browser is the exception, never
the product.

A second click finds the session already running and opens a
fresh window onto it instead of starting a second server.  The
session file that makes that possible lives in the person's own
per-user data folder (``%LOCALAPPDATA%\\CronoHash``), because it
carries the per-run token: another local account cannot read it,
a web page cannot read it, and the token is never written to a
log.  The server itself stores no key and no e-mail; closing
the window leaves an idle loopback session that the next click
reuses, and uninstalling or reinstalling ends it first.

Every failure is visible in Portuguese: the traceback goes to
``cronohash-erro.log`` in the data folder and a message box
names that log.  Nothing exits silently, and nothing waits
forever in a black window.  ``--print-address`` is the one
diagnostic path: it prints the session address (token included,
so only to the console of whoever asked) and opens no window.

Standard library only.  The logic is platform-neutral and
unit-tested on Linux with injected factories; only the message
box is Windows-specific, with a printed fallback.
"""

import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Installed layout: this file at the root, app/ beside it.
# Source layout: packaging/windows/, app/ two levels up.
APP_DIR = HERE / "app" if (HERE / "app").is_dir() \
    else HERE.parent.parent / "app"
sys.path.insert(0, str(APP_DIR))

STATE_NAME = "cronohash-sessao.json"
LOG_NAME = "cronohash.log"
ERROR_LOG_NAME = "cronohash-erro.log"
# The app window's own browser profile, inside the data folder:
# it never mixes with the person's everyday browsing (history,
# extensions and signed-in accounts stay out of CronoHash), and
# a dedicated profile is what makes the window its own
# application instead of another tab.  Disposable cache, not
# data: deleting it loses only window state.
APP_PROFILE_NAME = "cronohash-janela"


def data_dir(env=None) -> Path:
    env = os.environ if env is None else env
    explicit = env.get("CRONOHASH_DATA")
    if explicit:
        return Path(explicit)
    local = env.get("LOCALAPPDATA")
    if local:
        return Path(local) / "CronoHash"
    return Path.home() / ".cronohash"


def _stamp() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _append_log(path: Path, text: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(text)
    except OSError:
        pass  # logging must never become the failure


def message_box(title: str, text: str) -> None:
    """Show a Windows message box; print where there is none."""
    try:
        import ctypes

        windll = getattr(ctypes, "windll", None)
        if windll is not None:
            # MB_OK | MB_ICONERROR | MB_SETFOREGROUND
            windll.user32.MessageBoxW(None, text, title,
                                      0x00000010 | 0x00010000)
            return
    except Exception:
        pass
    print(f"{title}\n{text}", file=sys.stderr)


def _redirect_streams(data: Path) -> None:
    """pythonw has no console: sys.stdout/stderr are None there,
    and any stray print would crash on None."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        data.mkdir(parents=True, exist_ok=True)
        stream = (data / LOG_NAME).open("a", encoding="utf-8",
                                        buffering=1)
    except OSError:
        import io

        stream = io.StringIO()
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream


def probe(url: str, timeout: float = 1.5) -> bool:
    """True only when whoever listens at ``url`` proves it holds
    the session token -- without being told it.

    The first version fetched the page with the token in the
    address and believed a public ``<title>``: that authenticated
    the client, not the server, so any local process squatting
    on a stale session's port was handed the token and then
    opened in the app window as CronoHash.  Now the launcher
    sends a fresh nonce to ``/probe`` and checks the HMAC of it
    under the token from the session file (the port bound in,
    so the nonce cannot be relayed to a genuine session
    elsewhere); the token itself never crosses the socket, in
    the address or a header.  A session started by an older
    build has no ``/probe`` and therefore cannot prove itself:
    it counts as not running, and a fresh session starts on a
    new port -- the old idle server keeps no key and no e-mail,
    and uninstalling ends it."""
    parsed = urllib.parse.urlsplit(url)
    token = urllib.parse.parse_qs(parsed.query).get("t", [""])[0]
    if not token or not parsed.port:
        return False
    nonce = secrets.token_hex(32)
    try:
        request = urllib.request.Request(
            f"http://127.0.0.1:{parsed.port}/probe?n={nonce}",
            headers={"User-Agent": "cronohash-launcher"})
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            answer = json.loads(resp.read(4096).decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        return False
    if not isinstance(answer, dict):
        return False
    expected = hmac.new(
        token.encode("utf-8"),
        f"cronohash-probe-v1:{parsed.port}:{nonce}".encode("ascii"),
        hashlib.sha256).hexdigest()
    given = answer.get("proof")
    return isinstance(given, str) and secrets.compare_digest(
        given.encode("utf-8", "surrogatepass"),
        expected.encode("ascii"))

def find_running(data: Path, probe_fn=probe):
    """Address of the session already running, if it proves
    itself over HTTP; otherwise None."""
    try:
        state = json.loads((data / STATE_NAME).read_text(
            encoding="utf-8"))
        port, token = state["port"], state["token"]
        if (not isinstance(port, int) or not 0 < port < 65536
                or not isinstance(token, str) or not token
                or any(c in token for c in " \t\r\n/\\?&#")):
            return None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    url = f"http://127.0.0.1:{port}/?t={token}"
    return url if probe_fn(url) else None


def _wait_ready(url, probe_fn=probe, timeout=30.0,
                sleep=time.sleep) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if probe_fn(url, timeout=1.0):
            return True
        sleep(0.2)
    return probe_fn(url, timeout=1.0)


def _open_window(url, data, show, *, app_module=None,
                 opener=None, startfile=None) -> None:
    """Own application window first; default browser only as a
    logged fallback; a Portuguese box if even that fails."""
    if app_module is None:
        import cronohash_app as app_module
    if app_module.open_own_window(url, profile=data / APP_PROFILE_NAME):
        _append_log(data / LOG_NAME,
                    f"[{_stamp()}] Janela do CronoHash aberta.\n")
        return
    _append_log(data / LOG_NAME,
                f"[{_stamp()}] Nenhum navegador com modo "
                "aplicativo nesta máquina; abrindo no navegador "
                "padrão como reserva.\n")
    opener = webbrowser.open if opener is None else opener
    startfile = getattr(os, "startfile", None) \
        if startfile is None else startfile
    opened = False
    if startfile is not None:
        try:
            startfile(url)
            opened = True
        except Exception:
            opened = False
    if not opened:
        try:
            opened = opener(url) is not False
        except Exception:
            opened = False
    if not opened:
        show("CronoHash",
             "O CronoHash está rodando, mas não consegui abrir a "
             "janela dele nem o seu navegador automaticamente."
             "\n\nAbra o navegador e digite este endereço:\n"
             f"{url}\n\nEle vale só para esta sessão, só nesta "
             "máquina.")


def _fail(data: Path, exc: BaseException, show) -> int:
    log = data / ERROR_LOG_NAME
    _append_log(log,
                f"\n[{_stamp()}] O CronoHash não conseguiu iniciar.\n"
                + "".join(traceback.format_exception(exc)))
    show("CronoHash",
         "O CronoHash não conseguiu iniciar.\n\n"
         f"O erro foi registrado em:\n{log}\n\n"
         "Tente abrir de novo. Se continuar, envie esse arquivo "
         "para quem te passou o CronoHash — ele diz exatamente o "
         "que aconteceu. Nenhum e-mail e nenhuma chave ficam "
         "nesse registro.")
    return 1


def main(argv=None, *, env=None, show=None, probe_fn=probe,
         app_module=None, opener=None, startfile=None,
         serve_forever=True) -> int:
    """Launch windowlessly; never raise, never hang mute."""
    argv = list(sys.argv[1:] if argv is None else argv)
    print_address = "--print-address" in argv
    show = message_box if show is None else show
    data = data_dir(env)
    _redirect_streams(data)
    try:
        data.mkdir(parents=True, exist_ok=True)
        running = find_running(data, probe_fn=probe_fn)
        if running:
            _append_log(data / LOG_NAME,
                        f"[{_stamp()}] Sessão já estava rodando; "
                        "reaproveitando.\n")
            if print_address:
                print(running, flush=True)
            else:
                _open_window(running, data, show,
                             app_module=app_module, opener=opener,
                             startfile=startfile)
            return 0
        if app_module is None:
            import cronohash_app as app_module
        server, token = app_module.serve(0)
        port = server.server_address[1]
        url = f"http://127.0.0.1:{port}/?t={token}"
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        if not _wait_ready(url, probe_fn=probe_fn):
            server.shutdown()
            server.server_close()
            raise RuntimeError(
                "o programa não respondeu em 127.0.0.1 após iniciar")
        # The session file, in the person's own folder, is how a
        # second click finds this session.  The log gets the
        # port and never the token.
        try:
            state = data / STATE_NAME
            state.write_text(json.dumps(
                {"port": port, "token": token, "pid": os.getpid()}),
                encoding="utf-8")
            try:
                state.chmod(0o600)
            except OSError:
                pass
        except OSError:
            pass  # single-instance aid, never a launch gate
        _append_log(data / LOG_NAME,
                    f"[{_stamp()}] CronoHash respondendo em "
                    f"127.0.0.1:{port} (só nesta máquina).\n")
        if print_address:
            print(url, flush=True)
        else:
            _open_window(url, data, show, app_module=app_module,
                         opener=opener, startfile=startfile)
        if not serve_forever:
            return 0
        try:
            thread.join()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            server.server_close()
            try:
                (data / STATE_NAME).unlink()
            except OSError:
                pass
        return 0
    except BaseException as exc:  # visible or nothing
        if isinstance(exc, KeyboardInterrupt):
            return 0
        return _fail(data, exc, show)


if __name__ == "__main__":
    raise SystemExit(main())
