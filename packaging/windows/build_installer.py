#!/usr/bin/env python3
"""Build the CronoHash Windows installer (.exe) with NSIS.

Usage:
    python3 packaging/windows/build_installer.py [source-dir] [out-dir]

Produces ``CronoHash-Setup-<version>.exe`` plus its ``.sha256``:
a Portuguese step-by-step wizard, per-user install (no
administrator), desktop and Start Menu shortcuts with the
CronoHash icon, and an uninstaller that never touches the
person's keys, proof bundles or e-mail (they never lived inside
the program).  The pipeline is the one already proven by the
sibling projects, adapted, not reinvented: the official Python
embeddable distribution for Windows amd64, pinned by version,
URL and SHA-256 below, bundled under ``python\\`` so nothing
needs to be pre-installed; a windowless launcher the shortcut
runs with ``pythonw.exe``; NSIS MUI2 in Brazilian Portuguese.

The payload is the source itself, named file by file below --
the app, the exact core modules it imports, the manual, the
license -- never a compiled copy nobody can read, and never the
test suite or the research logs.  ``manifest.json`` inside the
install records the version and the SHA-256 of every payload
file, so an installed copy can be compared with the source
tree.  The builder fetches the pinned interpreter from
python.org (cached outside the repo) or takes
``CRONOHASH_PYTHON_EMBED_ZIP``, and refuses loudly on any hash
mismatch; unverified interpreter bytes are never bundled.

Requires NSIS (``makensis``, 3.x) on the build machine.  The
installer is **unsigned** -- SmartScreen may warn on first
launch; the download instructions explain that in Portuguese
beside the SHA-256, and signing (and the certificate it needs)
is optional later polish, not a gate.  amd64 only, no
auto-update: a new version is a new download, and installing
over an old copy keeps everything that matters because none of
it lives in the install folder.
"""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

# The bundled interpreter, pinned.  Bump all three together.
EMBED_PYTHON_VERSION = "3.12.10"
EMBED_PYTHON_FILENAME = \
    f"python-{EMBED_PYTHON_VERSION}-embed-amd64.zip"
EMBED_PYTHON_URL = (
    f"https://www.python.org/ftp/python/{EMBED_PYTHON_VERSION}/"
    f"{EMBED_PYTHON_FILENAME}")
EMBED_PYTHON_SHA256 = (
    "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3")
EMBED_CACHE_ENV = "CRONOHASH_EMBED_CACHE"
EMBED_ZIP_ENV = "CRONOHASH_PYTHON_EMBED_ZIP"
MAX_EMBED_BYTES = 32 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024

# The payload, named: (in the source tree, in the install).
# The core modules are exactly the import closure of
# app/cronohash_app.py -- cronohash, ots_anchor, mail_canonical,
# mail_fe4, merkle_demo, production_verifier, signed_bundle_verifier
# -- pinned by test
# against the imports, so a new core dependency cannot ship a
# broken installer silently.
PAYLOAD_FILES = (
    ("packaging/windows/cronohash_launcher.pyw",
     "cronohash_launcher.pyw"),
    ("app/cronohash_app.py", "app/cronohash_app.py"),
    ("app/ui.html", "app/ui.html"),
    ("app/icon.svg", "app/icon.svg"),
    ("app/MANUAL.pt-BR.md", "MANUAL.pt-BR.md"),
    ("proof-of-concept/cronohash.py", "proof-of-concept/cronohash.py"),
    ("proof-of-concept/ots_anchor.py",
     "proof-of-concept/ots_anchor.py"),
    ("proof-of-concept/mail_canonical.py",
     "proof-of-concept/mail_canonical.py"),
    ("proof-of-concept/mail_fe4.py", "proof-of-concept/mail_fe4.py"),
    ("proof-of-concept/merkle_demo.py",
     "proof-of-concept/merkle_demo.py"),
    ("proof-of-concept/production_verifier.py",
     "proof-of-concept/production_verifier.py"),
    ("proof-of-concept/signed_bundle_verifier.py",
     "proof-of-concept/signed_bundle_verifier.py"),
    ("LICENSE", "LICENSE"),
    ("VERSION", "VERSION"),
)

_REQUIRED_EMBED_ENTRIES = {
    "LICENSE.txt", "libcrypto-3.dll", "libffi-8.dll",
    "libssl-3.dll", "pyexpat.pyd", "python.exe", "python3.dll",
    "python312._pth", "python312.dll", "python312.zip",
    "pythonw.exe", "select.pyd", "unicodedata.pyd",
    "vcruntime140.dll", "vcruntime140_1.dll", "_bz2.pyd",
    "_ctypes.pyd", "_decimal.pyd", "_elementtree.pyd",
    "_hashlib.pyd", "_lzma.pyd", "_multiprocessing.pyd",
    "_overlapped.pyd", "_queue.pyd", "_socket.pyd", "_ssl.pyd",
}
# Rewritten ._pth: stdlib zip, the interpreter's own folder, and
# the install root, app/ and proof-of-concept/, so the
# launcher, the app and even the core command line are importable
# (the CLI under ._pth isolation was a hidden-client find)
# even under ._pth isolation.  No "import site": nothing is
# pip-installed, ever.
_PTH_CONTENT = ("python312.zip\r\n.\r\n..\r\n..\\app\r\n"
                "..\\proof-of-concept\r\n")

README_FIRST = """\
CronoHash — leia isto primeiro / read this first
================================================

O que é / What this is
----------------------
O CronoHash instalado: a prova do e-mail sem depender da palavra
do servidor, em português, na janela dele, só na sua máquina.
Abra pelo ícone CronoHash na área de trabalho ou no menu Iniciar.
Não precisa instalar Python nem nenhum outro programa: o
interpretador vem embutido na pasta python, junto da licença dele
(python/LICENSE.txt). Funciona sem internet; a única coisa que
usa a rede é a prova de tempo opcional, e só depois de a tela
mostrar exatamente o que sai e você mandar. O manual curto é uma
aba dentro do programa e também está aqui (MANUAL.pt-BR.md).

Suas chaves, seus pacotes de prova e seus e-mails ficam onde você
os guardar — nunca dentro do programa. Desinstalar remove o
programa, os atalhos e a pasta de dados dele (registros, sessão e
janela), e não toca em nada seu. Se algo der errado ao abrir, uma
caixa em português explica e aponta o registro cronohash-erro.log
em %LOCALAPPDATA%\\CronoHash — nunca uma janela preta muda.

CronoHash installed: proof of e-mail without depending on the
server's word, Portuguese first (English one tap away), in its
own window, on your machine only. Open it from the CronoHash icon
on the desktop or in the Start Menu. No Python or other program
needs installing: the interpreter is bundled in the python folder,
with its license. It works offline; the only network use is the
opt-in proof of time, after the screen shows exactly what leaves
and you say so. Your keys, proof bundles and e-mail live where
you keep them, never inside the program; uninstalling touches
none of them.

O que isto prova — e o que não prova
------------------------------------
Uma assinatura prova que quem tinha a chave assinou exatamente
aquele conteúdo. Posse de chave não é identidade: não prova qual
pessoa tinha a chave, nem que o e-mail foi enviado ou recebido,
nem que o conteúdo é verdadeiro e, sozinha, nem quando. Tempo,
quando provado, é sempre uma janela, nunca um instante. Um recibo
é uma atestação assinada, nunca entrega observada.

A signature proves that whoever held the key signed exactly that
content. Key possession is not identity; time, when proven, is
always a window, never an instant; a receipt is a signed
attestation, never delivery observed.

Limites honestos / Honest limits
--------------------------------
- Este instalador NÃO tem assinatura digital. O SmartScreen do
  Windows pode avisar que impediu um aplicativo não reconhecido
  de iniciar. Só continue com uma cópia baixada de uma fonte em
  que você confia, conferindo antes o SHA-256 dela com o
  publicado ao lado do download.
- This installer is UNSIGNED. SmartScreen may warn that it
  prevented an unrecognized app from starting. Only continue for
  a copy from a source you trust, checking its SHA-256 against
  the published one first.
- Windows 64 bits (amd64). Não há atualização automática: versão
  nova é um download novo. / 64-bit Windows; no auto-update.
- A janela é desenhada por um navegador da família Chromium em
  modo aplicativo, com perfil próprio; se nenhum existir na
  máquina, o CronoHash abre no navegador padrão e registra isso.
- Prova de conceito séria, não produto auditado: sem auditoria
  independente do código, sem adoção. A chave não tem senha; a
  proteção dela é onde você a guarda.
- manifest.json registra a versão e o SHA-256 de cada arquivo do
  programa, para comparar esta cópia com o código-fonte.
"""


class BuildError(ValueError):
    """The installer cannot be built as requested."""


def read_version(source: Path) -> str:
    version = (source / "VERSION").read_text(
        encoding="utf-8").strip()
    parts = version.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise BuildError(f"VERSION is not a release number: {version!r}")
    core = (source / "proof-of-concept" / "cronohash.py").read_text(
        encoding="utf-8")
    if f'__version__ = "{version}"' not in core:
        raise BuildError(
            "VERSION and cronohash.py __version__ disagree; "
            "refusing to build an installer that lies about itself")
    return version


def _check_embed_bytes(raw: bytes) -> bytes:
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EMBED_PYTHON_SHA256:
        raise BuildError(
            f"Python embeddable zip SHA-256 is {digest}, expected "
            f"the pinned {EMBED_PYTHON_SHA256} for "
            f"{EMBED_PYTHON_FILENAME}; refusing to bundle "
            "unverified interpreter bytes")
    return raw


def fetch_embed_zip(explicit=None) -> bytes:
    """The pinned embeddable zip, verified by SHA-256.

    Source order: an explicit path, ``CRONOHASH_PYTHON_EMBED_ZIP``,
    the cache outside the repo, then the pinned python.org URL
    into that cache.  Any hash mismatch refuses loudly."""
    chosen = explicit or os.environ.get(EMBED_ZIP_ENV)
    if chosen:
        path = Path(chosen)
        if not path.is_file() or path.stat().st_size > MAX_EMBED_BYTES:
            raise BuildError(
                f"Python embeddable zip is missing or too large: {chosen}")
        return _check_embed_bytes(path.read_bytes())
    cache_dir = Path(os.environ.get(EMBED_CACHE_ENV)
                     or Path.home() / ".cache" / "cronohash")
    cached = cache_dir / EMBED_PYTHON_FILENAME
    if cached.is_file() and not cached.is_symlink() \
            and cached.stat().st_size <= MAX_EMBED_BYTES:
        raw = cached.read_bytes()
        if hashlib.sha256(raw).hexdigest() == EMBED_PYTHON_SHA256:
            return raw
    try:
        request = urllib.request.Request(
            EMBED_PYTHON_URL,
            headers={"User-Agent": "cronohash-installer-builder"})
        with urllib.request.urlopen(request, timeout=120) as response:
            raw = response.read(MAX_EMBED_BYTES + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise BuildError(
            f"could not download {EMBED_PYTHON_URL} ({exc}); set "
            f"{EMBED_ZIP_ENV} to a local copy of "
            f"{EMBED_PYTHON_FILENAME}") from None
    if len(raw) > MAX_EMBED_BYTES:
        raise BuildError("downloaded embeddable zip exceeds the cap")
    _check_embed_bytes(raw)
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(raw)
    except OSError:
        pass  # the cache is a convenience, never a build gate
    return raw


def embed_files(raw: bytes) -> dict:
    """Interpreter entries for the payload, ._pth rewritten."""
    files = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for info in archive.infolist():
                name = info.filename
                if (name.endswith("/") or "/" in name or "\\" in name
                        or name in ("", ".", "..")):
                    raise BuildError(
                        f"unexpected entry in embeddable zip: {name!r}")
                if name in files or info.file_size > MAX_MEMBER_BYTES:
                    raise BuildError(
                        f"duplicate or oversized entry: {name}")
                files[name] = archive.read(info)
    except zipfile.BadZipFile:
        raise BuildError("embeddable zip is not a readable zip") from None
    missing = sorted(_REQUIRED_EMBED_ENTRIES - set(files))
    if missing:
        raise BuildError(
            f"embeddable zip is missing entries the app needs: "
            f"{', '.join(missing)}")
    if not files["python.exe"].startswith(b"MZ") \
            or not files["pythonw.exe"].startswith(b"MZ"):
        raise BuildError("bundled interpreter is not a Windows executable")
    files["python312._pth"] = _PTH_CONTENT.encode("utf-8")
    return files


def build_payload(source: Path, dest: Path, version: str,
                  embed_raw: bytes) -> dict:
    """Write the install tree; return its manifest."""
    hashes = {}
    for rel_source, rel_dest in PAYLOAD_FILES:
        path = source / rel_source
        if path.is_symlink() or not path.is_file():
            raise BuildError(f"payload file missing or a symlink: {path}")
        data = path.read_bytes()
        target = dest / rel_dest
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        hashes[rel_dest] = hashlib.sha256(data).hexdigest()
    readme = README_FIRST.encode("utf-8")
    (dest / "LEIA-ME.txt").write_bytes(readme)
    hashes["LEIA-ME.txt"] = hashlib.sha256(readme).hexdigest()
    for name, data in sorted(embed_files(embed_raw).items()):
        target = dest / "python" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        hashes[f"python/{name}"] = hashlib.sha256(data).hexdigest()
    manifest = {
        "format": "cronohash-windows-install/1",
        "name": "CronoHash",
        "version": version,
        "python": {"version": EMBED_PYTHON_VERSION,
                   "source": EMBED_PYTHON_URL,
                   "embed_zip_sha256": EMBED_PYTHON_SHA256},
        "files_sha256": dict(sorted(hashes.items())),
    }
    (dest / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    return manifest


def build_installer(source: Path, out: Path, embed_zip=None) -> Path:
    makensis = shutil.which("makensis")
    if makensis is None:
        raise BuildError(
            "makensis (NSIS 3.x) not found on this machine; install "
            "NSIS to build the Windows installer")
    windows = source / "packaging" / "windows"
    needed = {name: windows / name for name in
              ("cronohash.nsi", "cronohash.ico", "wizard-welcome.bmp",
               "wizard-header.bmp", "LICENCA.txt")}
    # The wizard page: plain Portuguese first, the original
    # license below it.  The payload still carries LICENSE.
    needed["LICENSE"] = windows / "LICENCA.txt"
    for path in needed.values():
        if not path.is_file():
            raise BuildError(f"missing {path}")
    version = read_version(source)
    out.mkdir(parents=True, exist_ok=True)
    exe = out / f"CronoHash-Setup-{version}.exe"
    with tempfile.TemporaryDirectory(prefix="cronohash-installer-") as tmp:
        payload = Path(tmp) / "payload"
        payload.mkdir()
        build_payload(source, payload, version,
                      fetch_embed_zip(embed_zip))
        cmd = [makensis,
               f"-DVERSION={version}",
               f"-DPAYLOAD={payload}",
               f"-DOUTFILE={exe.resolve()}",
               f"-DICON={needed['cronohash.ico'].resolve()}",
               f"-DLICENSE={needed['LICENSE'].resolve()}",
               f"-DWELCOME={needed['wizard-welcome.bmp'].resolve()}",
               f"-DHEADER={needed['wizard-header.bmp'].resolve()}",
               str(needed["cronohash.nsi"].resolve())]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0 or not exe.is_file():
            raise BuildError(
                "makensis failed:\n" + proc.stdout + proc.stderr)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    (out / (exe.name + ".sha256")).write_text(
        f"{digest}  {exe.name}\n", encoding="utf-8")
    print(f"built {exe}")
    print(f"  version {version}, {exe.stat().st_size} bytes")
    print(f"  sha256 {digest}")
    print("  unsigned: SmartScreen may warn on first launch; the "
          "download instructions explain it beside this hash")
    return exe


def main(argv) -> int:
    here = Path(__file__).resolve()
    source = Path(argv[0]) if argv else here.parent.parent.parent
    out = Path(argv[1]) if len(argv) > 1 else source / "download"
    try:
        build_installer(source, out)
    except BuildError as exc:
        print(f"build refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
