"""Document-consistency pins (v1.3.0 audit correction, v1.4.0 and
v1.5.0 and v1.6.0 rounds).

The audit's real lesson was drift: a formula corrected in one
document stayed copyable in another, a header was required and
nowhere defined, a mode was described with no leaf.  These tests
pin only what is stable and load-bearing -- exact tags, defined
headers, the release number in the status titles, quoted errors
staying quoted -- never prose, and never the test count, which a
test inside the suite cannot state without circularity (the
runner prints it; the documents are closed after a run).
Research logs are history and are not scanned: an old round
recording an old formula is the record working, not drift.
"""

import hashlib
import re
from pathlib import Path

from production_verifier import lite_leaf

ROOT = Path(__file__).resolve().parent.parent
# AUDIT_RESPONSE.md is excluded for the same reason as the logs:
# quoting the corrected formulas is its whole job.
CURRENT = sorted(
    [p for p in ROOT.glob("*.md") if p.name != "AUDIT_RESPONSE.md"]
    + [p for p in (ROOT / "proof-of-concept").glob("*.md")]
    + [p for p in (ROOT / "app").glob("*.md")])


def _text(path):
    return path.read_text(encoding="utf-8")


def _lines_with(needle):
    for path in CURRENT:
        for number, line in enumerate(_text(path).splitlines(), 1):
            if needle in line:
                yield path.name, number, line


def test_no_old_copyable_formula_in_current_documents():
    # Formulas an implementer could once copy out of a current
    # document and build the wrong thing from.  The one that may
    # still appear is the raw-H leaf, only as the cited error.
    banned = [
        "SHA-256(receipt)",
        "SHA-256(canonical body || attachments",
        "SHA-256( canonical_body || attachments",
        "SHA-256(corpo canônico || anexos",
        "SHA-256( corpo_canônico || anexos",
        "hash + anchor only",
        # Round 208: the freshness shorthand too, both languages.
        # It omitted the domain tag, the length framing and the
        # freshness flag, yet sat copyable in the PoC README and
        # in HASH_TIME_BINDING (diagram, step 2, section 8.2)
        # while the top README said there is deliberately no
        # one-line formula.  Current documents point at the
        # exact FE3/FE4 definitions instead; research logs and
        # AUDIT_RESPONSE.md stay history, unscanned above.
        "SHA-256(canonical ||",
        "SHA-256(canônico ||",
    ]
    for needle in banned:
        assert not list(_lines_with(needle)), needle
    for name, number, line in _lines_with("SHA-256(0x00 || H)"):
        assert "earlier draft" in line, (name, number)
    for name, number, line in _lines_with("tens of minutes"):
        assert ('not "tens of minutes"' in line
                or 'never "tens of minutes"' in line), (name, number)


def test_forensic_headers_are_defined_where_they_are_required():
    architecture = _text(ROOT / "ARCHITECTURE.md")
    section = architecture.split("### 3.4", 1)[1].split("\n---", 1)[0]
    assert "X-Forensic-Mode: lite | standard | full" in section
    assert "X-Forensic-Format: FE3 | FE4" in section
    # Both are unsigned hints; the bundle is authoritative and no
    # client may guess.  Pin the discipline, not the sentences.
    assert "unsigned" in section and "authoritative" in section
    assert "never guess" in section or "must not guess" in section
    # One prefix, everywhere: no second spelling in current docs.
    assert not list(_lines_with("X-CronoHash-"))


def test_lite_leaf_payload_is_identical_in_docs_and_code():
    digest = bytes(range(32))
    assert lite_leaf(digest) == hashlib.sha256(
        b"FE-LITE-1\x00" + digest).digest()
    for name in ("ARCHITECTURE.md", "WHITEPAPER.md",
                 "LEGACY_EMAIL.md"):
        assert 'SHA-256("FE-LITE-1"' in _text(ROOT / name), name
    # No other Lite tag anywhere current, code included.
    texts = [(p.name, _text(p)) for p in CURRENT]
    texts.append(("production_verifier.py",
                  _text(ROOT / "proof-of-concept"
                        / "production_verifier.py")))
    for name, text in texts:
        for tag in re.findall(r"FE-LITE-[0-9]+", text):
            assert tag == "FE-LITE-1", (name, tag)
        for tag in re.findall(r"FE-RECEIPT-(?:LEAF-)?[0-9]+", text):
            assert tag in ("FE-RECEIPT-3", "FE-RECEIPT-LEAF-3"), \
                (name, tag)


def test_overclaims_stay_quoted_errors():
    for name, number, line in _lines_with(
            "chain of custody that verifies itself"):
        assert "earlier draft" in line and "wrong" in line, \
            (name, number)
    for name, number, line in _lines_with("trustless"):
        assert ('"trustless"' in line
                and ("avoids" in line or "evita" in line)), \
            (name, number)


    # Round 208, canonicalization is not byte identity: CRLF
    # becoming LF and an added Received: header verify, on
    # purpose, so no current document may promise that one
    # changed byte fails.  The plain-language showcases may not
    # say byte-for-byte at all; the technical documents keep
    # the phrase where it is exact (script equality, an
    # unchanged receipt format), which is why the ban there is
    # the overclaiming sentences, not the words.
    for name in ("README.md", "README.pt-BR.md", "EXPLAINER.md",
                 "EXPLAINER.pt-BR.md"):
        text = _text(ROOT / name).lower()
        for phrase in ("byte for byte", "byte-for-byte",
                       "byte a byte"):
            assert phrase not in text, (name, phrase)
    for needle in ("one changed byte in a *covered* field",
                   "Any covered byte changed",
                   "Qualquer byte coberto alterado",
                   "um único byte alterado num campo",
                   "If a single byte changed after the hash",
                   "Se um único byte mudou depois",
                   # Key possession, never identity (the next
                   # bullet always said so; this one contradicted
                   # it), and no release parenthetical pointing
                   # at VERSION, which moves on without it.
                   "witnessed by the author key",
                   "(2026-12-17, `VERSION`"):
        assert not list(_lines_with(needle)), needle
    # The enumerations of bundle forms carry /3 and Lite, in
    # the sentences that enumerate -- pinned by their stable
    # markers, so a new form forgotten in one place fails here
    # instead of in a reader's head.
    for name, marker in (("README.md", "new formats beside"),
                         ("README.pt-BR.md",
                          "formatos novos ao lado"),
                         ("IMPLEMENTATION.md", "bundle form (")):
        text = _text(ROOT / name)
        assert text.count(marker) == 1, (name, marker)
        # The enumerating sentence itself, not its line: the
        # README status paragraph is one line and already named
        # /3 elsewhere while this sentence forgot it.
        at = text.index(marker)
        start = max(text.rfind(". ", 0, at), text.rfind("\n", 0, at))
        ends = [e for e in (text.find(". ", at), text.find("\n", at))
                if e != -1]
        sentence = text[start:min(ends)]
        for form in ("cronohash-bundle/1", "cronohash-bundle/2",
                     "cronohash-bundle/3", "cronohash-lite/1"):
            assert form in sentence, (name, form)
    verifier = _text(ROOT / "proof-of-concept"
                     / "production_verifier.py")
    assert "bundles /1, /2, /3 and Lite" in verifier.splitlines()[1]


def test_status_titles_carry_the_release_in_version():
    release = _text(ROOT / "VERSION").strip()
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", release)
    assert f"## Status: v{release} " in _text(ROOT / "README.md")
    assert f"## Estado: v{release} " in _text(ROOT / "README.pt-BR.md")
    for name in ("WHITEPAPER.md", "WHITEPAPER.pt-BR.md"):
        status = [line for line in _text(ROOT / name).splitlines()
                  if line.startswith("**Status:**")][0]
        assert f"v{release}" in status, name
    # cronohash.py --version against VERSION is pinned by
    # test_cronohash_cli; the count of tests is pinned nowhere,
    # deliberately (see module docstring).


def test_documented_lab_commands_exist_in_the_code():
    readme = _text(ROOT / "proof-of-concept" / "README.md")
    lab = _text(ROOT / "proof-of-concept" / "acceptance_lab.py")
    verifier = _text(ROOT / "proof-of-concept"
                     / "production_verifier.py")
    for command in ("run-v2", "run-lite", "emit-v2", "emit-lite",
                    "run-full", "emit-full"):
        assert f"acceptance_lab.py {command}" in readme, command
        assert f'"{command}"' in lab, command
    for command in ("verify", "verify-lite"):
        assert f"production_verifier.py {command} " in readme
        assert f'"{command}"' in verifier
    for flag in ("--bundle", "--headers", "--author-key",
                 "--checkpoint", "--chain", "--digest-format",
                 "--pow-limit-bits", "--receipt-key",
                 "--recipient", "--expected-receipt-status",
                 "--status"):
        assert flag in readme, flag
        assert flag in lab + verifier, flag
    # The app command is documented where the lab commands are.
    assert "app/cronohash_app.py" in readme


def test_v140_claims_present_and_the_old_ones_gone():
    # v1.4.0 integrated four fronts and deliberately not a fifth.
    # The stale sentences must not survive in any current document
    # (AUDIT_RESPONSE.md is history, excluded above, and carries a
    # dated update), and the new claims must keep their ceilings:
    # an unsigned test leaf, never a signed or section-8 anchor; a
    # receipt attestation in a regtest lab, never delivery
    # observed; an internal audit, never an independent one; a
    # window.  v1.5.0 (round 203) counted
    # mail diversity on a synthetic corpus: the caveat travels in
    # the same sentence as the number, never a percentage of real
    # mail, and HTML-only stays refused by decision.
    banned = [
        "no Full verdict in the production verifier",
        "No delivery receipt and no Full verdict",
        "sem veredito Completo no verificador",
        "models no UTXO set",
        "has not been observed live yet",
        "no live calendar block checked yet",
        "ainda não foi observado ao vivo",
        "no Portuguese interface",
        "nem interface em português",
        "what ships is Lite and Standard",
        "diversity remains unmeasured",
        "diversity is unmeasured",
        "diversidade continua não medida",
        "No real-world email diversity testing",
        "Sem teste com a diversidade real",
        "name*=` in `Content-Type` rejects",
    ]
    for needle in banned:
        assert not list(_lines_with(needle)), needle
    readme = _text(ROOT / "README.md")
    poc = _text(ROOT / "proof-of-concept" / "README.md")
    ots = _text(ROOT / "proof-of-concept" / "OTS_ANCHOR.md")
    for text in (readme, poc, ots):
        assert "980581" in text and "unsigned" in text
    assert "cronohash-bundle/3" in readme and "UTXO" in readme
    assert "not an independent audit" in readme
    # The synthetic caveat in the same line as every corpus count
    # in the READMEs: a number without it would read as real mail.
    for name, number, line in _lines_with("2,326"):
        assert "synthetic" in line, (name, number)
    for name, number, line in _lines_with("2.326 mensagens"):
        assert "sintético" in line, (name, number)
    assert "not a percentage of real mail" in readme
    assert "HTML-only mail stays refused" in readme
    assert "never delivery observed" in readme
    assert "one calendar of four" in ots
    pt = _text(ROOT / "README.pt-BR.md")
    assert "980581" in pt and "não assinada" in pt
    assert "não é auditoria independente" in pt
    assert "não é um percentual do e-mail real" in pt
    assert "só-HTML continua recusado" in pt
    # One release number: VERSION, the CLI and the app.
    core = _text(ROOT / "proof-of-concept" / "cronohash.py")
    app = _text(ROOT / "app" / "cronohash_app.py")
    release = _text(ROOT / "VERSION").strip()
    assert f'__version__ = "{release}"' in core
    assert "core.__version__" in app and "--version" in app
    # The app reaches into no private core name.
    assert not re.search(r"core\._[a-z]", app)


def test_v160_installer_claims_and_the_download_itself():
    # v1.6.0 (round 207) built the installer the documents used
    # to say was missing.  The old sentences must not survive in
    # any current document, the emulation limit travels with the
    # claim, and the file in download/ is the file the READMEs
    # describe -- same name, same size, same SHA-256 -- so a
    # rebuilt installer with stale instructions fails here
    # instead of on a person's machine.
    banned = [
        "no Windows installer",
        "sem instalador Windows",
        "nenhum instalador Windows",
        "não há instalador Windows",
        "ainda não existe instalador",
        "a window, not an installer",
        "uma janela, não um instalador",
    ]
    for needle in banned:
        assert not list(_lines_with(needle)), needle
    release = _text(ROOT / "VERSION").strip()
    name = f"CronoHash-Setup-{release}.exe"
    exe = ROOT / "download" / name
    assert exe.is_file() and exe.read_bytes()[:2] == b"MZ"
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    checksum = _text(ROOT / "download" / (name + ".sha256")).strip()
    assert checksum == f"{digest}  {name}"
    readme = _text(ROOT / "README.md")
    pt = _text(ROOT / "README.pt-BR.md")
    for text in (readme, pt, _text(ROOT / "app" / "README.md")):
        assert name in text and digest in text
        assert "SmartScreen" in text
    assert f"{exe.stat().st_size:,} bytes" in readme
    # Round 208: the app README states the size too, and the
    # Portuguese manual names the installer a person downloads;
    # both were true and unpinned, the usual way drift starts.
    assert f"{exe.stat().st_size:,} bytes" in _text(
        ROOT / "app" / "README.md")
    assert name in _text(ROOT / "app" / "MANUAL.pt-BR.md")
    assert f"{exe.stat().st_size:,}".replace(",", ".") + " bytes" in pt
    # The limit in the same breath, in both languages, wherever
    # the installer is offered; unsigned never dressed up.
    assert ("tested as a user under Wine in Windows 11 mode, not "
            "yet retested by the author on real Windows 11") in readme
    assert ("testado como usuário no Wine em modo Windows 11; o "
            "Windows 11 real ainda não foi retestado pelo autor") in pt
    assert "unsigned" in readme and "sem assinatura digital" in pt
    assert "Executar assim mesmo" in pt
    # The ceilings survive the packaging.
    assert "key possession is not identity" in readme
    assert "posse de chave não é identidade" in pt
    assert "never delivery observed" in readme
    assert "nunca entrega observada" in pt
