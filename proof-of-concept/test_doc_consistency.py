"""Document-consistency pins (v1.3.0, external-audit correction).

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
    + [p for p in (ROOT / "proof-of-concept").glob("*.md")])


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
    for command in ("run-v2", "run-lite", "emit-v2", "emit-lite"):
        assert f"acceptance_lab.py {command}" in readme, command
        assert f'"{command}"' in lab, command
    for command in ("verify", "verify-lite"):
        assert f"production_verifier.py {command} " in readme
        assert f'"{command}"' in verifier
    for flag in ("--bundle", "--headers", "--author-key",
                 "--checkpoint", "--chain", "--digest-format",
                 "--pow-limit-bits"):
        assert flag in readme, flag
        assert flag in lab + verifier, flag
    # The receipt non-claim the audit correction hardened: no
    # current document may quietly restore a Full verdict.
    assert "no Full verdict in the" in readme
