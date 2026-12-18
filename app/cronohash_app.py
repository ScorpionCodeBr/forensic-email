#!/usr/bin/env python3
"""CronoHash for a person who does not use a terminal.

A local app, standard library only.  It serves one page to this
machine alone (127.0.0.1, a fresh secret token per run -- the page itself\nneeds it, in the address the program opens -- no account,
no network by default) and calls the exact functions of
``proof-of-concept/cronohash.py`` -- FE4 canonicalization, the
strict bundle/key/anchor readers, Ed25519, the OpenTimestamps
client.  No cryptography is reimplemented here; this file is
orchestration, human sentences and a window.

Portuguese is the first language of the interface; English is one
tap away.  The verdict keeps the command line's honesty, in both:
possession of a key is not identity, a window is never an instant,
pending is not anchored, and without an anchor there is no proof
of time at all.

Run it today:

    python3 app/cronohash_app.py

It opens its own window when a Chromium-family browser offers an
app mode, and falls back to the default browser otherwise.  Since
v1.6.0 there is also an unsigned Windows installer
(``packaging/windows/``, the file in ``download/``): embedded
Python, a Portuguese step-by-step wizard, a desktop icon and this
exact app in its own window, no terminal -- tested as a user under
Wine in Windows 11 mode, not yet retested by the author on real
Windows 11, which app/README.md says in the same breath.

Security shape, because a local server is still a server: bound to
127.0.0.1 only, every API call must carry the per-run token in a
header (a web page you visit does not know it, and cannot read it
cross-origin), the Host header must be loopback (DNS rebinding),
no CORS, a strict CSP, no caching, and bounded request bodies.
The private key is never stored by the server: it is generated,
handed to you to save, and sent back by your own window only for
the signing you asked for -- and read in memory by the core's
strict reader, never written to a file here, not even briefly.
Other uploaded files live in memory, plus a temporary directory
that is deleted with the request when the strict readers of the
core need a path.
"""

import argparse
import base64
import binascii
import datetime
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / "proof-of-concept"
sys.path.insert(0, str(CORE))

import cronohash as core          # noqa: E402
import ots_anchor                 # noqa: E402

MAX_FILE = 25 * 1024 * 1024       # one .eml, bundle, key or receipt
MAX_BODY = 80 * 1024 * 1024       # JSON with base64 files in it


class AppError(Exception):
    """A problem the interface can say in a human sentence.

    ``code`` is the sentence's name in both languages (the words
    live in ui.html); ``detail`` is the core's exact technical
    reason, shown collapsed, never hidden and never the headline.
    """

    def __init__(self, code, detail="", **fields):
        super().__init__(code)
        self.code, self.detail, self.fields = code, detail, fields


# ---------------------------------------------------------------------------
# The canonicalizer's refusals, translated by family.
#
# FE4 refuses what readers would exhibit in disagreement, in hundreds
# of precise English sentences.  A lawyer needs the family and what to
# do about it; the exact sentence stays available as technical detail.
# Order matters: the specific families first, the honest catch-all last.
# ---------------------------------------------------------------------------

_REASON_FAMILIES = (
    (("no text/plain", "html-only", "no unambiguous body",
      "first text/plain"), "html_only"),
    (("encoded-word in content-disposition",
      "raw non-ascii bytes; rfc 2231", "filename*"), "attachment_name_encoding"),
    (("name and filename", "disagree"), "attachment_name_disagrees"),
    (("reserved device name", "path separator", "trailing dot",
      "255 utf-8", "invisible format"), "attachment_name_unsafe"),
    (("covered header 'date'", "date-time"), "bad_date"),
    (("no blank line", "malformed header", "lone cr",
      "continuation line", "control character"), "malformed_headers"),
    (("boundary", "multipart"), "broken_structure"),
    (("base64", "quoted-printable", "transfer-encoding"), "broken_encoding"),
    (("charset",), "unknown_charset"),
    (("duplicate", "more than once", "appears more"), "duplicated_field"),
    (("encoded-word",), "encoded_word"),
    (("raw non-ascii", "non-ascii bytes"), "raw_accents"),
    (("header",), "header_problem"),
)


def reason_code(detail: str) -> str:
    low = detail.lower()
    for needles, code in _REASON_FAMILIES:
        if any(n in low for n in needles):
            return code
    return "rejected_other"


def _canonical_or_explain(raw, hash_format="FE4", salt=None):
    try:
        return core.summary_and_digest(
            raw, hash_format, salt if salt is not None else bytes(32))
    except ValueError as exc:
        raise AppError(reason_code(str(exc)), str(exc)) from None


def _looks_like_email(raw: bytes) -> bool:
    head = raw[:8192]
    return b":" in head.split(b"\n", 1)[0] or b"\nFrom:" in head \
        or head.lower().startswith((b"from:", b"from ", b"return-path:",
                                    b"received:", b"date:", b"subject:",
                                    b"mime-version:", b"content-type:",
                                    b"to:", b"delivered-to:", b"x-"))


def check_email_bytes(raw: bytes, name: str = "") -> None:
    if not raw:
        raise AppError("empty_file")
    if len(raw) > MAX_FILE:
        raise AppError("too_big")
    if raw.lstrip()[:1] in (b"{", b"["):
        raise AppError("that_is_json")
    if raw[:4] == b"%PDF":
        raise AppError("that_is_pdf")
    if raw[:2] == b"PK":
        raise AppError("that_is_zip")
    if b"\x00" in raw[:4096] or not _looks_like_email(raw):
        raise AppError("not_an_email", name)


class _TempFiles:
    """Paths for the core's strict readers, deleted with the request."""

    def __init__(self):
        self._dir = tempfile.TemporaryDirectory(prefix="cronohash-")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._dir.cleanup()

    def put(self, name, raw: bytes) -> Path:
        path = Path(self._dir.name) / name
        path.write_bytes(raw)
        return path

    def scrub(self, text: str) -> str:
        """Core refusals name the path they read; that path is a
        temporary directory of ours, and on Windows %TEMP%
        carries the account name.  The person needs the reason,
        never our scratch path."""
        return text.replace(self._dir.name, "<temporary>")


def _load_bundle(raw: bytes, tmp):
    if not raw:
        raise AppError("empty_file")
    if raw.lstrip()[:1] != b"{":
        raise AppError("bundle_not_json")
    if _peek_format(raw) == core.KEY_FORMAT:
        raise AppError("that_is_a_key")
    if _peek_format(raw) == core.ANCHOR_FORMAT:
        raise AppError("that_is_a_receipt")
    try:
        bundle = core.load_bundle(tmp.put("bundle.json", raw))
        crypto = core.bundle_crypto(bundle)
    except core.CliError as exc:
        raise AppError("bundle_invalid", tmp.scrub(str(exc))) from None
    return bundle, crypto


def _load_key(raw: bytes):
    # The core reads a key in memory with the exact strictness
    # of its path reader (one function in the core, so the two
    # cannot drift), so the private seed never exists as a file
    # of ours -- not in a temporary directory, not briefly.
    # "In memory" is not "wiped": the seed lives in this process
    # while the request holds it, and swap is the operating
    # system's business.  No path stands in a refusal either, so
    # there is no scratch path to scrub out of the detail.
    if raw.lstrip()[:1] != b"{":
        raise AppError("key_not_json")
    if _peek_format(raw) == core.BUNDLE_FORMAT:
        raise AppError("that_is_a_bundle")
    try:
        return core.load_key_bytes(raw)
    except core.CliError as exc:
        raise AppError("key_invalid", str(exc)) from None


def _peek_format(raw):
    """Only to name the mix-up in a sentence; the strict readers
    of the core still judge the file itself."""
    try:
        data = json.loads(raw.decode("utf-8"))
        return data.get("format") if isinstance(data, dict) else None
    except (ValueError, UnicodeDecodeError):
        return None


# ---------------------------------------------------------------------------
# The four flows.  Each returns plain data; the words are the UI's.
# ---------------------------------------------------------------------------

def make_key() -> dict:
    seed = secrets.token_bytes(32)
    public = core.ed25519_public_key(seed)
    document = {"format": core.KEY_FORMAT, "seed_hex": seed.hex(),
                "public_key_hex": public.hex()}
    return {"key_text": json.dumps(document, indent=2) + "\n",
            "public_key_hex": public.hex(),
            "fingerprint": core.fingerprint(public)}


def key_info(raw: bytes) -> dict:
    _seed, public = _load_key(raw)
    return {"public_key_hex": public.hex(),
            "fingerprint": core.fingerprint(public)}


def inspect_email(raw: bytes, name: str = "") -> dict:
    check_email_bytes(raw, name)
    summary, _digest = _canonical_or_explain(raw)
    return {"summary": summary, "hash_format": "FE4"}


def sign_email(raw: bytes, key_raw: bytes, name: str = "") -> dict:
    """FE4 only: the app never offers the format that lets a
    renamed attachment pass.  Verifying an old FE3 bundle still
    works, with its limits stated."""
    check_email_bytes(raw, name)
    seed, public = _load_key(key_raw)
    salt = secrets.token_bytes(32)
    summary, digest = _canonical_or_explain(raw, "FE4", salt)
    bundle = {
        "format": core.BUNDLE_FORMAT, "hash_format": "FE4",
        "digest_hex": digest.hex(), "salt_hex": salt.hex(),
        "public_key_hex": public.hex(),
        "signature_hex": core.author_sign_ed25519(seed, digest).hex(),
        "signer_clock_claim_utc": datetime.datetime.now(
            datetime.timezone.utc).isoformat(timespec="seconds"),
        "summary": summary,
    }
    return {"bundle_text": json.dumps(bundle, indent=2,
                                      ensure_ascii=False) + "\n",
            "summary": summary,
            "fingerprint": core.fingerprint(public),
            "public_key_hex": public.hex(),
            "clock_claim": bundle["signer_clock_claim_utc"]}


def _safe_summary(summary) -> dict:
    """A bundle's readable summary, reduced to shapes the window
    can display.

    The summary is presenter input: the core's strict reader
    checks only that it is a dict, because the verdict never
    trusts it (it is recomputed and compared whole).  Display
    must not trust it either -- ``parts`` as an integer once
    crashed the mismatch screen with a 500 and blanked the
    anchor preview.  So anything shown passes through here:
    known fields, strings where strings belong, a list of part
    dicts, sizes that are plain non-negative integers, bounded
    counts and lengths.  Whatever does not fit is dropped, not
    rendered; an unrecognisable summary degrades to ``{}``.
    The exact comparison in ``verify_email`` still uses the
    bundle's raw summary, so sanitising for display can never
    turn an altered description into a pass."""
    if not isinstance(summary, dict):
        return {}
    out = {}
    for field in ("from", "to", "date", "subject"):
        value = summary.get(field)
        if isinstance(value, str):
            out[field] = value[:4000]
    parts = summary.get("parts")
    if isinstance(parts, list):
        clean = []
        for part in parts[:1000]:
            if not isinstance(part, dict):
                continue
            item = {}
            for field in ("role", "content_type", "filename",
                          "disposition", "content_id"):
                value = part.get(field)
                if isinstance(value, str):
                    item[field] = value[:1000]
            size = part.get("size_bytes")
            if isinstance(size, int) and not isinstance(size, bool) \
                    and 0 <= size < 2 ** 40:
                item["size_bytes"] = size
            clean.append(item)
        out["parts"] = clean
    sizes = summary.get("attachment_sizes_bytes")
    if isinstance(sizes, list):
        out["attachment_sizes_bytes"] = [
            n for n in sizes[:1000]
            if isinstance(n, int) and not isinstance(n, bool)
            and 0 <= n < 2 ** 40]
    return out


def _summary_differences(described, presented):
    """What visibly differs between the bundle's description and
    the message in hand.  The description is NOT signed, so this
    is a reading aid the UI labels as such -- the failure itself
    comes from the digest, never from this list.  Presenter
    input reaches it only through ``_safe_summary``, so no shape
    of bundle can raise here."""
    diffs = []
    described = _safe_summary(described)
    for field in ("from", "to", "date", "subject"):
        if described.get(field) != presented.get(field):
            diffs.append({"kind": "header", "field": field,
                          "described": described.get(field),
                          "presented": presented.get(field)})
    old = described.get("parts") or []
    new = presented.get("parts") or []
    if len(old) != len(new):
        diffs.append({"kind": "part_count", "described": len(old),
                      "presented": len(new)})
    for i, (a, b) in enumerate(zip(old, new)):
        for field in ("filename", "content_type", "disposition",
                      "size_bytes"):
            if a.get(field) != b.get(field):
                diffs.append({"kind": "part", "index": i,
                              "field": field,
                              "described": a.get(field),
                              "presented": b.get(field)})
    return diffs

def verify_email(raw, bundle_raw, anchor_raw=None, pinned="",
                 name="") -> dict:
    """The command line's checks, in the command line's order,
    returning a verdict instead of printing one.  A failure is a
    result, not an exception: the screen owes the person the two
    columns either way."""
    check_email_bytes(raw, name)
    with _TempFiles() as tmp:
        bundle, (digest, salt, public, signature) = _load_bundle(
            bundle_raw, tmp)
        fmt = bundle["hash_format"]
        base = {"hash_format": fmt,
                "fingerprint": core.fingerprint(public),
                "public_key_hex": public.hex(),
                "clock_claim": bundle["signer_clock_claim_utc"],
                "pinned": bool(pinned.strip())}

        if pinned.strip():
            text = "".join(pinned.split()).lower()
            try:
                expected = bytes.fromhex(text)
            except ValueError:
                raise AppError("pinned_key_malformed") from None
            if len(expected) != 32:
                raise AppError("pinned_key_malformed")
            if expected != public:
                return {**base, "verdict": "failed",
                        "failure": "different_key",
                        "pinned_fingerprint":
                            core.fingerprint(expected)}

        try:
            summary, recomputed = core.summary_and_digest(raw, fmt, salt)
        except ValueError as exc:
            return {**base, "verdict": "failed",
                    "failure": "no_canonical_form",
                    "reason": reason_code(str(exc)),
                    "detail": tmp.scrub(str(exc))}
        base["summary"] = summary
        if recomputed != digest:
            return {**base, "verdict": "failed",
                    "failure": "content_mismatch",
                    "differences": _summary_differences(
                        bundle["summary"], summary)}
        if not core.author_verify_ed25519(public, digest, signature):
            return {**base, "verdict": "failed",
                    "failure": "bad_signature"}
        if summary != bundle["summary"]:
            return {**base, "verdict": "failed",
                    "failure": "summary_altered"}

        anchor = None
        if anchor_raw:
            try:
                receipt, verdict = core.load_anchor(
                    tmp.put("anchor.json", anchor_raw), digest, signature)
            except core.CliError as exc:
                return {**base, "verdict": "failed",
                        "failure": "anchor_refused",
                        "detail": tmp.scrub(str(exc))}
            if (verdict["state"] in ("invalid", "no_known_attestation")
                    or any(c["state"] == "invalid"
                           for c in verdict["calendars"])):
                return {**base, "verdict": "failed",
                        "failure": "anchor_broken",
                        "detail": verdict["state"]}
            anchor = _anchor_view(verdict, receipt)
        return {**base, "verdict": "ok", "anchor": anchor}


def _anchor_view(verdict, receipt):
    return {
        "state": verdict["state"],
        "groups": verdict.get("independent_groups_answered"),
        "calendars": [
            {"calendar": core.safe_display(c["calendar"]),
             "state": c["state"],
             "attestations": [
                 {"type": a["type"], "height": a.get("height")}
                 for a in c.get("attestations", [])
                 if a["type"] in ("bitcoin", "litecoin")]}
            for c in verdict["calendars"]],
        "failures": [
            {"calendar": core.safe_display(f.get("calendar")),
             "error": core.safe_display(f.get("error"))}
            for f in receipt.get("failures", [])],
    }


def _checked_bundle(bundle_raw, tmp):
    bundle, (digest, _salt, public, signature) = _load_bundle(
        bundle_raw, tmp)
    if not core.author_verify_ed25519(public, digest, signature):
        raise AppError("nothing_to_anchor")
    return bundle, digest, signature


def anchor_preview(bundle_raw) -> dict:
    """Exactly what would leave the machine, before anything does."""
    with _TempFiles() as tmp:
        bundle, digest, signature = _checked_bundle(bundle_raw, tmp)
    commitment = core.bind_signature(digest, signature)
    return {"commitment_hex": commitment.hex(),
            "bytes": len(commitment),
            "calendars": list(ots_anchor.DEFAULT_CALENDARS),
            "summary": _safe_summary(bundle["summary"]),
            "clock_claim": bundle["signer_clock_claim_utc"]}


def anchor_submit(bundle_raw, transport=None, calendars=None) -> dict:
    """The only network call in the app, reached only from an
    explicit consent screen.  ``transport`` exists for offline
    tests; the HTTP layer cannot set it."""
    with _TempFiles() as tmp:
        _bundle, digest, signature = _checked_bundle(bundle_raw, tmp)
    commitment = core.bind_signature(digest, signature)
    met = True
    try:
        receipt = ots_anchor.submit(
            commitment,
            calendars=tuple(calendars or ots_anchor.DEFAULT_CALENDARS),
            transport=transport)
    except ots_anchor.InsufficientCalendarsError as exc:
        receipt, met = exc.receipt, False
    except ots_anchor.OtsError as exc:
        raise AppError("anchor_refused_by_calendars", str(exc)) from None
    document = core.anchor_document(digest, signature, receipt)
    return {"receipt_text": json.dumps(document, indent=2,
                                       ensure_ascii=False) + "\n",
            "met_rule": met,
            "anchor": _anchor_view(
                ots_anchor.status(receipt, commitment), receipt)}


def anchor_status(bundle_raw, anchor_raw) -> dict:
    with _TempFiles() as tmp:
        _bundle, digest, signature = _checked_bundle(bundle_raw, tmp)
        try:
            receipt, verdict = core.load_anchor(
                tmp.put("anchor.json", anchor_raw), digest, signature)
        except core.CliError as exc:
            raise AppError("anchor_not_this_bundle", tmp.scrub(str(exc))) from None
    return {"anchor": _anchor_view(verdict, receipt)}


def anchor_upgrade(bundle_raw, anchor_raw, transport=None,
                   calendars=None) -> dict:
    with _TempFiles() as tmp:
        _bundle, digest, signature = _checked_bundle(bundle_raw, tmp)
        try:
            receipt, _verdict = core.load_anchor(
                tmp.put("anchor.json", anchor_raw), digest, signature)
        except core.CliError as exc:
            raise AppError("anchor_not_this_bundle", tmp.scrub(str(exc))) from None
    try:
        upgraded = ots_anchor.upgrade(
            receipt,
            calendars=tuple(calendars or ots_anchor.DEFAULT_CALENDARS),
            transport=transport)
    except ots_anchor.OtsError as exc:
        raise AppError("anchor_refused_by_calendars", str(exc)) from None
    commitment = core.bind_signature(digest, signature)
    document = core.anchor_document(digest, signature, upgraded)
    return {"receipt_text": json.dumps(document, indent=2,
                                       ensure_ascii=False) + "\n",
            "anchor": _anchor_view(
                ots_anchor.status(upgraded, commitment), upgraded)}


# ---------------------------------------------------------------------------
# The local server.
# ---------------------------------------------------------------------------

def _file(payload, field, required=True):
    item = payload.get(field)
    if not item:
        if required:
            raise AppError("missing_file", field)
        return b"", ""
    try:
        raw = base64.b64decode(item.get("data", ""), validate=True)
    except (binascii.Error, ValueError, AttributeError, TypeError):
        # TypeError (round 211): data as 123, null or a list is a
        # broken upload with a sentence, not a 500 "unexpected".
        raise AppError("upload_broken") from None
    if len(raw) > MAX_FILE:
        raise AppError("too_big")
    return raw, str(item.get("name", ""))[:300]


ROUTES = {}


def _route(name):
    def register(fn):
        ROUTES[name] = fn
        return fn
    return register


@_route("keygen")
def _r_keygen(p):
    return make_key()


@_route("key-info")
def _r_key_info(p):
    return key_info(_file(p, "key")[0])


@_route("inspect")
def _r_inspect(p):
    raw, name = _file(p, "email")
    return inspect_email(raw, name)


@_route("sign")
def _r_sign(p):
    raw, name = _file(p, "email")
    return sign_email(raw, _file(p, "key")[0], name)


@_route("verify")
def _r_verify(p):
    raw, name = _file(p, "email")
    anchor, _ = _file(p, "anchor", required=False)
    return verify_email(raw, _file(p, "bundle")[0], anchor or None,
                        str(p.get("pinned", "")), name)


@_route("anchor-preview")
def _r_preview(p):
    return anchor_preview(_file(p, "bundle")[0])


@_route("anchor-submit")
def _r_submit(p):
    if p.get("consent") is not True:
        raise AppError("consent_required")
    return anchor_submit(_file(p, "bundle")[0])


@_route("anchor-status")
def _r_status(p):
    return anchor_status(_file(p, "bundle")[0], _file(p, "anchor")[0])


@_route("anchor-upgrade")
def _r_upgrade(p):
    if p.get("consent") is not True:
        raise AppError("consent_required")
    return anchor_upgrade(_file(p, "bundle")[0], _file(p, "anchor")[0])


def probe_proof(token: str, port: int, nonce: str) -> str:
    """The server proving itself to the launcher, without the
    token ever crossing the socket.

    The launcher sends a fresh nonce to whoever listens on the
    recorded port; only a holder of the per-run token can answer
    this HMAC.  The port is bound in, so a squatter cannot relay
    the nonce to a genuine session listening elsewhere and pass
    the answer off as its own.  An HMAC oracle is safe here: the
    token is 256 bits of randomness, and no set of answers
    recovers it.  The launcher (``packaging/windows/``) computes
    the same value from its session file; the integration test
    pins the two sides together."""
    return hmac.new(token.encode("utf-8"),
                    f"cronohash-probe-v1:{port}:{nonce}".encode("ascii"),
                    hashlib.sha256).hexdigest()


def _token_ok(given, token) -> bool:
    """compare_digest on str refuses non-ASCII with TypeError,
    and a request line can carry any bytes: compare as bytes."""
    return secrets.compare_digest(
        str(given).encode("utf-8", "surrogatepass"),
        token.encode("utf-8"))


def _without_temp_paths(text: str) -> str:
    """Belt to ``_TempFiles.scrub``'s braces, for technical
    detail only -- never applied to message content, which may
    legitimately contain such a string."""
    for root in (tempfile.gettempdir(), str(Path.home())):
        if root and root != "/":
            text = text.replace(root, "<local>")
    return text


def make_handler(token):
    class Handler(BaseHTTPRequestHandler):
        server_version = "CronoHash"
        sys_version = ""
        # Per socket operation, not per request: a local client
        # that opens a connection and then says nothing holds a
        # thread for half a minute, not forever.
        timeout = 30

        def log_message(self, *args):      # no file names in logs
            pass

        def _loopback_host(self):
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            return host.strip("[]") in ("127.0.0.1", "localhost", "::1")

        def _send(self, code, body, kind="application/json; charset=utf-8"):
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; base-uri 'none'; "
                "form-action 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, data):
            self._send(code, json.dumps(data, ensure_ascii=False)
                       .encode("utf-8"))

        def do_GET(self):
            if not self._loopback_host():
                return self._json(403, {"ok": False, "code": "forbidden"})
            path, _, query = self.path.partition("?")
            if path == "/probe":
                # Challenge-response for the launcher (see
                # probe_proof).  No token is asked for or sent:
                # asking would hand it to a squatter, which is
                # the defect this route exists to close.
                nonce = dict(p.split("=", 1) for p in query.split("&")
                             if "=" in p).get("n", "")
                if not 32 <= len(nonce) <= 128 or any(
                        c not in "0123456789abcdef" for c in nonce):
                    return self._json(400, {"ok": False,
                                            "code": "bad_probe"})
                return self._json(200, {"ok": True, "proof": probe_proof(
                    token, self.server.server_address[1], nonce)})
            if path in ("/", "/index.html"):
                # The page carries the session token, so the page
                # itself needs it: the address this program opens
                # has it, another local account guessing the port
                # does not.
                given = dict(p.split("=", 1) for p in query.split("&")
                             if "=" in p).get("t", "")
                if not _token_ok(given, token):
                    return self._send(
                        403, ("<!doctype html><meta charset=utf-8>"
                              "<title>CronoHash</title>"
                              "<p style='font:16px system-ui;"
                              "margin:48px'>Abra o CronoHash pelo "
                              "programa, não por este endereço: cada "
                              "sessão tem a sua autorização. "
                              "(Open CronoHash from the program, not "
                              "this address.)</p>").encode("utf-8"),
                        "text/html; charset=utf-8")
                page = (HERE / "ui.html").read_text(encoding="utf-8")
                page = page.replace("__CRONOHASH_TOKEN__", token)
                page = page.replace("__CRONOHASH_VERSION__",
                                    core.__version__)
                return self._send(200, page.encode("utf-8"),
                                  "text/html; charset=utf-8")
            if path == "/favicon.svg":
                return self._send(200, (HERE / "icon.svg").read_bytes(),
                                  "image/svg+xml")
            self._json(404, {"ok": False, "code": "not_found"})

        def do_POST(self):
            if not self._loopback_host() or not _token_ok(
                    self.headers.get("X-CronoHash-Token", ""), token):
                return self._json(403, {"ok": False, "code": "forbidden"})
            name = self.path.split("?", 1)[0].removeprefix("/api/")
            if name not in ROUTES:
                return self._json(404, {"ok": False, "code": "not_found"})
            # int() alone accepts "1_0" and raises on "abc" --
            # a malformed header gets a clean refusal, never a
            # crashed handler and a dropped connection.
            declared = (self.headers.get("Content-Length") or "").strip()
            if not declared.isascii() or not declared.isdigit():
                return self._json(400, {"ok": False,
                                        "code": "upload_broken"})
            length = int(declared)
            if length <= 0 or length > MAX_BODY:
                return self._json(413, {"ok": False, "code": "too_big"})
            try:
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError
            except ValueError:
                return self._json(400, {"ok": False,
                                        "code": "upload_broken"})
            try:
                result = ROUTES[name](payload)
                if isinstance(result.get("detail"), str):
                    result["detail"] = _without_temp_paths(
                        result["detail"])
                self._json(200, {"ok": True, **result})
            except AppError as exc:
                self._json(200, {"ok": False, "code": exc.code,
                                 "detail": _without_temp_paths(exc.detail),
                                 **exc.fields})
            except Exception as exc:       # a sentence, not a traceback
                self._json(500, {"ok": False, "code": "unexpected",
                                 "detail": _without_temp_paths(
                                     f"{type(exc).__name__}: {exc}")})

    return Handler


def serve(port=0, token=None):
    token = token or secrets.token_urlsafe(32)
    server = ThreadingHTTPServer(("127.0.0.1", port),
                                 make_handler(token))
    return server, token


def own_window_command(browser, url, profile=None):
    """The argv that opens the app as its own window.

    ``--app`` is the whole point: a standalone window with no
    address bar and no tabs -- CronoHash as software, not as a
    website.  ``--user-data-dir`` (the installed launcher passes
    one) gives that window a profile of its own, so everyday
    browsing, extensions and signed-in accounts stay out of it.
    No ``--app-id``: that flag names an already-installed web
    app, and inventing an id would claim an installation that
    never happened; the window takes its title and icon from
    the page itself.

    A stated limit: the address in ``--app=`` carries the
    per-run token, so the browser's command line does too.
    On Linux ``/proc/<pid>/cmdline`` is world-readable under
    the usual mount options, so another local account can read
    a running session's token there; on Windows a command line
    is readable by the same user and administrators.  The
    clean cure -- a one-time handoff code exchanged for a
    session cookie, so a reload still works -- changes how the
    installed window authenticates, and that window has not yet
    been retested on real Windows 11; shipping an unverifiable
    authentication change to it blind would risk the own window
    itself.  Recorded, not hidden: this is the next front once
    the window is confirmed on the real system, and until then
    a shared Linux machine is the case to know about."""
    command = [browser, f"--app={url}", "--window-size=1180,840",
               "--no-first-run", "--no-default-browser-check"]
    if profile is not None:
        command.append(f"--user-data-dir={profile}")
    return command


def _app_mode_candidates(env=None, os_name=None, which=None):
    """Chromium-family browsers that may offer an app mode.

    On Windows the stock install locations come first -- the
    browser that ships with the system is not on PATH, and its
    64-bit build usually sits under the (x86) root for
    historical reasons -- then anything on PATH."""
    env = os.environ if env is None else env
    os_name = os.name if os_name is None else os_name
    which = shutil.which if which is None else which
    candidates = []
    if os_name == "nt":
        for root in (env.get("ProgramFiles(x86)", ""),
                     env.get("ProgramFiles", ""),
                     env.get("LocalAppData", "")):
            if root:
                candidates += [
                    str(Path(root) / "Microsoft/Edge/Application/msedge.exe"),
                    str(Path(root) / "Google/Chrome/Application/chrome.exe")]
    candidates += [which(n) for n in
                   ("msedge", "chrome", "google-chrome", "chromium",
                    "chromium-browser", "brave")]
    return candidates


def open_own_window(url, profile=None) -> bool:
    """A Chromium-family app window when one exists: own window,
    own name, no address bar.  False means the caller should use
    the default browser -- said plainly, never faked."""
    for candidate in _app_mode_candidates():
        if candidate and Path(candidate).exists():
            try:
                subprocess.Popen(
                    own_window_command(candidate, url, profile),
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except OSError:
                continue
    return False

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="cronohash_app.py",
        description="CronoHash in a window: sign and verify e-mail "
                    "in Portuguese (English one tap away), locally.")
    parser.add_argument("--version", action="version",
                        version=f"cronohash_app.py {core.__version__}")
    parser.add_argument("--port", type=int, default=0,
                        help="port on 127.0.0.1 (default: a free one)")
    parser.add_argument("--no-browser", action="store_true",
                        help="print the address instead of opening it")
    args = parser.parse_args(argv)
    server, token = serve(args.port)
    url = (f"http://127.0.0.1:{server.server_address[1]}"
           f"/?t={token}")
    print(f"CronoHash: {url}")
    print("Só nesta máquina. Feche esta janela para encerrar. "
          "(This machine only; close this window to stop.)")
    if not args.no_browser and not open_own_window(url):
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
