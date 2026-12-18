#!/usr/bin/env python3
"""Sign your own e-mail, verify it later, optionally anchor it.

Standard library only:

    python3 cronohash.py keygen
    python3 cronohash.py sign message.eml
    python3 cronohash.py verify message.eml message.eml.cronohash.json
    python3 cronohash.py anchor message.eml.cronohash.json
    python3 cronohash.py anchor-upgrade message.eml.cronohash.json

``keygen``, ``public-key``, ``sign`` and ``verify`` never touch the
network.  ``anchor`` and ``anchor-upgrade`` are the only network
commands, they exist only because you ran them, they say exactly
what will leave the machine and to where before they ask for
confirmation, and what leaves is 32 bytes -- never the message.

``keygen`` makes a key file (keep it private: whoever holds it can
sign as that key).  ``sign`` reads a real ``.eml`` file, hashes it
in the FE4 format (FE4.md: body, covered headers, and the whole
MIME tree -- attachment names, types, dispositions and order
included), signs the hash with Ed25519, and writes a readable JSON
bundle beside the message.  ``verify`` recomputes everything from
the ``.eml`` you give it and says, in plain language, what was
proved and what was not.

What a passing verification proves: whoever held the private key
signed exactly this canonical content.  What it does not prove,
and no output of this tool will claim: which *person* held the key
(possession is not identity), that the message was ever sent or
received, or that the From header tells the truth.  Time is the
careful one.  Without an anchor the date written in the bundle
proves nothing: it is not signed, anyone holding the file can
change it, and at most it was the signer's clock.  ``anchor`` submits the signature-bound leaf
``SHA-256(digest || signature)`` -- 32 bytes, the ARCHITECTURE.md
section 5.1 leaf, deliberately not the raw digest, because a raw
hash anchored today could be signed later with a key obtained
later, while the leaf commits to these signature bytes -- to
public OpenTimestamps calendars (``ots_anchor.py``, OTS_ANCHOR.md),
and keeps the receipt in a sidecar file beside the bundle, so old
bundles and bundles without an anchor verify exactly as before.
But a calendar's pending attestation is a promise, not proof of
time, and even a path ending in a Bitcoin block height is not
proof of time in this tool: nobody here has checked that block's
header, proof of work or continuity with a checkpoint.  That
check needs the verifier's own headers, and since v1.2.0 it
exists: ``production_verifier.py verify-signed``
(``signed_bundle_verifier.py``) checks this FE4 bundle and this
sidecar against headers, proof of work, the difficulty schedule
and a checkpoint the verifier pinned itself.  This command still
fetches and checks no header, and even after that check the
result is existence *no later than* the block, a window with stated slop,
never an instant and never a person.  Every verdict below says
which of those states it is in, and none says "anchored".

Proof-of-concept honesty: the Ed25519 here is real (RFC 8032,
strict verification) but pure Python and not constant-time, as
``merkle_demo.py`` records.  Do not guard a production secret with
it against an adversary who can time your machine; a deployment
uses a hardware key or an audited library.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import secrets
import sys
import unicodedata
from pathlib import Path

import ots_anchor
from mail_canonical import canonicalize_mail
from mail_fe4 import canonicalize_mail_fe4, message_hash_fe4
from merkle_demo import (
    author_sign_ed25519,
    author_verify_ed25519,
    bind_signature,
    ed25519_public_key,
    message_hash,
)
from production_verifier import parse_strict_json

# The project release, kept equal to ../VERSION by test.  v1.1.0
# added FE4, this command and the opt-in anchor; v1.2.0 joined the
# FE4 bundle and its sidecar to the strict verifier's own headers
# (signed_bundle_verifier.py); v1.3.0 is the external-audit
# correction (bundle/2, Lite, one leaf-payload set, the /1 nested
# shape closed, AUDIT_RESPONSE.md); v1.4.0 is the parallel round
# integrated whole (the receipt decoupled and cronohash-bundle/3
# Full in the production verifier over a lab chain with a real
# UTXO set, six holes from an internal adversarial code audit
# closed -- not an independent audit -- the live calendar Bitcoin
# branch observed for an unsigned test leaf, and the Portuguese
# local app in app/); v1.5.0 counts
# ordinary mail on a synthetic corpus of 2,326 messages in 36
# classes (per-class table in the round-203 log; a synthetic
# corpus measures the shapes it was told about, not a percentage
# of real mail) and admits five unambiguous shapes it found
# falsely rejected, HTML-only still refused by decision; v1.6.0
# makes that app installable on Windows (packaging/windows/, an
# unsigned Portuguese installer with embedded Python, tested as
# a user under Wine in Windows 11 mode and not yet retested by
# the author on real Windows 11), formats and verdicts intact;
# v1.6.1 is a patch: round 208's hostile-input fixes (a phrase
# ReDoS, quadratic encoded-word and nesting costs), the launcher
# making the server prove itself before any token is sent, and
# the documents saying canonical covered content, not byte
# identity -- rebuilt into the installer so nobody retests a
# binary with a known defect, golden vectors unchanged.
# v1.6.2 is a patch (round 210): the private key is read
# strictly in memory and the app never writes it to a file,
# hostile-input cost falls at the anchor, verifier and script
# doors with equivalence proof, and a response-speed ruler
# measures the main paths -- no new cap invented, golden
# vectors unchanged.  v1.6.3 is a patch (round 211): hidden
# rigorous clients' defects fixed -- an output never destroys
# its input (key, message or bundle, hardlink and symlink
# included), the unsigned date written in the bundle says it
# is not signed everywhere it is shown, no stale verdict or
# silent failure on screen, usage errors stop saying FAILED
# where they are clearly usage -- no format change, golden
# vectors unchanged.
# Minor,
# not major,
# each time:
# FE3 hashes, FE4 digests and honest bundles and sidecars keep
# their meaning, the new formats are additive, and nothing already
# signed changes meaning -- a /1 exhibit carrying nested junk, a
# nested trust root or non-canonical nested hex stops passing,
# which no honest bundle ever carried.  Format versions below are
# a different thing and do not move with it.
__version__ = "1.6.3"

KEY_FORMAT = "cronohash-key/1"
BUNDLE_FORMAT = "cronohash-signed-email/1"
ANCHOR_FORMAT = "cronohash-anchor/1"
ANCHOR_SUFFIX = ".ots.json"
_COMMITMENT_FORMULA = "SHA-256(digest || signature)"
DEFAULT_KEY = "cronohash-key.json"
_BUNDLE_KEYS = {
    "format", "hash_format", "digest_hex", "salt_hex",
    "public_key_hex", "signature_hex", "signer_clock_claim_utc",
    "summary",
}


class CliError(Exception):
    """An input problem to report in one human sentence."""


_CLOCK_CLAIM = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00")


def _check_clock_claim(value) -> str:
    """The one clock-claim form this tool writes, and no other.

    The claim is unsigned, presenter-controlled text printed inside
    the verdict.  Accepted as any string, a rewritten bundle could
    carry newlines and terminal escapes that print a second, false
    verdict line ("OK: identity proved...") under a real one, or
    erase the line that says the clock proves nothing.  The claim
    stays worth exactly what a signer's clock is worth; it just
    cannot speak in the verdict's voice.  Bundles this tool wrote
    always carry this exact UTC form, so nothing honest breaks.
    """
    if not isinstance(value, str) or not _CLOCK_CLAIM.fullmatch(value):
        raise CliError("bundle clock claim is not the UTC timestamp "
                       "form this tool writes "
                       "(YYYY-MM-DDTHH:MM:SS+00:00)")
    try:
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S+00:00")
    except ValueError:
        raise CliError("bundle clock claim is not a real date and "
                       "time") from None
    return value


def _safe_display(value, limit=200) -> str:
    """Receipt-supplied labels, printable on one line or replaced.

    Calendar names and error strings in a sidecar are written by
    whoever presents the receipt, and they are printed beside the
    verdict: controls, newlines, bidi/invisible format characters
    and unbounded length would let a label forge or erase verdict
    lines.  Sanitising for display (rather than rejecting) keeps
    old honest receipts readable; the proof bytes, never these
    labels, carry the evidence.
    """
    text = value if isinstance(value, str) else repr(value)
    cleaned = "".join(
        ch if unicodedata.category(ch) not in ("Cc", "Cf", "Zl", "Zp")
        else "\ufffd" for ch in text)
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "..."


def _fingerprint(public_key: bytes) -> str:
    digest = hashlib.sha256(public_key).hexdigest()
    return " ".join(digest[i:i + 4] for i in range(0, 64, 4))


def _hex_bytes(value, nbytes, what):
    if (not isinstance(value, str) or len(value) != 2 * nbytes
            or value != value.lower()):
        raise CliError(f"{what} is not {nbytes} bytes of lowercase "
                       "hex")
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise CliError(f"{what} is not valid hex") from None
    if raw.hex() != value:
        raise CliError(f"{what} is not canonical hex")
    return raw


def _read_file(path, what) -> bytes:
    try:
        return Path(path).read_bytes()
    except FileNotFoundError:
        raise CliError(f"{what} not found: {path}") from None
    except IsADirectoryError:
        raise CliError(f"{what} is a directory, not a file: {path}") \
            from None
    except OSError as exc:
        raise CliError(f"cannot read {what} {path}: "
                       f"{exc.strerror or exc}") from None


def _refuse_if_same_file(out, protected) -> None:
    """An output never destroys one of its own inputs (round 211).

    ``sign --force --out <the key>`` used to exit 0 with the
    private key replaced by a bundle -- the one file with no
    recovery, gone to a typo that --force was supposed to make
    safe to type.  Same for the message, and for the bundle an
    anchor or an upgrade was about to write beside.  Identity,
    not spelling: ``os.path.samefile`` when both exist (so a
    hardlink, a symlink and a case-insensitive filesystem's
    other spelling are the same file), resolved paths otherwise.
    --force does not override this; nothing here is a preference
    a flag should be able to waive.  Honest limit: this is a
    check before the write, not a lock -- a path swapped between
    the two by another process is the operating system's race,
    not something a sentence can close.
    """
    out = Path(out)
    for path, what in protected:
        path = Path(path)
        try:
            same = (os.path.samefile(out, path)
                    if out.exists() and path.exists()
                    else out.resolve() == path.resolve())
        except OSError:
            same = out.resolve() == path.resolve()
        if same:
            raise CliError(
                f"refusing to write {out}: it is the same file as "
                f"the {what} ({path}), and writing there would "
                "destroy it. --force does not override this. "
                "Give the output a different file.")


def _read_json(path, what, raw=None):
    text = _read_file(path, what) if raw is None else raw
    try:
        return parse_strict_json(text.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CliError(f"{what} {path} is not valid strict JSON: "
                       f"{exc}") from None


_KEY_IN_MEMORY = "<key in memory>"


def _key_from_bytes(raw, source):
    """The one strict reading of a key, whatever carried it here.

    ``source`` only names the key in a refusal -- a path for a
    file, a fixed label for bytes -- so a key on disk and the
    same key in memory are accepted, or refused in the same
    words, by this single function and cannot drift into two
    readings.  Strict JSON (no duplicate keys, no non-JSON
    constants, no lone surrogates), the exact format, exactly
    the three fields, canonical lowercase hex of the exact
    sizes, and a public key that really is the seed's.
    """
    data = _read_json(source, "key file", raw)
    if not isinstance(data, dict) or data.get("format") != KEY_FORMAT:
        raise CliError(f"{source} is not a {KEY_FORMAT} key file "
                       "(make one with: cronohash.py keygen)")
    if set(data) != {"format", "seed_hex", "public_key_hex"}:
        raise CliError(f"key file {source} has unexpected or missing "
                       "fields")
    seed = _hex_bytes(data["seed_hex"], 32, "key seed")
    public = _hex_bytes(data["public_key_hex"], 32, "public key")
    if ed25519_public_key(seed) != public:
        raise CliError(f"key file {source} is inconsistent: the "
                       "public key does not match the private seed")
    return seed, public


def _load_key(path):
    if not Path(path).exists():
        # A usage error with the next step in it, never a verdict
        # word (round 211): nothing was verified or signed, and
        # the person needs to know what losing a key does and
        # does not end.
        raise CliError(
            f"key file not found: {path}. If the file is "
            "somewhere else, point --key at it. If it is lost, "
            "there is no recovery -- nobody can give it back -- "
            "but everything already signed with it stays "
            "verifiable. cronohash.py keygen makes a new key for "
            "future signatures; a new key is a different key "
            "identity, with a different fingerprint, not the "
            "old key back.")
    return _key_from_bytes(_read_file(path, "key file"), path)


def load_key_bytes(raw):
    """A key already in memory, read as strictly as a key file.

    This exists so a front end holding the key's bytes -- the
    local app, whose window sends the key back only for the
    signing its owner asked for -- never has to write the
    private seed to a temporary file just to satisfy a reader
    that takes a path.  It is the same ``_key_from_bytes`` the
    path reader ends in, so every rejection is the path
    reader's, in the same words, with the fixed label
    ``<key in memory>`` where a path would stand.  The label is
    fixed on purpose: no caller-supplied name, which could be
    presenter text, enters a refusal through it.

    What differs, honestly.  Only the filesystem's own refusals
    are path-only: not found, a directory, unreadable.  No
    permission check is lost, because the path reader never
    made one -- keygen creates the file 0600 on POSIX, but
    loading accepts any readable file whatever its mode, owner
    or symlinks, and this reader changes none of that.  And
    "in memory" is not "wiped": bytes are immutable, Python may
    copy them, and swap or a core dump are the operating
    system's business.  The claim is exactly that this reader
    creates no file; the seed still lives in this process for
    as long as the caller holds it, and whoever holds the seed
    can sign as that key -- possession of a key, never which
    person held it.
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise CliError("a key in memory must be given as bytes")
    return _key_from_bytes(bytes(raw), _KEY_IN_MEMORY)


# The local app (app/cronohash_app.py) is a second front end over
# this exact core, so the helpers it needs carry public names
# (load_key_bytes above is one): same functions, no behaviour
# change, and no front end reaching into private names that a
# refactor could quietly move.
load_key = _load_key
fingerprint = _fingerprint
safe_display = _safe_display


def summary_and_digest(raw: bytes, hash_format: str, salt: bytes):
    """(summary, digest) recomputed from the message alone.

    The FE3 summary deliberately carries no attachment names or
    types: FE3 does not bind them, and a summary that listed them
    would smuggle in a check the format does not make.
    """
    if hash_format == "FE4":
        message = canonicalize_mail_fe4(raw)
        return message.summary(), message_hash_fe4(message, salt)
    body, headers, attachments = canonicalize_mail(raw)
    summary = {
        "from": headers.get("from"), "to": headers.get("to"),
        "date": headers.get("date"),
        "subject": headers.get("subject"),
        "attachment_sizes_bytes": [len(a) for a in attachments],
    }
    return summary, message_hash(body, headers, attachments, salt)


def _print_summary(summary: dict, hash_format: str) -> None:
    for label in ("from", "to", "date", "subject"):
        if summary.get(label) is not None:
            print(f"  {label.capitalize()}: {summary[label]}")
    if hash_format == "FE4":
        for part in summary["parts"]:
            if part["role"] == "body":
                print(f"  Body: {part['content_type']}")
                continue
            name = part["filename"] or "(no file name)"
            disposition = part["disposition"] or "no disposition"
            print(f"  Part: {name}  [{part['content_type']}, "
                  f"{disposition}, {part['size_bytes']} bytes]")
    else:
        sizes = summary["attachment_sizes_bytes"]
        print(f"  Attachments: {len(sizes)} "
              f"({', '.join(str(s) for s in sizes) or 'none'} bytes; "
              "FE3 binds no names or types)")


def command_keygen(args) -> int:
    path = Path(args.out)
    seed = secrets.token_bytes(32)
    public = ed25519_public_key(seed)
    payload = json.dumps({
        "format": KEY_FORMAT,
        "seed_hex": seed.hex(),
        "public_key_hex": public.hex(),
    }, indent=2) + "\n"
    try:
        # O_EXCL: never overwrite a key.  Losing a key file is
        # losing the ability to sign as that key, and a --force
        # here would make that one typo away.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                     0o600)
    except FileExistsError:
        raise CliError(
            f"{path} already exists and will not be overwritten. "
            "Use --out to choose another name, or move the old key "
            "yourself if you really mean to replace it.") from None
    except OSError as exc:
        raise CliError(f"cannot create {path}: "
                       f"{exc.strerror or exc}") from None
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)
    print(f"Key written to {path}"
          + ("" if os.name == "nt" else " (permissions 0600)")
          + ".")
    print()
    print("Keep that file private and backed up. Whoever holds it "
          "can sign as this key -- there is no password on it and "
          "no way to recover it if it is lost. A signature proves "
          "possession of the key, never which person held it.")
    if os.name == "nt":
        print("On Windows the file inherits your folder's "
              "permissions; keep it somewhere only your account "
              "can read.")
    print()
    print(f"Public key (share this freely):\n  {public.hex()}")
    print(f"Fingerprint:\n  {_fingerprint(public)}")
    return 0


def command_public_key(args) -> int:
    _seed, public = _load_key(args.key)
    print(f"Public key:\n  {public.hex()}")
    print(f"Fingerprint:\n  {_fingerprint(public)}")
    return 0


def command_sign(args) -> int:
    hash_format = args.format.upper()
    seed, public = _load_key(args.key)
    raw = _read_file(args.message, "message")
    salt = secrets.token_bytes(32)
    try:
        summary, digest = summary_and_digest(raw, hash_format, salt)
    except ValueError as exc:
        raise CliError(
            f"this message cannot be signed in {hash_format}: {exc}\n"
            "The format rejects what readers would exhibit in "
            "disagreement rather than guessing (see FE4.md). "
            "Common causes: HTML-only mail with no text/plain "
            "part, a raw non-ASCII or encoded-word attachment "
            "name, or name and filename disagreeing.") from None
    out = Path(args.out or (str(args.message) + ".cronohash.json"))
    bundle = {
        "format": BUNDLE_FORMAT,
        "hash_format": hash_format,
        "digest_hex": digest.hex(),
        "salt_hex": salt.hex(),
        "public_key_hex": public.hex(),
        "signature_hex": author_sign_ed25519(seed, digest).hex(),
        "signer_clock_claim_utc": datetime.datetime.now(
            datetime.timezone.utc).isoformat(timespec="seconds"),
        "summary": summary,
    }
    _refuse_if_same_file(out, [(args.key, "private key file"),
                               (args.message, "message")])
    if out.exists() and not args.force:
        raise CliError(f"{out} already exists. Use --out for "
                       "another name, or --force to replace it.")
    try:
        out.write_text(json.dumps(bundle, indent=2,
                                  ensure_ascii=False) + "\n",
                       encoding="utf-8")
    except OSError as exc:
        raise CliError(f"cannot write {out}: "
                       f"{exc.strerror or exc}") from None
    if hash_format == "FE3":
        print("Warning: FE3 does not bind attachment names, types "
              "or dispositions. The same bytes re-labelled "
              "invoice.pdf.exe would still verify. FE4 (the "
              "default) binds them.\n")
    print(f"Signed {args.message} in {hash_format}:")
    _print_summary(summary, hash_format)
    print(f"\nBundle: {out}")
    print(f"Public key fingerprint: {_fingerprint(public)}")
    print("Anyone with the .eml and the bundle can verify it. "
          "This proves the key holder signed this content; "
          "without an anchor it proves nothing about when. "
          "Optional, and the only network step: "
          f"cronohash.py anchor {out}")
    return 0


def load_bundle(path, raw=None):
    # Public, with bundle_crypto / load_anchor / summary_and_digest:
    # signed_bundle_verifier.py reuses these strict readers rather
    # than copying them, so the CLI and the strict verifier cannot
    # drift into two readings of one bundle.
    data = _read_json(path, "bundle", raw)
    if not isinstance(data, dict) or data.get("format") != BUNDLE_FORMAT:
        raise CliError(f"{path} is not a {BUNDLE_FORMAT} bundle")
    if set(data) != _BUNDLE_KEYS:
        # repr, not raw (adversarial code audit, 2026-12-17): a
        # field NAME is presenter text too, and one carrying a
        # newline, a false OK line, a terminal escape and a bidi
        # override printed all four raw inside the FAILED line --
        # the clock-claim defect of round 199, arriving through
        # the key set instead of a value.
        # And bounded (round 208): every differing name used to
        # be echoed, so a bundle of 500,000 junk keys produced a
        # 5.4 MB error line -- the presenter choosing how much
        # the verifier prints -- and one megabyte-long key did
        # the same alone.  The first few names and the count say
        # everything a reader can act on; the verdict is the
        # same rejection either way.
        differing = sorted(set(data) ^ _BUNDLE_KEYS)
        shown = ", ".join(
            repr(name[:60]) + ("..." if len(name) > 60 else "")
            for name in differing[:8])
        if len(differing) > 8:
            shown += f", and {len(differing) - 8} more"
        raise CliError("bundle has unexpected or missing fields: "
                       + shown)
    if data["hash_format"] not in ("FE4", "FE3"):
        raise CliError(f"bundle hash format "
                       f"{data['hash_format']!r} is not FE4 or FE3")
    if not isinstance(data["summary"], dict):
        raise CliError("bundle summary is malformed")
    _check_clock_claim(data["signer_clock_claim_utc"])
    return data


# ---------------------------------------------------------------------------
# The optional public anchor: a sidecar receipt, never a bundle edit.
#
# The bundle format does not change, so a bundle signed before this
# command existed, or one whose owner never anchors, verifies
# exactly as before.  The sidecar names the bundle digest and the
# commitment derived from it, and verify recomputes both: a receipt
# for another message, another signature or another digest is
# refused, not displayed beside an OK.
# ---------------------------------------------------------------------------

def bundle_crypto(bundle):
    return (_hex_bytes(bundle["digest_hex"], 32, "digest"),
            _hex_bytes(bundle["salt_hex"], 32, "salt"),
            _hex_bytes(bundle["public_key_hex"], 32, "public key"),
            _hex_bytes(bundle["signature_hex"], 64, "signature"))


def default_anchor_path(bundle_path) -> Path:
    return Path(str(bundle_path) + ANCHOR_SUFFIX)


def _write_json_atomic(path, data) -> None:
    path = Path(path)
    tmp = path.with_name(f".{path.name}.tmp{os.getpid()}")
    try:
        tmp.write_text(json.dumps(data, indent=2,
                                  ensure_ascii=False) + "\n",
                       encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise CliError(f"cannot write {path}: "
                       f"{exc.strerror or exc}") from None


def anchor_document(digest, signature, receipt):
    return {
        "format": ANCHOR_FORMAT,
        "bundle_digest_hex": digest.hex(),
        "commitment": _COMMITMENT_FORMULA,
        "commitment_hex": bind_signature(digest, signature).hex(),
        "receipt": receipt,
    }


def load_anchor(path, digest, signature):
    """The receipt in ``path``, refused unless it is this bundle's."""
    data = _read_json(path, "anchor receipt")
    if not isinstance(data, dict) or data.get("format") != ANCHOR_FORMAT:
        raise CliError(f"{path} is not a {ANCHOR_FORMAT} anchor receipt")
    if set(data) != {"format", "bundle_digest_hex", "commitment",
                     "commitment_hex", "receipt"}:
        raise CliError(f"anchor receipt {path} has unexpected or "
                       "missing fields")
    if data["commitment"] != _COMMITMENT_FORMULA:
        raise CliError(f"anchor receipt {path} names a commitment "
                       f"this tool does not make: {data['commitment']!r}")
    if data["bundle_digest_hex"] != digest.hex():
        raise CliError("the anchor receipt is for a different bundle "
                       "digest than this message's; a receipt proves "
                       "nothing about a message it was not made for")
    commitment = bind_signature(digest, signature)
    if data["commitment_hex"] != commitment.hex():
        raise CliError("the anchor receipt's commitment is not "
                       "SHA-256(digest || signature) for this bundle; "
                       "the signature, the digest or the receipt was "
                       "changed after anchoring")
    if not isinstance(data["receipt"], dict):
        raise CliError(f"anchor receipt {path} carries no calendar "
                       "receipt")
    # A rewritten receipt must be a sentence, never a traceback.
    for field in ("calendars", "failures"):
        value = data["receipt"].get(field, [])
        if not isinstance(value, list) or not all(
                isinstance(item, dict) for item in value):
            raise CliError(f"anchor receipt {path} has a malformed "
                           f"{field} list")
    try:
        verdict = ots_anchor.status(data["receipt"], commitment)
    except ots_anchor.OtsError as exc:
        raise CliError(f"anchor receipt {path} does not check out: "
                       f"{exc}") from None
    return data["receipt"], verdict


def _print_anchor(path, receipt, verdict) -> None:
    state = verdict["state"]
    print(f"\nPublic anchor ({path}):")
    if state == "pending":
        print("  PENDING -- a calendar promise, NOT proof of time.")
        print(f"  {verdict['independent_groups_answered']} independent "
              "calendar group(s) returned a pending attestation. "
              "Calendars batch digests and mine on their own "
              "schedule, usually hours; run anchor-upgrade later. "
              "Until a path ends in a checked block, this receipt "
              "only lets the submitter notice omission or delay -- "
              "the pending attestation is unsigned, and the "
              "submission time in it is the submitter's own clock.")
    elif state in ("bitcoin_attested_unverified",
                   "litecoin_attested_unverified"):
        chain = "Bitcoin" if state.startswith("bitcoin") else "Litecoin"
        print(f"  {chain.upper()} ATTESTATION PRESENT, BLOCK NOT "
              "CHECKED -- not yet proof of time in this tool.")
        for calendar in verdict["calendars"]:
            for att in calendar["attestations"]:
                if att["type"] in ("bitcoin", "litecoin"):
                    print(f"  {att['type']} height {att['height']}: the "
                          "replayed path ends at commitment "
                          f"{att['commitment_hex']}")
        print("  That commitment must equal the Merkle root (bytes "
              "36:68) of a header at that height which the verifier "
              "obtained and proof-of-work-checked itself, continuous "
              "with its own checkpoint. That check exists since "
              "v1.2.0: production_verifier.py verify-signed, with "
              "headers the verifier supplies itself. No header "
              "was fetched or checked here, so no time is declared "
              "proved. Even after that check the bound is existence "
              "no later than the block, a window with block-stamp "
              "slop, never the instant of signing and never a person.")
    else:
        print(f"  {state}: the proof bytes carry no usable attestation.")
    for calendar in verdict["calendars"]:
        print(f"  - {_safe_display(calendar['calendar'])}: {calendar['state']}")
    for failure in receipt.get("failures", []):
        print(f"  - {_safe_display(failure.get('calendar'))}: "
              f"no answer ({_safe_display(failure.get('error'))})")


def _confirm_network(args) -> None:
    if args.yes:
        return
    try:
        answer = input("\nType yes to use the network, anything else "
                       "to stop: ")
    except EOFError:
        raise CliError("no confirmation given, so nothing was sent. "
                       "Re-run with --yes if you mean it.") from None
    if answer.strip().lower() != "yes":
        raise CliError("not confirmed, so nothing was sent.")


def _checked_bundle_for_anchor(path):
    bundle = load_bundle(path)
    digest, _salt, public, signature = bundle_crypto(bundle)
    if not author_verify_ed25519(public, digest, signature):
        raise CliError("the bundle's signature does not verify under "
                       "its public key, so there is nothing here "
                       "worth anchoring. Verify the message first.")
    return bundle, digest, signature


def command_anchor(args) -> int:
    _bundle, digest, signature = _checked_bundle_for_anchor(args.bundle)
    commitment = bind_signature(digest, signature)
    out = Path(args.out) if args.out else default_anchor_path(args.bundle)
    _refuse_if_same_file(out, [(args.bundle, "bundle")])
    if out.exists() and not args.force:
        raise CliError(f"{out} already exists. Run anchor-upgrade to "
                       "advance that receipt, or --force to submit "
                       "again and replace it.")
    calendars = tuple(args.calendar or ots_anchor.DEFAULT_CALENDARS)
    if args.timeout <= 0:
        raise CliError("--timeout must be positive")

    print("This is a network step, and it happens only because you "
          "ran this command. Signing and verifying never use the "
          "network.\n")
    print("What will leave this machine, exactly:")
    print(f"  32 bytes: {_COMMITMENT_FORMULA}")
    print(f"            {commitment.hex()}")
    print("  The signature-bound leaf, not the raw digest: a raw hash "
          "anchored today could be signed later with a key obtained "
          "later; this leaf commits to these signature bytes.")
    print("What will NOT leave: the message, its headers, attachment "
          "names or bytes, the salt, the signature itself, or any key.")
    print("\nTo these public OpenTimestamps calendars:")
    for calendar in calendars:
        print(f"  - {calendar}")
    print("\nEach calendar still learns those 32 bytes, your IP address "
          "and the time of submission, so a per-message submission "
          "leaks that something was anchored then, from that address; "
          "anyone later given the bundle can recompute the same 32 "
          "bytes. Calendars are trusted for liveness only, at least "
          "two independent operator groups must answer, and the "
          "answer will be a PENDING promise -- they mine on their own "
          "schedule, usually hours. Pending is not proof of time.")
    _confirm_network(args)

    met_rule = True
    try:
        receipt = ots_anchor.submit(
            commitment, calendars=calendars, timeout=args.timeout,
            transport=getattr(args, "transport", None))
    except ots_anchor.InsufficientCalendarsError as exc:
        receipt, met_rule = exc.receipt, False
        print(f"\nNot enough calendars answered: {exc}")
    except ots_anchor.OtsError as exc:
        raise CliError(f"submission refused before any receipt: "
                       f"{exc}") from None
    _write_json_atomic(out, anchor_document(digest, signature, receipt))
    print(f"\nReceipt written to {out}"
          + ("" if met_rule else
             " (partial: it does NOT meet the two-independent-"
             "calendars rule; re-run with --force later, or upgrade "
             "what did answer)") + ".")
    _print_anchor(out, receipt, ots_anchor.status(receipt, commitment))
    print("\nKeep the receipt with the bundle. In some hours: "
          f"cronohash.py anchor-upgrade {args.bundle}")
    return 0 if met_rule else 1


def command_anchor_upgrade(args) -> int:
    _bundle, digest, signature = _checked_bundle_for_anchor(args.bundle)
    path = (Path(args.anchor) if args.anchor
            else default_anchor_path(args.bundle))
    _refuse_if_same_file(path, [(args.bundle, "bundle")])
    if not path.exists():
        raise CliError(f"no anchor receipt at {path}. Run "
                       f"cronohash.py anchor {args.bundle} first.")
    receipt, verdict = load_anchor(path, digest, signature)
    if args.timeout <= 0:
        raise CliError("--timeout must be positive")

    print("This is a network step, and it happens only because you "
          "ran this command.\n")
    print("What will leave this machine, exactly: for each pending "
          "attestation, the commitment hex that calendar itself "
          "produced, in a request for the continuation of its own "
          "proof. Not the message, headers, names, salt, signature "
          "or any key. Each calendar learns that commitment, your IP "
          "address and the time you asked.")
    print("\nCalendars in this receipt:")
    for calendar in verdict["calendars"]:
        print(f"  - {_safe_display(calendar['calendar'])}: {calendar['state']}")
    print("\nA calendar whose batch is not mined yet answers 404 and "
          "the promise is kept untouched; that is the expected "
          "answer for the first hours, not a failure of the message.")
    _confirm_network(args)

    calendars = tuple(args.calendar or ots_anchor.DEFAULT_CALENDARS)
    try:
        upgraded = ots_anchor.upgrade(
            receipt, calendars=calendars, timeout=args.timeout,
            transport=getattr(args, "transport", None))
    except ots_anchor.OtsError as exc:
        raise CliError(f"upgrade refused: {exc}") from None
    _write_json_atomic(path,
                       anchor_document(digest, signature, upgraded))
    verdict = ots_anchor.status(upgraded,
                                bind_signature(digest, signature))
    print(f"\nReceipt updated: {path}")
    _print_anchor(path, upgraded, verdict)
    for entry in upgraded.get("calendars", []):
        for error in entry.get("upgrade_errors", []):
            print(f"  not yet ({_safe_display(entry.get('calendar'))}): "
                  f"{_safe_display(error)}")
    if verdict["state"] == "pending":
        print("\nStill pending. Try again in some hours; nothing about "
              "the message is proved or disproved by waiting.")
    return 0


def _bundle_usage_error(raw, path):
    """Why ``raw`` is plainly not a bundle, or None (round 211).

    Only consulted after the strict reader has already refused,
    so an honest bundle pays nothing and no second reading ever
    decides a verdict: this only chooses the words and the exit
    code of a refusal that already happened.  A file that is not
    JSON at all (the .eml given twice, a truncated copy), a key,
    a receipt, or JSON of some other format is a usage error --
    nothing was verified, and saying FAILED would spend verdict
    vocabulary on a swapped file.  Anything that does claim to
    be this bundle format stays FAILED, duplicate keys and an
    edited clock claim included: a presenter cannot launder a
    broken exhibit into a usage error by breaking it further,
    short of making it stop claiming to be a bundle at all, in
    which case there is no exhibit left to judge.
    """
    try:
        data = json.loads(raw.decode("utf-8"))
    except RecursionError:
        return None        # hostile nesting: the strict refusal stands
    except (ValueError, UnicodeDecodeError):
        return (f"{path} is not valid JSON, so it is not a proof "
                "bundle and nothing was verified. The bundle is "
                "the .cronohash.json file written beside the "
                "message at signing; the two files may have been "
                "swapped, or this copy may be truncated.")
    if not isinstance(data, dict):
        return (f"{path} is JSON but not a proof bundle (a bundle "
                "is one JSON object), so nothing was verified.")
    fmt = data.get("format")
    if fmt == KEY_FORMAT:
        return (f"{path} is a private key file, not a proof "
                "bundle. Send it to nobody; verification needs "
                "the .cronohash.json bundle and never the key. "
                "Nothing was verified.")
    if fmt == ANCHOR_FORMAT:
        return (f"{path} is an anchor receipt, not the proof "
                "bundle. Give the .cronohash.json bundle here; "
                "the receipt beside it is read on its own, or "
                "name it with --anchor. Nothing was verified.")
    if fmt != BUNDLE_FORMAT:
        return (f"{path} is not a {BUNDLE_FORMAT} bundle, so "
                "nothing was verified. Check that this is the "
                ".cronohash.json file that travels with the "
                "message.")
    return None


def command_verify(args) -> int:
    raw = _read_file(args.message, "message")
    # Read once (round 208): missing is an input error, raised
    # before the FAILED handling below, and the bytes that were
    # checked for existence are the bytes that are parsed -- the
    # file used to be read twice, so a bundle replaced between
    # the reads was not the one whose presence was established,
    # and a large hostile bundle was loaded twice over.
    bundle_raw = _read_file(args.bundle, "bundle")
    if raw.lstrip()[:1] == b"{":
        # The detectable swap the other way round: a bundle (or a
        # key) where the message goes.  Cheap byte check first, so
        # an ordinary .eml never pays for a JSON parse.
        try:
            presented = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            presented = None
        if isinstance(presented, dict) and presented.get(
                "format") in (BUNDLE_FORMAT, KEY_FORMAT,
                              ANCHOR_FORMAT):
            raise CliError(
                f"{args.message} is a {presented['format']} file, "
                "not an e-mail; the files look swapped. Order is: "
                "cronohash.py verify <message.eml> "
                "<message.eml.cronohash.json>. Nothing was "
                "verified.")
    try:
        bundle = load_bundle(args.bundle, bundle_raw)
        digest, salt, public, signature = bundle_crypto(bundle)
    except CliError as exc:
        usage = _bundle_usage_error(bundle_raw, args.bundle)
        if usage is not None:
            raise CliError(usage) from None
        print(f"FAILED: {exc}")
        return 1
    hash_format = bundle["hash_format"]

    if args.public_key:
        try:
            expected = bytes.fromhex(args.public_key.strip())
        except ValueError:
            raise CliError("--public-key is not valid hex") from None
        if len(expected) != 32:
            raise CliError("--public-key must be 32 bytes (64 hex "
                           "characters)")
        if expected != public:
            print("FAILED: the bundle was signed with a different "
                  "key than the one you pinned.")
            print(f"  Bundle key fingerprint: "
                  f"{_fingerprint(public)}")
            print(f"  Pinned key fingerprint: "
                  f"{_fingerprint(expected)}")
            return 1

    try:
        summary, recomputed = summary_and_digest(raw, hash_format,
                                                  salt)
    except ValueError as exc:
        print(f"FAILED: the message has no {hash_format} form, so "
              f"nothing in the bundle can match it: {exc}")
        return 1
    if recomputed != digest:
        print("FAILED: the message does not match the signed hash.")
        print("Something bound by "
              + ("FE4 -- the body, a covered header, an "
                 "attachment's bytes, name, type, disposition or "
                 "order, or the MIME structure -- "
                 if hash_format == "FE4" else
                 "FE3 -- the body, a covered header, or an "
                 "attachment's bytes -- ")
              + "is different from what was signed.")
        print("\nThe message as presented:")
        _print_summary(summary, hash_format)
        return 1
    if not author_verify_ed25519(public, digest, signature):
        print("FAILED: the hash matches, but the signature over it "
              "does not verify under the bundle's public key.")
        return 1
    if summary != bundle["summary"]:
        print("FAILED: the signature verifies, but the bundle's "
              "readable summary is not the summary of this "
              "message. The summary was altered after signing; "
              "do not trust this bundle's description.")
        return 1

    anchor = None
    if not args.no_anchor:
        path = (Path(args.anchor) if args.anchor
                else default_anchor_path(args.bundle))
        if args.anchor and not path.exists():
            raise CliError(f"anchor receipt not found: {path}")
        if path.exists():
            try:
                receipt, verdict = load_anchor(path, digest, signature)
            except CliError as exc:
                print(f"FAILED: the signature itself verifies, but "
                      f"the anchor presented with it does not: {exc}")
                print("Re-run with --no-anchor to judge the signature "
                      "alone; do not read any time claim from that "
                      "receipt.")
                return 1
            if (verdict["state"] in ("invalid", "no_known_attestation")
                    or any(c["state"] == "invalid"
                           for c in verdict["calendars"])):
                print("FAILED: the signature itself verifies, but the "
                      f"anchor receipt {path} is "
                      f"{verdict['state']} with a broken or empty "
                      "proof in it, so it is not displayed beside "
                      "an OK. Re-run with --no-anchor to judge the "
                      "signature alone.")
                return 1
            anchor = (path, receipt, verdict)

    print(f"OK: the signature verifies ({hash_format}).\n")
    _print_summary(summary, hash_format)
    print(f"\nPublic key fingerprint: {_fingerprint(public)}")
    if not args.public_key:
        print("You did not pin a public key, so this shows the "
              "bundle is consistent with the key inside it. To "
              "know it is the key you mean, compare the "
              "fingerprint above with one you got another way, "
              "or re-run with --public-key.")
    if anchor is not None:
        _print_anchor(*anchor)
    print("\nWhat this proves:")
    print("  Whoever held the private key for that public key "
          "signed exactly this canonical content"
          + (" -- body, covered headers, and every part's bytes, "
             "name, type, disposition and order."
             if hash_format == "FE4" else
             " -- body, covered headers and attachment bytes. "
             "FE3 does not bind attachment names or types."))
    print("\nWhat this does not prove:")
    print("  - Which person held the key. Possession is not "
          "identity; a copied or stolen key signs just as well.")
    if anchor is None:
        print(f"  - When it was signed. The bundle carries the "
              f"written date {bundle['signer_clock_claim_utc']}, "
              "but that date is NOT signed: anyone holding the "
              "file can change it, and at most it was the "
              "signer's clock. Without a public anchor there is "
              "no proof of time. cronohash.py anchor is the opt-in "
              "step that starts one.")
    elif anchor[2]["state"] == "pending":
        print("  - When it was signed. A pending calendar promise is "
              "not proof of time, and the date written in the "
              f"bundle, {bundle['signer_clock_claim_utc']}, is NOT "
              "signed: anyone holding the file can change it, and "
              "at most it was the signer's clock.")
    else:
        print("  - When it was signed, yet. The attestation above is "
              "unchecked against any header here; after a verifier "
              "checks it against its own headers the result would be "
              "existence no later than that block -- a window, never "
              "the instant of signing.")
    print("  - That the message was sent or received, or that "
          "the From header tells the truth.")
    print("  - That the other headers are the original ones. The "
          "covered set is from, to, cc, date, subject and the "
          "conversation identifiers; headers outside it -- "
          "Reply-To, Bcc, transport headers, X- fields -- may "
          "have been added or changed afterwards.")
    return 0


def main(argv=None, transport=None) -> int:
    # ``transport`` is for offline tests only; the command line has
    # no way to set it, and no other command can reach it.
    parser = argparse.ArgumentParser(
        prog="cronohash.py",
        description="Sign your own e-mail (.eml), verify it later, "
                    "and optionally anchor it in public. Standard "
                    "library only; only anchor and anchor-upgrade "
                    "use the network, and they ask first.",
        epilog="Example:\n"
               "  python3 cronohash.py keygen\n"
               "  python3 cronohash.py sign message.eml\n"
               "  python3 cronohash.py verify message.eml "
               "message.eml.cronohash.json\n"
               "  python3 cronohash.py anchor "
               "message.eml.cronohash.json   # opt-in, network\n"
               "  python3 cronohash.py anchor-upgrade "
               "message.eml.cronohash.json   # hours later\n\n"
               "A signature proves possession of the key, not "
               "which person held it. A pending calendar promise "
               "is not proof of time, and an unchecked block "
               "attestation is not either. See FE4.md and "
               "OTS_ANCHOR.md.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version=f"cronohash.py {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser(
        "keygen", help="make a new private key file")
    keygen.add_argument("--out", default=DEFAULT_KEY,
                        help=f"key file to create (default "
                             f"{DEFAULT_KEY}); never overwritten")
    keygen.set_defaults(run=command_keygen)

    show = commands.add_parser(
        "public-key", help="print the public key of a key file")
    show.add_argument("--key", default=DEFAULT_KEY)
    show.set_defaults(run=command_public_key)

    sign = commands.add_parser(
        "sign", help="sign a .eml file, writing a JSON bundle")
    sign.add_argument("message", help="the .eml file to sign")
    sign.add_argument("--key", default=DEFAULT_KEY,
                      help=f"private key file (default {DEFAULT_KEY})")
    sign.add_argument("--out", default=None,
                      help="bundle to write (default "
                           "<message>.cronohash.json)")
    sign.add_argument("--format", choices=("fe4", "fe3"),
                      default="fe4",
                      help="fe4 binds attachment names and types "
                           "(default); fe3 is the older format and "
                           "does not")
    sign.add_argument("--force", action="store_true",
                      help="replace an existing bundle")
    sign.set_defaults(run=command_sign)

    verify = commands.add_parser(
        "verify", help="verify a .eml against its bundle")
    verify.add_argument("message", help="the .eml file")
    verify.add_argument("bundle", help="the .cronohash.json bundle")
    verify.add_argument("--public-key", default=None,
                        help="the 64-hex public key you expect, "
                             "obtained another way; without it the "
                             "bundle's own key is used and the "
                             "output says so")
    verify.add_argument("--anchor", default=None,
                        help="anchor receipt to check with the bundle "
                             "(default: <bundle>.ots.json, if it "
                             "exists). Checking it is offline")
    verify.add_argument("--no-anchor", action="store_true",
                        help="judge the signature alone, ignoring any "
                             "anchor receipt beside the bundle")
    verify.set_defaults(run=command_verify)

    def network_options(parser):
        parser.add_argument("--yes", action="store_true",
                            help="you have read what this command "
                                 "sends and to where; do not ask")
        parser.add_argument("--calendar", action="append", default=None,
                            metavar="URL",
                            help="calendar base URL, repeatable "
                                 "(default: the four public calendars; "
                                 "at least two independent operator "
                                 "groups must answer a submission)")
        parser.add_argument("--timeout", type=float,
                            default=ots_anchor.DEFAULT_TIMEOUT,
                            help="seconds per calendar (default "
                                 f"{ots_anchor.DEFAULT_TIMEOUT:g}; "
                                 "aggregation is server-paced)")

    anchor = commands.add_parser(
        "anchor",
        help="opt-in, network: submit 32 bytes to public "
             "OpenTimestamps calendars and keep the pending receipt")
    anchor.add_argument("bundle", help="the .cronohash.json bundle")
    anchor.add_argument("--out", default=None,
                        help="receipt to write (default "
                             "<bundle>.ots.json)")
    anchor.add_argument("--force", action="store_true",
                        help="submit again and replace an existing "
                             "receipt")
    network_options(anchor)
    anchor.set_defaults(run=command_anchor)

    upgrade = commands.add_parser(
        "anchor-upgrade", aliases=["upgrade"],
        help="opt-in, network: ask the calendars for the "
             "continuation of a pending receipt")
    upgrade.add_argument("bundle", help="the .cronohash.json bundle")
    upgrade.add_argument("--anchor", default=None,
                         help="receipt to advance (default "
                              "<bundle>.ots.json)")
    network_options(upgrade)
    upgrade.set_defaults(run=command_anchor_upgrade)

    args = parser.parse_args(argv)
    args.transport = transport
    try:
        return args.run(args)
    except CliError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
