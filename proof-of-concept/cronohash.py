#!/usr/bin/env python3
"""Sign your own e-mail, and verify it later.  No network.

Three commands, standard library only:

    python3 cronohash.py keygen
    python3 cronohash.py sign message.eml
    python3 cronohash.py verify message.eml message.eml.cronohash.json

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
(possession is not identity), when the signing happened (there is
no anchor in this command, so the bundle's clock claim is only the
signer's clock), that the message was ever sent or received, or
that the From header tells the truth.  Anchoring a digest in a
public timechain -- the rest of this repository -- is what bounds
the time; this command is the signing half, usable on its own.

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
import secrets
import sys
from pathlib import Path

from mail_canonical import canonicalize_mail
from mail_fe4 import canonicalize_mail_fe4, message_hash_fe4
from merkle_demo import (
    author_sign_ed25519,
    author_verify_ed25519,
    ed25519_public_key,
    message_hash,
)
from production_verifier import parse_strict_json

KEY_FORMAT = "cronohash-key/1"
BUNDLE_FORMAT = "cronohash-signed-email/1"
DEFAULT_KEY = "cronohash-key.json"
_BUNDLE_KEYS = {
    "format", "hash_format", "digest_hex", "salt_hex",
    "public_key_hex", "signature_hex", "signer_clock_claim_utc",
    "summary",
}


class CliError(Exception):
    """An input problem to report in one human sentence."""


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


def _read_json(path, what):
    text = _read_file(path, what)
    try:
        return parse_strict_json(text.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CliError(f"{what} {path} is not valid strict JSON: "
                       f"{exc}") from None


def _load_key(path):
    data = _read_json(path, "key file")
    if not isinstance(data, dict) or data.get("format") != KEY_FORMAT:
        raise CliError(f"{path} is not a {KEY_FORMAT} key file "
                       "(make one with: cronohash.py keygen)")
    if set(data) != {"format", "seed_hex", "public_key_hex"}:
        raise CliError(f"key file {path} has unexpected or missing "
                       "fields")
    seed = _hex_bytes(data["seed_hex"], 32, "key seed")
    public = _hex_bytes(data["public_key_hex"], 32, "public key")
    if ed25519_public_key(seed) != public:
        raise CliError(f"key file {path} is inconsistent: the "
                       "public key does not match the private seed")
    return seed, public


def _summary_and_digest(raw: bytes, hash_format: str, salt: bytes):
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
        summary, digest = _summary_and_digest(raw, hash_format, salt)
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
          "without an anchor it proves nothing about when.")
    return 0


def _load_bundle(path):
    data = _read_json(path, "bundle")
    if not isinstance(data, dict) or data.get("format") != BUNDLE_FORMAT:
        raise CliError(f"{path} is not a {BUNDLE_FORMAT} bundle")
    if set(data) != _BUNDLE_KEYS:
        raise CliError("bundle has unexpected or missing fields: "
                       + ", ".join(sorted(set(data) ^ _BUNDLE_KEYS)))
    if data["hash_format"] not in ("FE4", "FE3"):
        raise CliError(f"bundle hash format "
                       f"{data['hash_format']!r} is not FE4 or FE3")
    if not isinstance(data["summary"], dict) or not isinstance(
            data["signer_clock_claim_utc"], str):
        raise CliError("bundle summary or clock claim is malformed")
    return data


def command_verify(args) -> int:
    raw = _read_file(args.message, "message")
    _read_file(args.bundle, "bundle")   # missing is an input error
    try:
        bundle = _load_bundle(args.bundle)
        digest = _hex_bytes(bundle["digest_hex"], 32, "digest")
        salt = _hex_bytes(bundle["salt_hex"], 32, "salt")
        public = _hex_bytes(bundle["public_key_hex"], 32,
                            "public key")
        signature = _hex_bytes(bundle["signature_hex"], 64,
                               "signature")
    except CliError as exc:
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
        summary, recomputed = _summary_and_digest(raw, hash_format,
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

    print(f"OK: the signature verifies ({hash_format}).\n")
    _print_summary(summary, hash_format)
    print(f"\nPublic key fingerprint: {_fingerprint(public)}")
    if not args.public_key:
        print("You did not pin a public key, so this shows the "
              "bundle is consistent with the key inside it. To "
              "know it is the key you mean, compare the "
              "fingerprint above with one you got another way, "
              "or re-run with --public-key.")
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
    print(f"  - When it was signed. The bundle claims "
          f"{bundle['signer_clock_claim_utc']}, but that is only "
          "the signer's clock; without a public anchor there is "
          "no proof of time.")
    print("  - That the message was sent or received, or that "
          "the From header tells the truth.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="cronohash.py",
        description="Sign your own e-mail (.eml) and verify it "
                    "later. No network, standard library only.",
        epilog="Example:\n"
               "  python3 cronohash.py keygen\n"
               "  python3 cronohash.py sign message.eml\n"
               "  python3 cronohash.py verify message.eml "
               "message.eml.cronohash.json\n\n"
               "A signature proves possession of the key, not "
               "which person held it, and without an anchor it "
               "proves nothing about when. See FE4.md.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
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
    verify.set_defaults(run=command_verify)

    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except CliError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
