#!/usr/bin/env python3
"""v1.0 acceptance run: raw mail -> FE3 -> regtest issue -> bundle ->
production verifier, as one path (round 134).

The three v1.0 milestones were built separately -- regtest lab
(round 131), production verifier profile (round 132), real-mail
canonicalization freeze FE3 (round 133) -- and each was tested
against its own fixtures. Nothing had ever carried one presented
message through all three: the regtest lab issued a hardcoded body
and header dict, and the strict bundle existed only as a test
fixture. This module is that joining path, and the v1.0 denominator
is only claimed complete against it:

1. ``canonicalize_mail`` turns raw RFC 5322/MIME bytes into the
   frozen (body, covered headers, attachments) triple, or rejects.
2. ``regtest_lab.run_lab`` issues that exact triple: freshness
   committed at h_F, OP_RETURN anchor at h_F+1 spending a mature
   coinbase, K_A confirmations mined.
3. The issuance is serialized as a strict ``cronohash-bundle/1``
   (the format ``production_verifier`` accepts; trust roots are NOT
   in it) plus the verifier's own SPV headers file (height + raw
   80 bytes only).
4. ``verify_production_bundle`` verifies under the regtest profile
   with author key, checkpoint and chain pinned out of band.

What this proves: a real presented message hashes exactly one way,
is issued inside a measured window [F, A], and verifies in
production mode with every production check flag set; transport
redressing of the same message (added Received, refolding, LF
endings, trailing newlines) still verifies, while changing the
body, a covered header or any bound leaf (HTML alternative or
attachment) breaks the verdict.

What it does not prove, unchanged: anchoring in a public chain with
real cost and third-party reorganization resistance (live Signet /
mainnet) is an honest post-v1.0 limit, and nothing here shows a
legacy message was not fabricated by its server operator -- the
artifacts alone never could.

External-audit fix (2026-12-17): the same lab now also issues the
raw-message formats on the same regtest path --
``cronohash-bundle/2`` (FE4, signature-bound, attachment metadata
bound) and ``cronohash-lite/1`` (unsigned Lite leaf, existence
only) -- and can write a bundle plus the verifier's headers file
to disk, so the production verifier CLI can be run on real files
by a person, not only in process.  The lab chain is local and
worthless by construction; an emitted bundle proves the protocol
path, never a real-world time.

Usage:
    python3 acceptance_lab.py run        # /1 sample, issue + verify
    python3 acceptance_lab.py run-v2     # /2 sample, issue + verify
    python3 acceptance_lab.py run-lite   # Lite sample, issue + verify
    python3 acceptance_lab.py emit-v2 --message mail.eml
        --bundle bundle.json --headers headers.json
    python3 acceptance_lab.py emit-lite --message mail.eml
        --bundle lite.json --headers headers.json
        [--digest-format FE4|FE3]
    python3 acceptance_lab.py run-full   # /3 sample, issue + verify
    python3 acceptance_lab.py emit-full --message mail.eml
        --bundle full.json --headers headers.json
        --recipient reader@example.org
        [--status delivered|non-delivered]

Round 202: the same lab issues ``cronohash-bundle/3`` -- the /2
issuance, then a server receipt over its digest and author leaf,
anchored in a later block of the same chain through the chain's
UTXO set (the receipt anchor spends the issuance anchor's change,
never the same coin twice), with confirmations mined past it.  No
mail is delivered anywhere in this lab: a lab server key signs the
attestation, which is precisely what a receipt is and all it is,
and the verdict says so.
"""

import argparse
import copy
import json
import os
import secrets
import shlex
import sys

from mail_canonical import canonicalize_mail
from mail_fe4 import canonicalize_mail_fe4, message_hash_fe4
from merkle_demo import (
    K_A_REFERENCE,
    author_sign_ed25519,
    bind_signature,
    delivery_receipt_ed25519,
    ed25519_public_key,
    merkle_proof,
    message_hash,
    receipt_hash,
)
from production_verifier import (
    lite_leaf,
    parse_headers_file,
    verify_lite_bundle,
    verify_production_bundle,
)
from regtest_lab import (
    anchor_leaf_on_chain,
    issue_leaf_on_regtest,
    run_lab,
)

SAMPLE_MAIL = (
    b"Received: from mx.example.org by store.example.org\r\n"
    b"From: author@example.org\r\n"
    b"To: reader@example.org\r\n"
    b"Subject: CronoHash v1.0 acceptance\r\n"
    b"Date: Tue, 15 Dec 2026 00:00:00 +0000\r\n"
    b"Message-ID: <acceptance-1@example.org>\r\n"
    b"MIME-Version: 1.0\r\n"
    b'Content-Type: multipart/mixed; boundary="FE3BOUNDARY"\r\n'
    b"\r\n"
    b"--FE3BOUNDARY\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n"
    b"\r\n"
    b"This message was canonicalized under FE3, issued against a\r\n"
    b"local regtest tip, anchored, and verified in production mode.\r\n"
    b"--FE3BOUNDARY\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n"
    b"\r\n"
    b"<p>HTML alternative, bound as an attachment leaf.</p>\r\n"
    b"--FE3BOUNDARY\r\n"
    b"Content-Type: application/octet-stream\r\n"
    b"Content-Transfer-Encoding: base64\r\n"
    b"\r\n"
    b"YWNjZXB0YW5jZSBhdHRhY2htZW50IGJ5dGVz\r\n"
    b"--FE3BOUNDARY--\r\n"
)


def issue_mail(raw: bytes, privkey=None, author_seed=None) -> dict:
    """Canonicalize raw mail and issue the frozen triple on regtest."""
    body, headers, attachments = canonicalize_mail(raw)
    out = run_lab(privkey=privkey, author_seed=author_seed, body=body,
                  headers=headers, attachments=attachments)
    out["bundle"] = build_bundle(out)
    out["headers_file"] = [
        {"height": block["height"],
         "header_hex": block["header_bytes"].hex()}
        for block in out["chain"].blocks]
    return out


def build_bundle(out: dict) -> dict:
    """Strict cronohash-bundle/1 for an issuance; no trust roots."""
    return {
        "format": "cronohash-bundle/1",
        "body": out["body"],
        "headers": dict(out["headers"]),
        "attachments_hex": [a.hex() for a in out["attachments"]],
        "salt_hex": out["salt"].hex(),
        "author_signature_hex": out["signature"].hex(),
        "merkle_proof": [
            {"sibling": step["sibling"].hex(), "is_left": step["is_left"]}
            for step in merkle_proof([out["leaf"]], 0)],
        "anchor": copy.deepcopy(out["anchor"]),
        "freshness": copy.deepcopy(out["freshness"]),
        "claimed_send_time": out["claimed_send_time"],
    }


def verify_issued(out: dict, bundle=None) -> dict:
    """Production-profile verdict; trust roots pinned out of band."""
    parsed = parse_headers_file(out["headers_file"])
    return verify_production_bundle(
        out["bundle"] if bundle is None else bundle, parsed,
        author_public_key=out["author_public_key"],
        checkpoint=(out["tip"], parsed[-1]["hash"]),
        chain_name="regtest")


# The /2 and Lite sample exhibits what FE3 could not bind: a named
# PDF attachment.  X-Forensic-Mode declares "full" on purpose --
# it is unsigned and uncovered, and every verdict on this message
# must still derive its mode from the artifacts (standard for /2,
# lite for Lite), never from the declaration.
SAMPLE_MAIL_V2 = (
    b"From: author@example.org\r\n"
    b"To: reader@example.org\r\n"
    b"Subject: CronoHash bundle/2 acceptance\r\n"
    b"Date: Tue, 15 Dec 2026 00:00:00 +0000\r\n"
    b"Message-ID: <acceptance-v2-1@example.org>\r\n"
    b"X-Forensic-Mode: full\r\n"
    b"MIME-Version: 1.0\r\n"
    b'Content-Type: multipart/mixed; boundary="V2BOUNDARY"\r\n'
    b"\r\n"
    b"--V2BOUNDARY\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n"
    b"\r\n"
    b"This message was issued raw under FE4, anchored on a local\r\n"
    b"regtest chain, and verified in production mode.\r\n"
    b"--V2BOUNDARY\r\n"
    b"Content-Type: application/pdf\r\n"
    b'Content-Disposition: attachment; filename="invoice.pdf"\r\n'
    b"Content-Transfer-Encoding: base64\r\n"
    b"\r\n"
    b"JVBERi0xLjQgYWNjZXB0YW5jZQ==\r\n"
    b"--V2BOUNDARY--\r\n"
)


def _checked_salt(salt):
    # FE3's message_hash does not size its salt; the verifier does,
    # so the lab must not issue a bundle its own verifier refuses.
    if salt is not None and (not isinstance(salt, bytes)
                             or len(salt) != 32):
        raise ValueError("salt must be 32 bytes")
    return salt


def _headers_file(out: dict) -> list:
    return [{"height": block["height"],
             "header_hex": block["header_bytes"].hex()}
            for block in out["chain"].blocks]


def _anchor_json(out: dict) -> dict:
    """The anchor record as the new formats carry it: no
    "confirmations", a number no verifier reads (the delayed
    bound comes from the verifier's own headers)."""
    anchor = copy.deepcopy(out["anchor"])
    anchor.pop("confirmations", None)
    return anchor


def _proof_json(leaf: bytes) -> list:
    return [{"sibling": step["sibling"].hex(),
             "is_left": step["is_left"]}
            for step in merkle_proof([leaf], 0)]


def issue_mail_v2(raw: bytes, privkey=None, author_seed=None,
                  salt: bytes | None = None) -> dict:
    """Issue raw mail as cronohash-bundle/2 on the local regtest.

    The message is canonicalized under FE4 before any block is
    mined, so ambiguous mail -- a multipart/signed envelope among
    it -- never reaches issuance.  The digest commits to B_F, the
    signature is over that digest, and the anchored leaf binds
    the signature bytes.  No receipt: /2 is standard mode.
    """
    message = canonicalize_mail_fe4(raw)
    salt = _checked_salt(salt)
    author_seed = author_seed or secrets.token_bytes(32)

    def make_leaf(freshness):
        issued_salt = salt or secrets.token_bytes(32)
        digest = message_hash_fe4(
            message, issued_salt,
            freshness_block_hash=bytes.fromhex(freshness["block_hash"]))
        signature = author_sign_ed25519(author_seed, digest)
        return bind_signature(digest, signature), {
            "message": raw, "salt": issued_salt, "digest": digest,
            "signature": signature,
            "author_public_key": ed25519_public_key(author_seed)}

    out = issue_leaf_on_regtest(make_leaf, privkey=privkey)
    out["bundle"] = build_bundle_v2(out)
    out["headers_file"] = _headers_file(out)
    return out


def build_bundle_v2(out: dict) -> dict:
    """Strict cronohash-bundle/2; no trust roots, no mode field."""
    return {
        "format": "cronohash-bundle/2",
        "message_hex": out["message"].hex(),
        "salt_hex": out["salt"].hex(),
        "author_signature_hex": out["signature"].hex(),
        "merkle_proof": _proof_json(out["leaf"]),
        "anchor": _anchor_json(out),
        "freshness": copy.deepcopy(out["freshness"]),
        "claimed_send_time": out["claimed_send_time"],
    }


def issue_mail_lite(raw: bytes, digest_format: str = "FE4",
                    privkey=None, salt: bytes | None = None) -> dict:
    """Anchor raw mail as cronohash-lite/1 on the local regtest.

    No key is generated and nothing is signed: the leaf is
    lite_leaf(H) for the salted FE3 or FE4 digest committing to
    B_F, and whoever runs this could be anyone holding the
    message.  That is the claim, whole.
    """
    if digest_format not in ("FE3", "FE4"):
        raise ValueError("digest_format must be 'FE3' or 'FE4'")
    fe4_message = (canonicalize_mail_fe4(raw)
                   if digest_format == "FE4" else None)
    fe3_triple = (canonicalize_mail(raw)
                  if digest_format == "FE3" else None)
    salt = _checked_salt(salt)

    def make_leaf(freshness):
        issued_salt = salt or secrets.token_bytes(32)
        block_hash = bytes.fromhex(freshness["block_hash"])
        if digest_format == "FE4":
            digest = message_hash_fe4(fe4_message, issued_salt,
                                      freshness_block_hash=block_hash)
        else:
            digest = message_hash(*fe3_triple, issued_salt,
                                  freshness_block_hash=block_hash)
        return lite_leaf(digest), {
            "message": raw, "salt": issued_salt, "digest": digest,
            "digest_format": digest_format}

    out = issue_leaf_on_regtest(make_leaf, privkey=privkey)
    out["bundle"] = build_lite_bundle(out)
    out["headers_file"] = _headers_file(out)
    return out


def build_lite_bundle(out: dict) -> dict:
    """Strict cronohash-lite/1; no signature field exists."""
    return {
        "format": "cronohash-lite/1",
        "digest_format": out["digest_format"],
        "message_hex": out["message"].hex(),
        "salt_hex": out["salt"].hex(),
        "merkle_proof": _proof_json(out["leaf"]),
        "anchor": _anchor_json(out),
        "freshness": copy.deepcopy(out["freshness"]),
        "claimed_send_time": out["claimed_send_time"],
    }


def verify_issued_lite(out: dict, bundle=None) -> dict:
    """Production Lite verdict; checkpoint pinned out of band."""
    parsed = parse_headers_file(out["headers_file"])
    return verify_lite_bundle(
        out["bundle"] if bundle is None else bundle, parsed,
        checkpoint=(out["tip"], parsed[-1]["hash"]),
        chain_name="regtest")


def anchor_receipt(out: dict, receipt: dict,
                   delay_blocks: int = 0) -> dict:
    """Anchor a signed receipt on an issuance's lab chain.

    Mines ``delay_blocks`` empty blocks first (a late batch, a
    congestion deferral -- the delay the published caps judge),
    anchors ``receipt_hash(receipt)`` through the chain's UTXO set,
    mines K_A confirmations past it, and rebuilds the exhibit as
    ``cronohash-bundle/3`` with the headers file and tip the
    verifier must now be given.  Mutates and returns ``out``: the
    chain only grows, so the issuance anchor and window are the
    ones already mined, and the receipt anchor's spent outpoint is
    recorded beside the issuance anchor's for a test to compare.
    """
    if not isinstance(delay_blocks, int) \
            or isinstance(delay_blocks, bool) or delay_blocks < 0:
        raise ValueError("delay_blocks must be an integer >= 0")
    chain = out["chain"]
    for _ in range(delay_blocks):
        chain.mine_block()
    leaf = receipt_hash(receipt)
    anchored = anchor_leaf_on_chain(chain, out["privkey"], leaf)
    for _ in range(K_A_REFERENCE):
        chain.mine_block()
    out["receipt"] = receipt
    out["receipt_leaf"] = leaf
    out["receipt_anchor"] = anchored["anchor"]
    out["h_r"] = anchored["height"]
    out["receipt_anchor_txid"] = anchored["txid"]
    out["receipt_spent_utxo"] = anchored["spent_utxo"]
    out["tip"] = chain.tip_height
    out["bundle"] = build_bundle_v3(out)
    out["headers_file"] = _headers_file(out)
    return out


def build_bundle_v3(out: dict) -> dict:
    """Strict cronohash-bundle/3; no trust roots, no mode field.

    The /2 fields exactly as issued, plus the signed receipt, its
    proof and its anchor (no ``confirmations`` snapshot on either
    anchor: both delayed bounds come from the verifier's headers).
    """
    bundle = build_bundle_v2(out)
    bundle["format"] = "cronohash-bundle/3"
    bundle["receipt"] = copy.deepcopy(out["receipt"])
    bundle["receipt_merkle_proof"] = _proof_json(out["receipt_leaf"])
    receipt_anchor = copy.deepcopy(out["receipt_anchor"])
    receipt_anchor.pop("confirmations", None)
    bundle["receipt_anchor"] = receipt_anchor
    return bundle


def issue_mail_full(raw: bytes, recipient: str = "reader@example.org",
                    status: str = "delivered",
                    signer_role: str = "server",
                    privkey=None, author_seed=None, receipt_seed=None,
                    salt: bytes | None = None,
                    claimed_received_at: int | None = None,
                    receipt_delay_blocks: int = 0) -> dict:
    """Issue raw mail as cronohash-bundle/3 on the local regtest.

    The /2 issuance first, whole; then a lab server key signs the
    FE-RECEIPT-3 attestation over the recomputed digest and the
    signature-bound author leaf -- claimed receipt one block
    interval after the claimed send, unless the caller states
    another claim for a test to judge -- and the signed receipt is
    anchored on the same chain.  Nothing was delivered: there is
    no mail server here, only a key, which is the honest shape of
    every receipt and why the verdict credits an attestation.
    ``signer_role`` and the delay exist so tests can mint the
    receipts production must refuse (a client receipt as Full, a
    receipt anchored past its cap) on real anchors, not on paper.
    """
    out = issue_mail_v2(raw, privkey=privkey,
                        author_seed=author_seed, salt=salt)
    receipt_seed = receipt_seed or secrets.token_bytes(32)
    if claimed_received_at is None:
        claimed_received_at = out["claimed_send_time"] + 600
    receipt = delivery_receipt_ed25519(
        receipt_seed, out["digest"], recipient, out["leaf"],
        signer_role=signer_role, status=status,
        claimed_received_at=claimed_received_at)
    out["receipt_public_key"] = ed25519_public_key(receipt_seed)
    out["recipient"] = recipient
    return anchor_receipt(out, receipt,
                          delay_blocks=receipt_delay_blocks)


def verify_issued_full(out: dict, bundle=None, **pins) -> dict:
    """Production Full verdict; every pin out of band.

    ``pins`` may override ``receipt_public_key``,
    ``expected_recipient`` or ``expected_receipt_status`` -- a test
    stating the wrong pin on purpose, never the bundle stating one.
    """
    parsed = parse_headers_file(out["headers_file"])
    args = {"receipt_public_key": out["receipt_public_key"],
            "expected_recipient": out["recipient"]}
    args.update(pins)
    return verify_production_bundle(
        out["bundle"] if bundle is None else bundle, parsed,
        author_public_key=out["author_public_key"],
        checkpoint=(out["tip"], parsed[-1]["hash"]),
        chain_name="regtest", **args)


def _emit(command: str, rest: list) -> int:
    """Write one lab bundle + headers file for the verifier CLI."""
    parser = argparse.ArgumentParser(prog=f"acceptance_lab.py {command}")
    parser.add_argument("--message", default=None,
                        help=".eml file (default: the lab sample)")
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--headers", required=True)
    if command == "emit-lite":
        parser.add_argument("--digest-format", default="FE4",
                            choices=("FE4", "FE3"))
    if command == "emit-full":
        parser.add_argument(
            "--recipient", default="reader@example.org",
            help="recipient the lab server receipt names")
        parser.add_argument("--status", default="delivered",
                            choices=("delivered", "non-delivered"))
    args = parser.parse_args(rest)
    for path in (args.bundle, args.headers):
        if os.path.exists(path):
            print(f"{command}: {path} already exists; a lab run "
                  "never overwrites an exhibit", file=sys.stderr)
            return 2
    try:
        raw = SAMPLE_MAIL_V2
        if args.message:
            with open(args.message, "rb") as handle:
                raw = handle.read()
        if command == "emit-lite":
            out = issue_mail_lite(raw,
                                  digest_format=args.digest_format)
        elif command == "emit-full":
            out = issue_mail_full(raw, recipient=args.recipient,
                                  status=args.status)
        else:
            out = issue_mail_v2(raw)
        # "x": a lab run never silently overwrites an exhibit.
        with open(args.bundle, "x", encoding="utf-8") as handle:
            json.dump(out["bundle"], handle, indent=2, sort_keys=True)
            handle.write("\n")
        with open(args.headers, "x", encoding="utf-8") as handle:
            json.dump(out["headers_file"], handle, indent=2)
            handle.write("\n")
    except (OSError, ValueError) as error:
        print(f"{command}: {error}", file=sys.stderr)
        return 2
    parsed = parse_headers_file(out["headers_file"])
    checkpoint = f"{out['tip']}:{parsed[-1]['hash'].hex()}"
    print(f"{command}: local regtest only -- a worthless lab chain, "
          f"h_F={out['h_f']} h_A={out['h_a']} tip={out['tip']}")
    print(f"bundle: {args.bundle}")
    print(f"headers: {args.headers}")
    print(f"checkpoint: {checkpoint}")
    if command == "emit-v2":
        print("author public key (lab key, generated for this run "
              f"and discarded): {out['author_public_key'].hex()}")
        print("verify it yourself:")
        print(f"  python3 production_verifier.py verify "
              f"--bundle {args.bundle} --headers {args.headers} "
              f"--author-key {out['author_public_key'].hex()} "
              f"--checkpoint {checkpoint} --chain regtest")
    elif command == "emit-full":
        print(f"receipt anchor h_R={out['h_r']}; no mail was "
              "delivered -- a lab server key signed the "
              "attestation, which is all a receipt ever is")
        print("author public key (lab key, generated for this run "
              f"and discarded): {out['author_public_key'].hex()}")
        print("server receipt public key (lab key, likewise): "
              f"{out['receipt_public_key'].hex()}")
        print("verify it yourself:")
        print(f"  python3 production_verifier.py verify "
              f"--bundle {args.bundle} --headers {args.headers} "
              f"--author-key {out['author_public_key'].hex()} "
              f"--receipt-key {out['receipt_public_key'].hex()} "
              f"--recipient {shlex.quote(out['recipient'])} "
              f"--checkpoint {checkpoint} --chain regtest")
    else:
        print("no key and no signature: Lite claims existence only")
        print("verify it yourself:")
        print(f"  python3 production_verifier.py verify-lite "
              f"--bundle {args.bundle} --headers {args.headers} "
              f"--checkpoint {checkpoint} --chain regtest")
    return 0


def main(argv) -> int:
    if argv[1:] in (["--help"], ["-h"]):
        print(__doc__)
        print("usage: python3 acceptance_lab.py "
              "[run|run-v2|run-lite|run-full|emit-v2|emit-lite|"
              "emit-full]")
        return 0
    if len(argv) > 1 and argv[1] in ("emit-v2", "emit-lite",
                                     "emit-full"):
        return _emit(argv[1], argv[2:])
    if argv[1:] == ["run-v2"]:
        out = issue_mail_v2(SAMPLE_MAIL_V2)
        result = verify_issued(out)
        print(f"acceptance /2: h_F={out['h_f']} h_A={out['h_a']} "
              f"gap={out['gap_blocks']} tip={out['tip']}")
        print(f"production verdict ok={result['ok']} "
              f"mode={result.get('mode')} "
              f"digest={result.get('digest_format')} "
              f"window={result.get('window')} "
              f"reason={result.get('reason')}")
        return 0 if result["ok"] else 1
    if argv[1:] == ["run-lite"]:
        out = issue_mail_lite(SAMPLE_MAIL_V2)
        result = verify_issued_lite(out)
        print(f"acceptance lite: h_F={out['h_f']} h_A={out['h_a']} "
              f"gap={out['gap_blocks']} tip={out['tip']}")
        print(f"production verdict ok={result['ok']} "
              f"mode={result.get('mode')} "
              f"digest={result.get('digest_format')} "
              f"window={result.get('window')} "
              f"reason={result.get('reason')}")
        return 0 if result["ok"] else 1
    if argv[1:] == ["run-full"]:
        out = issue_mail_full(SAMPLE_MAIL_V2)
        result = verify_issued_full(out)
        print(f"acceptance /3: h_F={out['h_f']} h_A={out['h_a']} "
              f"h_R={out['h_r']} tip={out['tip']} "
              f"issuance spent {out['anchor_spent_utxo'][0][:12]}:"
              f"{out['anchor_spent_utxo'][1]}, receipt spent "
              f"{out['receipt_spent_utxo'][0][:12]}:"
              f"{out['receipt_spent_utxo'][1]}")
        print(f"production verdict ok={result['ok']} "
              f"mode={result.get('mode')} "
              f"status={result.get('receipt_status')} "
              f"delay={result.get('receipt_anchor_delay_seconds')}s "
              f"cap={result.get('receipt_anchor_delay_cap_seconds')}s "
              f"window={result.get('window')} "
              f"reason={result.get('reason')}")
        return 0 if result["ok"] else 1
    if argv[1:] not in ([], ["run"]):
        print(__doc__)
        return 2
    out = issue_mail(SAMPLE_MAIL)
    result = verify_issued(out)
    print(f"acceptance: h_F={out['h_f']} h_A={out['h_a']} "
          f"gap={out['gap_blocks']} tip={out['tip']} "
          f"attachments={len(out['attachments'])}")
    print(f"production verdict ok={result['ok']} "
          f"window={result.get('window')} reason={result.get('reason')}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
