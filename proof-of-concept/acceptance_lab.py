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

Usage:
    python3 acceptance_lab.py run   # issue the sample mail, verify
"""

import copy
import sys

from mail_canonical import canonicalize_mail
from merkle_demo import merkle_proof
from production_verifier import parse_headers_file, verify_production_bundle
from regtest_lab import run_lab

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


def main(argv) -> int:
    if argv[1:] in (["--help"], ["-h"]):
        print(__doc__)
        print("usage: python3 acceptance_lab.py [run]")
        return 0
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
