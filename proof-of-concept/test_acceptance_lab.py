"""Tests for the v1.0 acceptance path (round 134).

One presented message through canonicalization FE3, regtest
issuance, strict bundle and the production verifier profile --
the join the three milestones never had. Transport redressing
must stay hash-neutral; any content change must break the verdict.
"""

import copy

from acceptance_lab import SAMPLE_MAIL, build_bundle, issue_mail, verify_issued
from mail_canonical import canonicalize_mail

_OUT = None


def _out():
    global _OUT
    if _OUT is None:
        _OUT = issue_mail(SAMPLE_MAIL, privkey=0xFE3,
                          author_seed=b"\x07" * 32)
    return _OUT


def test_acceptance_path_verifies_in_production_mode():
    out = _out()
    assert out["result"]["ok"], out["result"]
    result = verify_issued(out)
    assert result["ok"], result
    assert result["production_profile"] == "regtest"
    for flag in ("author_signature_checked",
                 "freshness_checked_against_chain",
                 "anchor_checked_against_chain",
                 "anchor_real_tx_checked", "header_chain_checked",
                 "header_pow_checked", "difficulty_schedule_checked",
                 "checkpoint_checked", "chain_name_checked"):
        assert result[flag], flag
    # HTML alternative + attachment are bound leaves, in order.
    assert len(out["attachments"]) == 2
    assert out["h_a"] == out["h_f"] + 1


def test_transport_redressing_still_verifies():
    out = _out()
    redressed = SAMPLE_MAIL.replace(b"\r\n", b"\n")
    redressed = (b"Received: from relay.example.org\n"
                 b"Authentication-Results: mx.example.org; dkim=pass\n"
                 + redressed + b"\n\n")
    body, headers, attachments = canonicalize_mail(redressed)
    bundle = build_bundle(out)
    bundle["body"] = body
    bundle["headers"] = headers
    bundle["attachments_hex"] = [a.hex() for a in attachments]
    assert verify_issued(out, bundle)["ok"]


def test_content_tampering_breaks_the_verdict():
    out = _out()
    variants = []
    bundle = build_bundle(out)
    bundle["body"] = bundle["body"].replace("production", "productioN")
    variants.append(bundle)
    bundle = build_bundle(out)
    bundle["headers"]["subject"] = "CronoHash v1.0 acceptance!"
    variants.append(bundle)
    bundle = build_bundle(out)  # swap HTML leaf and attachment leaf
    bundle["attachments_hex"] = bundle["attachments_hex"][::-1]
    variants.append(bundle)
    bundle = build_bundle(out)  # drop the attachment leaf
    bundle["attachments_hex"] = bundle["attachments_hex"][:1]
    variants.append(bundle)
    for bundle in variants:
        assert not verify_issued(out, bundle)["ok"], bundle["body"][:40]


def test_ambiguous_mail_never_reaches_issuance():
    html_only = (b"From: author@example.org\r\n"
                 b"Date: Tue, 15 Dec 2026 00:00:00 +0000\r\n"
                 b"Content-Type: text/html; charset=utf-8\r\n\r\n"
                 b"<p>no plain leaf</p>\r\n")
    try:
        issue_mail(html_only, privkey=0xFE3, author_seed=b"\x07" * 32)
    except ValueError:
        return
    raise AssertionError("HTML-only mail was issued under v1")
