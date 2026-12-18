#!/usr/bin/env python3
"""Round 208: what a presenter's bytes may cost the verifier.

The verifier is the program a stranger is invited to run on
bytes somebody else chose, so its cost is part of its honesty.
Measured before this round: a 94-byte message whose display
name was 26 letters and a backslash took over ten seconds to
reject (the phrase expression's nested quantifiers partition a
run of atext every possible way before failing -- exponential,
so some 40 letters would take hours); an accepted address
header of 4,000 encoded-words took ~14-23 s, because the
placement check rescanned the whole prefix for each word; 90
nested multiparts around 200,000 empty lines, a 205 KB accepted
message, took 34 s, because every level re-walked every line
inside it; a bundle of 500,000 junk keys produced a 5.4 MB
error line; and an anchor proof was decoded and hashed whole
before its 64 KiB cap was read.

Every fix here is speed only.  No size, depth, part or word cap
is invented: where acceptance ends is a decision for the
project's author, not a side effect of an optimisation, and a
large honest message must keep binding exactly as it did.
These tests pin both halves -- the hostile shape finishes, and
the verdicts and bytes are the ones the slow forms gave.  Time
bounds are generous on purpose: they exist to catch an
exponential or quadratic returning, not to grade a machine.
"""

import base64
import itertools
import json
import random
import re
import tempfile
import time
from pathlib import Path

import cronohash
import mail_canonical
import ots_anchor
from mail_canonical import canonicalize_mail
from production_verifier import parse_strict_json

_BOUND = 10.0     # seconds; every case below runs in well under one


def _timed(fn):
    start = time.perf_counter()
    try:
        return fn(), None, time.perf_counter() - start
    except Exception as exc:            # the caller judges which
        return None, exc, time.perf_counter() - start


# --- the phrase: exponential rejection, same language -----------

def test_a_short_invalid_display_name_rejects_at_once():
    # 60 letters and a backslash: the old expression needed
    # longer than anyone would wait for this rejection, and the
    # message is under 150 bytes.
    raw = (b"From: " + b"a" * 60 + b"\\ <a@example.com>\r\n"
           b"Date: Thu, 1 Jan 2026 00:00:00 +0000\r\n\r\nx\r\n")
    _out, exc, seconds = _timed(lambda: canonicalize_mail(raw))
    assert isinstance(exc, ValueError), exc
    assert seconds < _BOUND, seconds
    # The same name without the backslash binds, as it always did.
    good = raw.replace(b"\\ <", b" <")
    _out, exc, seconds = _timed(lambda: canonicalize_mail(good))
    assert exc is None, exc
    assert seconds < _BOUND, seconds


def test_the_phrase_predicate_is_the_old_expressions_language():
    # The round checked 21,435,888 strings (length <= 7 over 11
    # characters) plus every ASCII character in five positions;
    # the suite keeps a smaller exhaustive slice so a future edit
    # to either side is caught here.
    old = re.compile(
        r"[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+"
        r"(?:[ \t]*(?:[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+|\.))*")
    for length in range(6):
        for chars in itertools.product("a0!-. \t\\@", repeat=length):
            text = "".join(chars)
            assert mail_canonical._is_phrase(text) == (
                old.fullmatch(text.strip(" \t")) is not None), repr(text)
    for code in range(128):
        char = chr(code)
        for text in (char, "a" + char, char + "a",
                     "a " + char + " a", "a." + char):
            assert mail_canonical._is_phrase(text) == (
                old.fullmatch(text.strip(" \t")) is not None), repr(text)
    assert mail_canonical._is_phrase("J. R. R.")
    assert not mail_canonical._is_phrase(".")
    assert not mail_canonical._is_phrase("")


# --- encoded-words: one pass, same state ------------------------

def test_an_encoded_word_flood_is_read_once():
    header = " ".join(["=?UTF-8?Q?a?="] * 20000) + " <a@example.com>"
    _out, exc, seconds = _timed(
        lambda: mail_canonical._check_address_encoded_words(
            header, "to"))
    assert exc is None, exc
    assert seconds < _BOUND, seconds


def test_encoded_word_placement_keeps_its_state():
    # The subtle half of the single pass: an earlier
    # encoded-word's own characters belong to the state.  A
    # charset may carry a quote or an angle bracket, and the
    # rescanning form counted them, so the word after one is
    # inside a quoted-string or an addr-spec and rejects.
    def verdict(text):
        try:
            mail_canonical._check_address_encoded_words(text, "to")
        except ValueError:
            return False
        return True
    assert verdict("=?UTF-8?Q?a?= <a@example.com>")
    assert verdict("(comment) =?UTF-8?Q?a?= <a@example.com>")
    assert not verdict('=?a"b?Q?c?= =?UTF-8?Q?a?=')
    assert not verdict("=?<?Q?c?= =?UTF-8?Q?a?=")
    assert not verdict('"=?UTF-8?Q?a?=" <a@example.com>')
    assert not verdict("x @ =?UTF-8?Q?a?=")
    assert not verdict("=?UTF-8?Q?a?= @example.com")
    assert not verdict("<a@example.com =?UTF-8?Q?a?=>")
    assert not verdict("[=?UTF-8?Q?a?=]")


# --- the multipart split: candidates, identical part bytes ------

def _line_walking_split(body, marker):
    """The pre-round-208 split, kept here as the reference."""
    leaves, current, closed = [], None, False
    for match in re.finditer(rb"[^\r\n]*(?:\r\n|\n|\r|$)", body):
        line = match.group()
        if not line:
            continue
        content = line.rstrip(b"\r\n") \
            if line.startswith(marker) else b""
        if content.rstrip(b" \t") in (marker, marker + b"--"):
            if current is not None:
                part = b"".join(current)
                for ending in (b"\r\n", b"\n", b"\r"):
                    if part.endswith(ending):
                        part = part[:-len(ending)]
                        break
                leaves.append(part)
            current = [] if content.rstrip(b" \t") == marker else None
            if content.rstrip(b" \t") == marker + b"--":
                closed = True
                break
        elif current is not None:
            current.append(line)
    return leaves, closed


def test_the_candidate_split_returns_the_line_walkers_bytes():
    # The round fuzzed 60,000 bodies; the suite keeps a seeded
    # slice over the same markers -- a space inside the boundary,
    # a trailing hyphen, regular-expression characters -- and
    # the same near-delimiters.
    rng = random.Random(208)
    tokens = [b"--B", b"--B--", b"--B ", b"--B--\t", b"--BX",
              b"--B--x", b"x", b"", b"--", b"B", b" --B", b"--B C",
              b"--B-", b"a b", b"\t", b"--B-- ", b"\x00\xff"]
    endings = [b"\n", b"\r\n", b"\r", b""]
    for _ in range(6000):
        marker = rng.choice(
            [b"--B", b"--B C", b"--B-", b"--a.b+c", b"--X"])
        choices = tokens + [marker, marker + b"--", marker + b" ",
                            marker + b"--\t", marker + b"z",
                            marker + b"---", marker + marker]
        body = b"".join(rng.choice(choices) + rng.choice(endings)
                        for _ in range(rng.randrange(12)))
        assert mail_canonical._split_multipart(body, marker) == \
            _line_walking_split(body, marker), (marker, body)


def test_deep_nesting_around_many_lines_finishes():
    node = b"Content-Type: text/plain\n\n" + b"\n" * 200000 + b"x\n"
    for level in range(90):
        boundary = f"B{level}".encode()
        node = (b"Content-Type: multipart/mixed; boundary=" + boundary
                + b"\n\n--" + boundary + b"\n" + node
                + b"\n--" + boundary + b"--\n")
    raw = (b"From: a@example.com\r\n"
           b"Date: Thu, 1 Jan 2026 00:00:00 +0000\r\n" + node)
    out, exc, seconds = _timed(lambda: canonicalize_mail(raw))
    assert exc is None, exc           # accepted before, accepted now
    assert out[0].strip() == "x"
    assert seconds < _BOUND, seconds


# --- JSON and the anchor: bounded echoes, cap read first --------

def test_a_lone_surrogate_still_rejects_and_a_huge_string_is_cheap():
    for text in ('{"x": "\\ud800"}', '{"\\udfff": 1}',
                 '["a", {"b": "\\ud83d"}]'):
        try:
            parse_strict_json(text)
        except ValueError as exc:
            assert "surrogate" in str(exc)
        else:
            raise AssertionError(f"accepted {text!r}")
    # A real pair is one character and stays accepted.
    assert parse_strict_json('{"x": "\\ud83d\\ude00"}')["x"] == "\U0001f600"
    huge = json.dumps({"x": "a" * 3000000})
    _out, exc, seconds = _timed(lambda: parse_strict_json(huge))
    assert exc is None, exc
    assert seconds < _BOUND, seconds


def test_the_bundle_field_error_is_bounded():
    junk = {"format": cronohash.BUNDLE_FORMAT}
    junk.update({f"k{n}": 1 for n in range(50000)})
    junk["z" * 100000] = 1
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "bundle.json"
        path.write_text(json.dumps(junk), encoding="utf-8")
        try:
            cronohash.load_bundle(path)
        except cronohash.CliError as exc:
            message = str(exc)
        else:
            raise AssertionError("accepted a bundle of junk keys")
    assert "unexpected or missing fields" in message
    assert "more" in message
    assert len(message) < 1000, len(message)


def test_an_over_long_anchor_proof_rejects_before_decoding():
    cap = ots_anchor.MAX_PROOF_BYTES
    inside = base64.b64encode(b"\x00" * cap).decode("ascii")
    assert len(inside) == 4 * ((cap + 2) // 3) == 87384
    # Exactly at the cap still decodes: the precheck is the cap
    # read earlier, never a smaller cap.
    assert ots_anchor._entry_proof({"proof_b64": inside}) == \
        b"\x00" * cap
    for encoded in (inside + "AAAA", "A" * 1000000, "!" * 100000):
        _out, exc, seconds = _timed(
            lambda e=encoded: ots_anchor._entry_proof(
                {"proof_b64": e}))
        assert isinstance(exc, ots_anchor.OtsError), exc
        assert "cap" in str(exc), exc
        assert seconds < _BOUND, seconds
    # Short malformed base64 keeps its own reason.
    try:
        ots_anchor._entry_proof({"proof_b64": "!!!"})
    except ots_anchor.OtsError as exc:
        assert "not valid base64" in str(exc)
    else:
        raise AssertionError("accepted malformed base64")


def test_the_bundle_bytes_checked_are_the_bytes_parsed():
    # command_verify reads the bundle once and hands those bytes
    # to load_bundle; a path that no longer holds them cannot
    # change what is parsed.
    bundle = {
        "format": cronohash.BUNDLE_FORMAT, "hash_format": "FE4",
        "digest_hex": "00" * 32, "salt_hex": "00" * 32,
        "public_key_hex": "00" * 32, "signature_hex": "00" * 64,
        "signer_clock_claim_utc": "2026-01-01T00:00:00+00:00",
        "summary": {},
    }
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "bundle.json"
        path.write_text("{}", encoding="utf-8")   # not a bundle
        loaded = cronohash.load_bundle(
            path, json.dumps(bundle).encode("utf-8"))
    assert loaded == bundle
