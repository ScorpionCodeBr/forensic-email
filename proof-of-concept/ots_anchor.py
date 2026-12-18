#!/usr/bin/env python3
"""Opt-in OpenTimestamps anchor client for CronoHash (standard library only).

This is the reference-implementation half of ARCHITECTURE.md section 5.4
("Bitcoin, via OpenTimestamps") and IMPLEMENTATION.md section 4.1 point 5
(at least two independent calendars): submit a 32-byte commitment -- in
this design the Merkle root ``R``, never message content and never an
unsalted hash of guessable content -- to public OpenTimestamps calendar
servers, keep the returned pending attestations as a submission receipt,
and later upgrade that receipt to the full proof path ending in a Bitcoin
block-header attestation.

Opt-in, off by default, in the strongest sense available to a library
module: importing this file does no network I/O, parsing and status do no
network I/O, and the only functions that touch the network are
``submit()`` and ``upgrade()``, which act only when a caller explicitly
calls them. Since v1.1.0 the caller is ``cronohash.py anchor`` /
``anchor-upgrade``, which disclose exactly what will leave and to
where, ask first, and submit the signature-bound leaf
``SHA-256(digest || signature)`` of one signed bundle; signing and
verifying still never reach this module's network code.

What the result proves, and where this client honestly stops:

- A *pending* attestation is a calendar's promise, not a proof
  (IMPLEMENTATION.md section 4.1 point 3). It is also, in the public
  OpenTimestamps format, **unsigned**: no calendar key signs it. The
  receipt kept here therefore lets the *sender* detect omission or delay
  against its own records; it is not third-party non-repudiation that a
  calendar received anything. This module never reports a pending proof
  as anchored.
- A *Bitcoin block-header* attestation carries only a block height. This
  client replays every operation from the submitted digest and reports
  the exact 32 bytes that must equal that block's Merkle root, but it
  does **not** fetch headers, check proof of work, the difficulty
  schedule, or continuity with a checkpoint. ``bitcoin_attested_unverified``
  means exactly that. The anchor exists only once the production
  verifier (``production_verifier.py``, with the verifier's own pinned
  checkpoint and SPV headers) confirms the commitment against a header
  it checked itself. Even then the bound is existence **no later than**
  the block time (ARCHITECTURE.md section 5.7) -- never an exact sending
  time, never a person, never delivery.
- Calendars are trusted for liveness only: that they actually submit the
  batch, promptly, and return the path. They cannot backdate (the chain
  will not contain it) and cannot alter an anchored root (the replayed
  path would stop matching the header). One calendar failing never
  aborts the others, and submission requires answers from at least two
  independent operator groups by default -- alice and bob share one
  operator, so alice+bob alone does not satisfy the default.

Protocol sources (the format has no standalone spec document; the
reference implementation is authoritative): python-opentimestamps
``calendar.py`` (POST ``/digest`` with the raw digest, GET
``/timestamp/<hex commitment>``, ``Accept:
application/vnd.opentimestamps.v1``),
https://sources.debian.org/src/python-opentimestamps/0.4.2-1/opentimestamps/calendar.py/
and its ``core/op.py`` / ``core/notary.py`` / ``core/timestamp.py`` /
``core/serialize.py`` for the operation tags, the 8-byte attestation
tags, varuint/varbytes encoding and the 0xff-fork tree grammar,
summarised with citations at
https://zatona.dev/blog/rfc-3161-vs-opentimestamps . The four public
calendars and their operators are listed at
https://deepwiki.com/lacrypta/typescript-opentimestamps/3.1-creating-timestamps .

Public API (all receipts and verdicts are plain JSON-serialisable dicts):

    submit(digest, ...)            -> receipt dict   (network)
    upgrade(receipt, ...)          -> receipt dict   (network, one round)
    status(receipt, expected_digest=None) -> verdict dict (offline)
    parse_timestamp(data, digest)  -> parsed dict    (offline)
    bitcoin_commitments(receipt)   -> [{height, merkle_root_...}] (offline)
    merkle_root_matches_header(commitment_hex, header_bytes) -> bool

Privacy: the only bytes sent are the 32-byte digest (and, on upgrade,
the commitment hex the calendar itself produced). The calendar still
learns the digest, the source IP and the submission timing; submit a
Merkle root or salted commitment, and see OTS_ANCHOR.md before submitting
anything else. No personal data, no account, neutral User-Agent, zero
marginal cost (calendars batch thousands of digests into one transaction
they pay for; that subsidy is a liveness assumption, not a law).
"""

import base64
import hashlib
import hmac
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# --------------------------------------------------------------------------
# Constants: calendars, format tags, limits
# --------------------------------------------------------------------------

# The four public calendars named in IMPLEMENTATION.md section 4.1
# (alice, bob, btc.calendar, eternitywall), with the operator grouping
# that independence is judged by: alice and bob are both run by the
# OpenTimestamps project, so they are one independent voice, not two.
DEFAULT_CALENDARS = (
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
    "https://btc.calendar.catallaxy.com",
)

_OPERATOR_GROUPS = {
    "alice.btc.calendar.opentimestamps.org": "opentimestamps.org",
    "bob.btc.calendar.opentimestamps.org": "opentimestamps.org",
    "finney.calendar.eternitywall.com": "eternitywall.com",
    "btc.calendar.catallaxy.com": "catallaxy.com",
}

USER_AGENT = "ots-anchor-client/1"
ACCEPT = "application/vnd.opentimestamps.v1"
RECEIPT_FORMAT = "cronohash-ots-receipt/1"
# 30 s, measured not guessed: on 2026-12-17 all four public calendars
# first held POST /digest past a 15 s timeout, then answered in about
# 1-2 s on retry. Aggregation is server-paced; a short timeout turns a
# slow calendar into a false failure.
DEFAULT_TIMEOUT = 30.0

# Timestamp grammar (reference core/timestamp.py): a node is zero or more
# 0xff-prefixed entries followed by one unprefixed entry; an entry is an
# attestation (0x00) or an operation leading to a child node.
_TAG_ATTESTATION = 0x00
_TAG_FORK = 0xFF

# Operation tags (reference core/op.py). Keccak-256 (0x67) is recognised
# but refused: hashlib.sha3_256 is FIPS SHA-3, not Keccak, and silently
# substituting it would replay a path to the wrong commitment.
_OP_SHA1 = 0x02
_OP_RIPEMD160 = 0x03
_OP_SHA256 = 0x08
_OP_KECCAK256 = 0x67
_OP_APPEND = 0xF0
_OP_PREPEND = 0xF1
_OP_REVERSE = 0xF2
_OP_HEXLIFY = 0xF3
_BINARY_OPS = (_OP_APPEND, _OP_PREPEND)

# Attestation tags (reference core/notary.py), 8 bytes each.
_ATTESTATION_PENDING = bytes.fromhex("83dfe30d2ef90c8e")
_ATTESTATION_BITCOIN = bytes.fromhex("0588960d73d71901")
_ATTESTATION_LITECOIN = bytes.fromhex("06869a0d73d71b45")

# Bounds against a hostile or broken calendar. A real upgraded proof is
# on the order of 1-2 KB; the reference client reads at most 10,000 bytes
# per calendar response. These caps are generous multiples of reality,
# and exceeding one rejects the proof rather than truncating it.
MAX_PROOF_BYTES = 65536
MAX_ATTESTATION_PAYLOAD = 8192      # reference notary.py cap
MAX_PENDING_URI = 1000              # reference notary.py cap
MAX_OP_ARGUMENT = 4096
MAX_MESSAGE_BYTES = 8192            # stops hexlify/append blow-up
MAX_NODES = 1024
MAX_DEPTH = 256

# Reference PendingAttestation restricts the URI charset precisely
# because clients later fetch it: no query, fragment, percent-encoding,
# brackets or "@" login notation can appear in a valid pending URI.
_PENDING_URI_RE = re.compile(r"\A[A-Za-z0-9\-._/:]+\Z")


class OtsError(ValueError):
    """Malformed proof, receipt, digest or calendar URL."""


class InsufficientCalendarsError(OtsError):
    """Fewer independent calendars answered than required.

    The partial receipt (whatever did answer, plus every failure) is on
    ``.receipt`` so the caller can keep the evidence instead of losing it
    to an exception -- but it must not be treated as a submission that
    met the two-independent-calendars rule.
    """

    def __init__(self, message, receipt):
        super().__init__(message)
        self.receipt = receipt


# --------------------------------------------------------------------------
# Small shared checks
# --------------------------------------------------------------------------

def _check_digest(digest, name="digest") -> bytes:
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise OtsError(f"{name} must be exactly 32 bytes")
    return bytes(digest)


def _now_iso() -> str:
    # The local clock's claim, recorded for the sender's own audit trail.
    # Nothing in a receipt proves this time to anyone else.
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _check_calendar_url(url) -> str:
    """HTTPS base URL only: no credentials, query, fragment or port games.

    Applied to caller-supplied calendars and, critically, to pending
    URIs read out of proof bytes before upgrade() fetches them -- a
    tampered receipt must not turn upgrade into a request to an internal
    or attacker-chosen address.
    """
    if not isinstance(url, str):
        raise OtsError("calendar URL must be a string")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise OtsError(f"calendar URL must be https with a host: {url!r}")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise OtsError(f"calendar URL carries credentials/query/fragment: {url!r}")
    if parts.port is not None and parts.port != 443:
        raise OtsError(f"calendar URL carries a non-standard port: {url!r}")
    return url.rstrip("/")


def _operator_group(url: str) -> str:
    host = urllib.parse.urlsplit(url).hostname or ""
    return _OPERATOR_GROUPS.get(host, host)


# --------------------------------------------------------------------------
# Binary format: strict parser and serializer
# --------------------------------------------------------------------------

class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise OtsError("truncated timestamp")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def byte(self) -> int:
        return self.take(1)[0]

    def varuint(self) -> int:
        # Unsigned LEB128 as in reference serialize.py, but strict:
        # non-minimal encodings and values past 64 bits reject, so one
        # proof has one byte spelling of every number in it.
        value, shift, count = 0, 0, 0
        while True:
            b = self.byte()
            count += 1
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
            if count > 10:
                raise OtsError("varuint too long")
        if value >= 1 << 64:
            raise OtsError("varuint past 64 bits")
        if len(_encode_varuint(value)) != count:
            raise OtsError("non-minimal varuint")
        return value

    def varbytes(self, limit: int) -> bytes:
        n = self.varuint()
        if n > limit:
            raise OtsError(f"length-prefixed field of {n} bytes over cap {limit}")
        return self.take(n)

    def done(self) -> bool:
        return self.pos == len(self.data)


def _encode_varuint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _apply_op(tag: int, argument, msg: bytes) -> bytes:
    if tag == _OP_APPEND:
        out = msg + argument
    elif tag == _OP_PREPEND:
        out = argument + msg
    elif tag == _OP_SHA256:
        out = hashlib.sha256(msg).digest()
    elif tag in (_OP_SHA1, _OP_RIPEMD160):
        # Adversarial code audit (2026-12-17): a 160-bit hash in
        # the path is the weakest link of the whole anchor, and
        # SHA-1 chosen-prefix collisions are demonstrated, not
        # theoretical.  Whoever prepares two messages in advance
        # -- both outcomes of a contract, say -- can collide
        # their leaves through a SHA-1 step, anchor one path in a
        # transaction of their own, and later present the other
        # message under the same checked block: equivocation the
        # SHA-256 leaf exists to prevent, reopened by an operation
        # no public calendar needs (calendars aggregate with
        # append/prepend/SHA-256).  Reproduced before fixing: a
        # hand-built SHA-1 path replayed to a Bitcoin attestation
        # the strict verifier would check like any other.  The
        # operations are recognised and refused, like Keccak.
        raise OtsError(
            "sha1/ripemd160 operation refused: a 160-bit hash in "
            "an anchor path is collision-weak (SHA-1 chosen-prefix "
            "collisions are demonstrated), and no calendar "
            "aggregation needs one")
    elif tag == _OP_REVERSE:
        out = msg[::-1]
    elif tag == _OP_HEXLIFY:
        out = msg.hex().encode("ascii")
    elif tag == _OP_KECCAK256:
        raise OtsError("keccak256 operation unsupported "
                       "(hashlib sha3_256 is not Keccak; refusing to guess)")
    else:
        raise OtsError(f"unknown operation tag 0x{tag:02x}")
    if len(out) > MAX_MESSAGE_BYTES:
        raise OtsError("operation result over size cap")
    if not out:
        raise OtsError("operation produced an empty message")
    return out


# In-memory tree: {"msg": bytes, "entries": [entry, ...]} where an entry
# is ("attestation", attestation-dict) or ("op", tag, argument|None, node).
# Entry order is preserved so serialization round-trips a parsed proof.

def _parse_attestation(reader: _Reader, msg: bytes,
                       commitment_hex: str) -> dict:
    tag = reader.take(8)
    payload = reader.varbytes(MAX_ATTESTATION_PAYLOAD)
    att = {"commitment_hex": commitment_hex}
    if tag == _ATTESTATION_PENDING:
        # Payload is itself varbytes(uri) in the reference format.
        inner = _Reader(payload)
        uri_bytes = inner.varbytes(MAX_PENDING_URI)
        if not inner.done():
            raise OtsError("trailing bytes in pending attestation")
        try:
            uri = uri_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise OtsError("pending URI is not ASCII") from exc
        if not _PENDING_URI_RE.match(uri):
            raise OtsError("pending URI outside the reference charset")
        att.update(type="pending", uri=uri)
    elif tag in (_ATTESTATION_BITCOIN, _ATTESTATION_LITECOIN):
        inner = _Reader(payload)
        height = inner.varuint()
        if not inner.done():
            raise OtsError("trailing bytes in block-header attestation")
        if height <= 0:
            raise OtsError("block height must be positive")
        if len(msg) != 32:
            raise OtsError("block-header commitment is not 32 bytes")
        att.update(type="bitcoin" if tag == _ATTESTATION_BITCOIN else "litecoin",
                   height=height)
    else:
        # Kept verbatim, counts for nothing: an attestation this client
        # does not understand is not evidence of anything.
        att.update(type="unknown", tag_hex=tag.hex(),
                   payload_b64=base64.b64encode(payload).decode("ascii"))
    return att


def _parse_node(reader: _Reader, msg: bytes, depth: int, counter) -> dict:
    if depth > MAX_DEPTH:
        raise OtsError("timestamp tree too deep")
    counter[0] += 1
    if counter[0] > MAX_NODES:
        raise OtsError("timestamp tree has too many nodes")
    entries = []
    # Round 210, speed and memory only.  The node and node-count
    # caps never bounded attestations: a fork entry is eleven
    # bytes, so one node inside the 64 KiB proof cap can carry
    # some five thousand of them, and each used to spell the
    # node's message out in hex again -- measured, an 8,192-byte
    # message under 5,100 unknown attestations turned a
    # 64,265-byte proof into 86 MB of identical 16,384-character
    # strings.  The hex is spelled once per node and the one
    # string shared; the attestations, their order and every
    # rejection are the ones the copying form gave (a verdict
    # printed whole still prints the commitment per attestation,
    # because that is what the record says).  Entries are read
    # here rather than in a helper, so a tree at the depth cap
    # costs one stack frame per level, not two: the two-frame
    # form raised RecursionError on an accepted depth-256 proof
    # read from a caller some 500 frames deep.
    commitment_hex = None
    while True:
        tag = reader.byte()
        forked = tag == _TAG_FORK
        if forked:
            tag = reader.byte()
        if tag == _TAG_ATTESTATION:
            if commitment_hex is None:
                commitment_hex = msg.hex()
            entry = ("attestation", _parse_attestation(
                reader, msg, commitment_hex))
        elif tag == _TAG_FORK:
            raise OtsError("fork tag where an entry was expected")
        else:
            argument = (reader.varbytes(MAX_OP_ARGUMENT)
                        if tag in _BINARY_OPS else None)
            if tag in _BINARY_OPS and not argument:
                raise OtsError("append/prepend with an empty argument")
            child_msg = _apply_op(tag, argument, msg)
            entry = ("op", tag, argument,
                     _parse_node(reader, child_msg, depth + 1, counter))
        entries.append(entry)
        if not forked:
            return {"msg": msg, "entries": entries}


def _parse_tree(data: bytes, digest: bytes) -> dict:
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise OtsError("empty timestamp")
    if len(data) > MAX_PROOF_BYTES:
        raise OtsError(f"timestamp of {len(data)} bytes over cap {MAX_PROOF_BYTES}")
    reader = _Reader(bytes(data))
    tree = _parse_node(reader, digest, 0, [0])
    if not reader.done():
        raise OtsError("trailing bytes after timestamp")
    return tree


def _serialize_attestation(att: dict) -> bytes:
    if att["type"] == "pending":
        uri = att["uri"].encode("ascii")
        payload = _encode_varuint(len(uri)) + uri
        tag = _ATTESTATION_PENDING
    elif att["type"] in ("bitcoin", "litecoin"):
        payload = _encode_varuint(att["height"])
        tag = (_ATTESTATION_BITCOIN if att["type"] == "bitcoin"
               else _ATTESTATION_LITECOIN)
    else:
        payload = base64.b64decode(att["payload_b64"])
        tag = bytes.fromhex(att["tag_hex"])
    return bytes([_TAG_ATTESTATION]) + tag + _encode_varuint(len(payload)) + payload


def _serialize_node(node: dict) -> bytes:
    parts = []
    for entry in node["entries"]:
        if entry[0] == "attestation":
            parts.append(_serialize_attestation(entry[1]))
        else:
            _, tag, argument, child = entry
            head = bytes([tag])
            if argument is not None:
                head += _encode_varuint(len(argument)) + argument
            parts.append(head + _serialize_node(child))
    if not parts:
        raise OtsError("cannot serialise a node with no entries")
    return b"".join(bytes([_TAG_FORK]) + p for p in parts[:-1]) + parts[-1]


def _leaves(node: dict) -> list:
    out = []
    for entry in node["entries"]:
        if entry[0] == "attestation":
            out.append(dict(entry[1]))
        else:
            out.extend(_leaves(entry[3]))
    return out


def parse_timestamp(data: bytes, digest: bytes) -> dict:
    """Parse and replay one bare calendar timestamp, offline.

    ``data`` is the raw response body of POST /digest or GET
    /timestamp/<commitment> (not a detached .ots file, which this module
    deliberately does not read or write yet). Every operation is applied
    starting from ``digest``, so each attestation's ``commitment_hex`` is
    computed, never copied from a label in the bytes. Malformed,
    truncated, oversized or trailing-byte input raises OtsError.
    """
    digest = _check_digest(digest)
    tree = _parse_tree(data, digest)
    return {"digest_hex": digest.hex(), "attestations": _leaves(tree)}


# --------------------------------------------------------------------------
# Transport (the only network code; injectable for offline tests)
# --------------------------------------------------------------------------

class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Redirects stay on the host the caller named, over HTTPS.

    The default opener follows a redirect anywhere, so the
    allowed-host check in upgrade() was one 302 away from a
    request to an internal or attacker address (adversarial code
    audit, 2026-12-17).  A calendar that moves must be named at
    its new address by the caller, like a custom calendar.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        if new.scheme != "https" or new.hostname != old.hostname:
            raise OtsError(
                f"calendar redirect to {new.scheme}://{new.hostname} "
                "refused: redirects stay on the named host")
        return super().redirect_request(
            req, fp, code, msg, headers, newurl)


def _urllib_transport(method: str, url: str, body, timeout: float):
    request = urllib.request.Request(
        url, data=body, method=method,
        headers={"Accept": ACCEPT, "User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(_SameHostRedirects)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read(MAX_PROOF_BYTES + 1)
    except urllib.error.HTTPError as exc:  # 404 = not ready yet, etc.
        return exc.code, exc.read(1024)


def _fetch_proof(transport, method, url, body, timeout, digest):
    """One calendar request; returns (http_status, raw_bytes, tree).

    Raises OtsError/OSError on any failure; callers record it per
    calendar and carry on with the others.
    """
    code, data = transport(method, url, body, timeout)
    if code != 200:
        raise OtsError(f"HTTP {code} from {url}")
    if len(data) > MAX_PROOF_BYTES:
        raise OtsError(f"response from {url} over {MAX_PROOF_BYTES} bytes")
    return code, bytes(data), _parse_tree(bytes(data), digest)


# --------------------------------------------------------------------------
# Submit / upgrade / status
# --------------------------------------------------------------------------

def submit(digest: bytes, calendars=DEFAULT_CALENDARS, *,
           min_independent: int = 2, timeout: float = DEFAULT_TIMEOUT,
           transport=None) -> dict:
    """Explicitly submit a 32-byte digest to public calendars (network).

    Sends only the raw 32 bytes, to each calendar in turn; a calendar
    that times out, errors or answers garbage is recorded under
    ``failures`` and never aborts the rest. Raises
    InsufficientCalendarsError (partial receipt attached) unless at
    least ``min_independent`` distinct operator groups returned a
    parseable proof -- the IMPLEMENTATION.md section 4.1 rule, enforced
    rather than advised. The result is a pending submission receipt: a
    promise and an omission-detection record, not an anchor.
    """
    digest = _check_digest(digest)
    if min_independent < 1:
        raise OtsError("min_independent must be at least 1")
    calendars = [_check_calendar_url(c) for c in calendars]
    if len(set(calendars)) != len(calendars):
        raise OtsError("duplicate calendar in list")
    transport = transport or _urllib_transport

    receipt = {"format": RECEIPT_FORMAT, "digest_hex": digest.hex(),
               "submitted_at": _now_iso(), "calendars": [], "failures": []}
    for calendar in calendars:
        try:
            code, raw, tree = _fetch_proof(
                transport, "POST", calendar + "/digest", digest, timeout, digest)
            if not _leaves(tree):
                raise OtsError("calendar proof carries no attestation")
        except Exception as exc:  # one calendar must not sink the others
            receipt["failures"].append(
                {"calendar": calendar, "error": f"{type(exc).__name__}: {exc}"})
            continue
        receipt["calendars"].append({
            "calendar": calendar,
            "operator_group": _operator_group(calendar),
            "submitted_at": _now_iso(),
            "http_status": code,
            "proof_b64": base64.b64encode(raw).decode("ascii"),
            # Corruption checksum only. The calendar signed nothing, so
            # this detects accidental damage, never a deliberate rewrite
            # by whoever holds the receipt.
            "proof_sha256": hashlib.sha256(raw).hexdigest(),
        })

    groups = {c["operator_group"] for c in receipt["calendars"]}
    if len(groups) < min_independent:
        raise InsufficientCalendarsError(
            f"only {len(groups)} independent calendar group(s) answered, "
            f"{min_independent} required; failures: "
            + "; ".join(f["error"] for f in receipt["failures"]),
            receipt)
    return receipt


def _receipt_digest(receipt, expected_digest=None) -> bytes:
    if not isinstance(receipt, dict) or receipt.get("format") != RECEIPT_FORMAT:
        raise OtsError("not a cronohash-ots-receipt/1 dict")
    try:
        digest = bytes.fromhex(receipt["digest_hex"])
    except (KeyError, TypeError, ValueError) as exc:
        raise OtsError("receipt digest_hex is not hex") from exc
    digest = _check_digest(digest, "receipt digest")
    if expected_digest is not None:
        expected = _check_digest(expected_digest, "expected_digest")
        if not hmac.compare_digest(digest, expected):
            raise OtsError("receipt is for a different digest than expected")
    return digest


def _entry_proof(entry) -> bytes:
    encoded = entry.get("proof_b64") if isinstance(entry, dict) \
        else None
    # Round 208: the 64 KiB proof cap was read in _parse_tree,
    # after the base64 had been decoded whole and hashed, so a
    # receipt could make the verifier allocate and hash however
    # many megabytes it carried before the cap spoke.  Base64
    # of MAX_PROOF_BYTES is at most 4 * ceil(MAX_PROOF_BYTES / 3)
    # characters (87,384 for 65,536 bytes: 21,846 groups, and
    # one group more decodes to at least 65,539 bytes even with
    # full padding), so anything longer cannot be a proof inside
    # the cap and rejects before decoding.  Same cap, same
    # verdicts; only the reason for an over-long string that was
    # also malformed base64 or checksum-mismatched now names the
    # length first.  A non-string still falls through to the
    # decoder's refusal below.
    if (isinstance(encoded, (str, bytes))
            and len(encoded) > 4 * ((MAX_PROOF_BYTES + 2) // 3)):
        raise OtsError(
            f"proof_b64 of {len(encoded)} characters cannot be a "
            f"proof within the {MAX_PROOF_BYTES}-byte cap")
    try:
        raw = base64.b64decode(entry["proof_b64"], validate=True)
    except Exception as exc:
        raise OtsError("proof_b64 is not valid base64") from exc
    recorded = entry.get("proof_sha256")
    if recorded is not None and not hmac.compare_digest(
            hashlib.sha256(raw).hexdigest(), str(recorded)):
        raise OtsError("proof bytes do not match their recorded checksum "
                       "(corrupted or rewritten receipt)")
    return raw


def upgrade(receipt: dict, *, calendars=DEFAULT_CALENDARS,
            timeout: float = DEFAULT_TIMEOUT, transport=None) -> dict:
    """One explicit upgrade round over a receipt's pending proofs (network).

    For each pending attestation, GET ``<pending uri>/timestamp/<hex
    commitment>`` -- the commitment at that leaf, not the original
    digest -- and splice the returned continuation in place of the
    promise. A 404 (batch not mined yet) or any per-calendar error keeps
    the pending proof untouched and is recorded under that entry's
    ``upgrade_errors``; call again later. New pending leaves inside a
    continuation are left for the next call. The same request -- one
    pending URI at one commitment, however many forked copies of the
    promise the proof carries -- is made once per call (round 210:
    a 40 KB proof of 1,000 identical pending forks made 1,000
    identical requests, each allowed the full timeout). Distinct
    URIs or commitments are still one request each, and a receipt
    can carry thousands of those inside the proof cap; no cap on
    that count is invented here, because where acceptance ends is
    the author's decision, not an optimisation's.

    Pending URIs come out of proof bytes, so they are fetched only if
    their host is one of ``calendars`` -- the caller's list, never a
    host the receipt itself names -- over plain HTTPS. A receipt
    rewritten to point elsewhere gets a recorded refusal, not a
    request.
    """
    digest = _receipt_digest(receipt)
    transport = transport or _urllib_transport
    # Only the calendars the CALLER named (adversarial code
    # audit, 2026-12-17).  The receipt's own calendar entries
    # used to add their hosts here, so a rewritten receipt that
    # relabelled an entry to an attacker host AND pointed its
    # pending URI there authorised itself: upgrade fetched the
    # attacker address, reproduced with an injected transport.
    # A receipt is presenter text; it cannot extend the list of
    # hosts this machine will talk to.  A custom calendar must
    # be named again by the caller to be upgraded.
    allowed_hosts = {urllib.parse.urlsplit(_check_calendar_url(c)).hostname
                     for c in calendars}

    # Round 210: (uri, commitment) -> continuation bytes, or the
    # recorded error string.  One call asks a calendar each
    # question once; a continuation is re-parsed per splice, so
    # two splices never share a tree a later walk could rewrite
    # under both, and a failure is recorded per promise exactly
    # as the repeated requests recorded it.
    fetched: dict = {}
    upgraded = dict(receipt)
    upgraded["calendars"] = []
    for entry in receipt.get("calendars", []):
        entry = dict(entry)
        errors = []
        try:
            tree = _parse_tree(_entry_proof(entry), digest)
        except OtsError as exc:
            entry["upgrade_errors"] = [f"unparseable proof, left untouched: {exc}"]
            upgraded["calendars"].append(entry)
            continue

        def walk(node):
            new_entries = []
            for item in node["entries"]:
                if item[0] == "op":
                    walk(item[3])
                    new_entries.append(item)
                    continue
                att = item[1]
                if att["type"] != "pending":
                    new_entries.append(item)
                    continue
                try:
                    uri = _check_calendar_url(att["uri"])
                    if urllib.parse.urlsplit(uri).hostname not in allowed_hosts:
                        raise OtsError(f"pending URI host not allowed: {uri}")
                    question = (uri, node["msg"])
                    if question not in fetched:
                        try:
                            _, raw, _tree = _fetch_proof(
                                transport, "GET",
                                f"{uri}/timestamp/{node['msg'].hex()}",
                                None, timeout, node["msg"])
                        except Exception as exc:
                            fetched[question] = \
                                f"{type(exc).__name__}: {exc}"
                        else:
                            fetched[question] = raw
                    answer = fetched[question]
                    if isinstance(answer, str):
                        errors.append(answer)
                        new_entries.append(item)
                        continue
                    continuation = _parse_tree(answer, node["msg"])
                except Exception as exc:
                    errors.append(f"{type(exc).__name__}: {exc}")
                    new_entries.append(item)  # promise kept, retry later
                    continue
                new_entries.extend(continuation["entries"])
            node["entries"] = new_entries

        walk(tree)
        raw = _serialize_node(tree)
        entry["proof_b64"] = base64.b64encode(raw).decode("ascii")
        entry["proof_sha256"] = hashlib.sha256(raw).hexdigest()
        entry["upgraded_at"] = _now_iso()
        entry["upgrade_errors"] = errors
        upgraded["calendars"].append(entry)
    return upgraded


def status(receipt: dict, expected_digest: bytes = None) -> dict:
    """Offline verdict, recomputed from proof bytes every time.

    Stored fields are never trusted: each proof is re-parsed and replayed
    from the digest, so a receipt edited to *claim* more than its bytes
    carry gains nothing. Pass ``expected_digest`` (the root the caller
    meant to anchor) and a receipt for any other digest is refused
    outright -- a proof parses just as happily from the wrong digest, it
    simply commits to different bytes.

    Overall ``state`` is one of ``bitcoin_attested_unverified`` (a path
    ends in a Bitcoin height; anchored only once the production verifier
    matches the commitment to its own checked header), ``pending``
    (promises only), ``no_known_attestation`` or ``invalid``. There is
    deliberately no ``anchored`` state in this module.
    """
    digest = _receipt_digest(receipt, expected_digest)
    per_calendar, states = [], []
    for entry in receipt.get("calendars", []):
        record = {"calendar": entry.get("calendar")}
        try:
            leaves = _leaves(_parse_tree(_entry_proof(entry), digest))
        except Exception as exc:
            record.update(state="invalid", error=f"{type(exc).__name__}: {exc}",
                          attestations=[])
        else:
            kinds = {a["type"] for a in leaves}
            record["state"] = (
                "bitcoin_attested_unverified" if "bitcoin" in kinds else
                "litecoin_attested_unverified" if "litecoin" in kinds else
                "pending" if "pending" in kinds else "no_known_attestation")
            record["attestations"] = leaves
        states.append(record["state"])
        per_calendar.append(record)

    overall = (
        "bitcoin_attested_unverified"
        if "bitcoin_attested_unverified" in states else
        "litecoin_attested_unverified"
        if "litecoin_attested_unverified" in states else
        "pending" if "pending" in states else
        "no_known_attestation" if "no_known_attestation" in states else
        "invalid")
    return {
        "digest_hex": digest.hex(),
        "state": overall,
        "anchored": False,  # only the production verifier may say otherwise
        # Known operator groups only (adversarial code audit,
        # 2026-12-17): the calendar field is a label in a
        # presenter-held file, and counting every distinct label
        # let one proof copied under ten invented hosts report
        # ten independent groups.  Even a known label is only a
        # label -- nothing offline proves that operator answered
        # -- so this counts recognised names, never corroboration.
        "independent_groups_answered": len({
            _OPERATOR_GROUPS[host] for c in per_calendar
            if c["state"] != "invalid"
            and isinstance(c["calendar"], str)
            for host in [urllib.parse.urlsplit(c["calendar"]).hostname]
            if host in _OPERATOR_GROUPS}),
        "calendars": per_calendar,
        "note": ("pending = calendar promise, not proof; "
                 "bitcoin_attested_unverified = replayed path ends at a "
                 "height whose header this client has not checked"),
    }


def bitcoin_commitments(receipt: dict, expected_digest: bytes = None) -> list:
    """What the production verifier must check, per Bitcoin attestation.

    ``merkle_root_header_bytes_hex`` is the commitment in the byte order
    it occupies in a raw 80-byte header (bytes 36:68). Note the local
    convention trap: ``merkle_demo.parse_block_header`` returns
    ``merkle_root`` reversed (display order), which is
    ``merkle_root_display_hex`` here. Compare like with like, against a
    header obtained and proof-of-work-checked by the verifier itself --
    never against a header supplied with the bundle.
    """
    out = []
    for calendar in status(receipt, expected_digest)["calendars"]:
        for att in calendar["attestations"]:
            if att["type"] == "bitcoin":
                raw = bytes.fromhex(att["commitment_hex"])
                out.append({
                    "calendar": calendar["calendar"],
                    "height": att["height"],
                    "merkle_root_header_bytes_hex": raw.hex(),
                    "merkle_root_display_hex": raw[::-1].hex(),
                })
    return out


def merkle_root_matches_header(commitment_hex: str, header_bytes: bytes) -> bool:
    """True iff the commitment equals bytes 36:68 of an 80-byte header.

    A byte comparison and nothing more: no proof of work, no difficulty,
    no checkpoint, no time. It exists so the integration compares the
    right 32 bytes in the right order; the verdict belongs to
    ``production_verifier.py``.
    """
    if not isinstance(header_bytes, (bytes, bytearray)) or len(header_bytes) != 80:
        raise OtsError("a Bitcoin block header is exactly 80 bytes")
    try:
        commitment = bytes.fromhex(commitment_hex)
    except (TypeError, ValueError) as exc:
        raise OtsError("commitment_hex is not hex") from exc
    if len(commitment) != 32:
        raise OtsError("commitment must be 32 bytes")
    return hmac.compare_digest(commitment, bytes(header_bytes[36:68]))
