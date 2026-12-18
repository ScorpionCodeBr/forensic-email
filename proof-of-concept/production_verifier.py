#!/usr/bin/env python3
"""Strict CronoHash verifier: §8 bundles /1, /2, /3 and Lite, signed FE4 mail.

Marco-primeiro, production-verifier milestone. Until this round every
production setting was an opt-in flag on ``verify_issued_bundle``
(``require_real_anchor_tx``, ``pow_max_target``, ``checkpoint``,
``expected_chain``, ``require_difficulty_schedule``) and each caller
assembled its own subset -- the Signet lab, for one, verified without
a PoW ceiling or the difficulty schedule. That is the composition
trap of round 29 one layer up: a verdict that depends on the caller
remembering every flag reads as a production pass even when half the
checks never ran, because the result merely reports them unchecked.

This module is the one production entry point. It refuses to run --
a verifier-configuration error, never a bundle verdict -- unless the
verifier's own trust roots are pinned out of band:

- the author public key (never read from the bundle: a bundle-carried
  key proves nothing about whose key it is, round 29);
- a checkpoint (height, block hash) from the verifier's own source
  (its node's tip, a hardcoded checkpoint, an independently fetched
  header -- never from the bundle, round 24);
- the expected chain name, with that chain's PoW limit taken from
  this profile, not from the bundle or the headers.

Headers arrive as the verifier's own SPV header file: a JSON list of
``{"height": int, "header_hex": "<80 bytes>"}`` exported from the
verifier's node or header source. Only height + raw bytes are
accepted; every other field is re-parsed from the bytes, so a header
file cannot state a hash, time or Merkle root the worked bytes do
not carry (round 34). How the verifier obtains that file from its
own node is transport, deliberately outside this module: it never
fetches headers itself and never accepts headers from the presenter
as part of the bundle.

The bundle is strict ``cronohash-bundle/1`` JSON. Unknown top-level
keys reject, and trust-root keys (author key, checkpoint, chain
configuration, verifier flags) reject by name: silently ignoring
them would leave a second, presenter-supplied trust root in the
artifact for a downstream reader to pick up. The JSON text itself
is parsed strictly (round 139): a duplicate object key at any
nesting level rejects, because RFC 8259 section 4 makes duplicate
names unpredictable -- this parser kept the last ``body`` while a
first-occurrence reader of the same exhibit saw a different,
unverified body under an ``ok`` verdict -- and the non-JSON
constants ``NaN``/``Infinity`` reject. The verifier's own headers
file is parsed the same way, as a configuration error.

After ``verify_issued_bundle`` returns, every production check flag
must actually be set; an ``ok`` with any flag unset is downgraded to
a rejection. The profile is therefore enforced twice: by
construction and by assertion on the result.

Chain profiles baked in here are only those whose PoW limit this
repo already carries from a cited source: ``bitcoin`` (mainnet limit
bits 0x1d00ffff, merkle_demo.BITCOIN_POW_LIMIT_BITS) and ``regtest``
(0x207fffff, the regtest limit regtest_lab also carries). Any other chain (e.g.
``signet``) is accepted only when the operator supplies its PoW
limit bits explicitly -- no unverified constant is baked in, and
the bundle cannot supply it.

What this does not prove: that the pinned key belongs to a person,
that the checkpoint source itself was honest, or that the chain is
the most-work chain beyond continuity with the checkpoint and the
worked, schedule-conforming headers spanning it. A legacy message
issued outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

Since v1.2.0 this entry point also consumes the other artifact:
``verify-signed`` checks a CLI-signed FE4 e-mail (``cronohash.py``)
end to end -- FE4 digest recomputed from the message, signature,
unsigned summary, pinned key when supplied -- and its
OpenTimestamps sidecar, a Bitcoin attestation included, against
the verifier's own headers with this module's trust roots and
merkle_demo's chain, proof-of-work, schedule and checkpoint code.
The implementation is ``signed_bundle_verifier.py``, beside this
module rather than inside it because the CLI imports this module's
strict JSON parser and a cycle, or a copied bundle loader, would
be worse; its docstring carries the coverage rules and the limits
(one-sided, no freshness, not the section-8 window, pending never
proof, possession never identity).

External-audit fix (2026-12-17): the section-8 issuance bundle
above carried FE3 only, so the strict two-sided window still
exhibited attachment names, types, dispositions and MIME-tree
shape it did not bind.  ``cronohash-bundle/2`` closes that without
moving anything already signed: it carries the raw presented
message (canonical ``message_hex``), the salt, the author
signature, the Merkle proof, the anchor, the freshness record and
the claimed send time -- and nothing else.  The verifier
recomputes the FE4 digest from the message itself, with B_F read
from the freshness record (freshness is mandatory: /2 is the
two-sided issuance form, and a bundle without B_F is not a /2),
checks the signature under the verifier-pinned key, derives the
signature-bound leaf, and runs the same ``verify_issued_message``
composition as /1 -- window [F, A], header chain, proof of work,
difficulty schedule, checkpoint, real anchor transaction -- under
the same production profile, asserted flag by flag.  An honest /1
bundle verifies as before -- same digest, same window, same
meaning -- and its verdict now also says, in fields, that it is
FE3 and that attachment metadata is not bound.  One /1 reading
did close in v1.3.0: nested freshness/anchor/inclusion fields
are exact (unknown fields and nested trust roots reject, where
the composition used to ignore them), nested hex must be
canonical (the composition's ``bytes.fromhex`` also took
uppercase and embedded spaces), and the legacy
``anchor.confirmations`` -- a time-varying snapshot the honest
producer writes as its default 1, never a count read from the
verifier's headers -- is shape-checked only and reported in the
verdict as stated-but-unchecked, beside the number of the
verifier's own headers at and after the anchor.  A /1 exhibit
carrying nested junk, a nested trust root or a second hex
encoding that passed before v1.3.0 no longer passes; no honest
bundle the lab ever emitted carries any of those (checked
against the lab bundle: exact nested keys, canonical hex).  /2 carries no
delivery receipt: the receipt composition (pinning, anchored
claimed time, promptness caps) then lived inside
``merkle_demo.verify_issued_bundle``, coupled to the FE3 bundle,
and copying it here would have been two receipt verifiers waiting
to drift, so /2 is standard mode and says delivery is not proved.

Round 202 closes that slice the other way: the receipt composition
was extracted from the FE3 bundle verifier into
``merkle_demo.verify_receipt_against_issued``, over the digest and
author leaf the caller recomputed, and ``cronohash-bundle/3`` is
/2 plus exactly three fields -- ``receipt``,
``receipt_merkle_proof``, ``receipt_anchor`` -- verified through
that one composition.  A new format, not /2 with an optional
receipt: an optional field would make one format name two modes,
let a stripped receipt keep the stronger name, and reopen the
exact-shape rule every format here is built on; /1, /2 and Lite
keep rejecting a presented receipt as unknown, and nothing already
signed changes meaning, the receipt itself being the unchanged
``FE-RECEIPT-3`` payload of rounds 26-27 (status, signer role,
digest, signature-bound author leaf, recipient, key, claimed time,
all inside the signature; the FE4 tag is inside the digest, so the
attestation cannot be spent on another format's message).  Full
here is narrow, the way Lite is narrow: the receipt must be a
server receipt (ARCHITECTURE.md section 4.2 Level 1, which Full
requires; a client receipt is additional, privacy-sensitive, and
a future additive format, never a substitute), it must claim a
receipt time, and the signed receipt must be anchored on the
issuance chain under the same discipline as the issuance -- the
verifier's own headers, real transaction, linkage, proof of work,
difficulty schedule and checkpoint through the receipt bound --
inside the published delay caps of rounds 31-32 (7 days generic,
24 hours for a server, the smaller governing).  An unanchored or
time-less signed statement remains what the demo composition says
it is; it is not a production Full verdict.  The verifier pins
the server key and the recipient out of band, as it pins the
author key, and may pin the status it will credit; unpinned, the
status is derived from the signed bytes, so a signed non-delivery
verifies as a non-delivery attestation and never as a delivery.
Receipt pins supplied beside a bundle with no receipt reject it,
so a verifier expecting Full cannot be quietly downgraded to
Standard by stripping fields -- while a stripped bundle presented
with no receipt expectation is honestly just Standard, claiming
no delivery, because the issuance leaf commits to no future
receipt and cryptography cannot detect an artifact nobody
presented.  And the ceiling, in every verdict: a receipt is the
signed attestation of whoever held the pinned server key, bounded
in time by its anchor.  It is not delivery observed, not a person
reading, not identity, and a dishonest or compromised server key
holder attests falsely with every check passing.

The same audit found Lite described but nowhere in code.  Lite is
now one narrow thing: the leaf ``SHA-256("FE-LITE-1\\x00" || H)``
over a salted FE3 or FE4 digest H (the FE3/FE4 tag is inside H),
anchored in the same freshness form, verified by
``verify_lite_bundle`` / ``verify-lite`` with no author key at
all.  It proves existence of the committed form inside [F, A]
and nothing else -- no authorship, no signature, no sending, no
delivery; anyone can anchor a Lite leaf, and anyone holding the
salt can test candidate messages at one SHA-256 per candidate.
The raw digest H is not a valid leaf in any mode, a Lite leaf is
never accepted as a signed leaf or the reverse (each verifier
recomputes its own leaf from the message, so a key obtained later
cannot upgrade a Lite anchor), and the mode in every verdict is
derived from the artifacts presented -- a declared
``X-Forensic-Mode`` header is unsigned, uncovered and never read
here.  One-sided Lite (anchor only, no freshness) is deliberately
not a production path: it would need a second copy of the anchor
inclusion, checkpoint and schedule composition that
``verify_issued_message`` already owns.

Usage:
    python3 production_verifier.py verify \
        --bundle bundle.json --headers headers.json \
        --author-key <64 hex> --checkpoint <height>:<64 hex> \
        --chain bitcoin|regtest|signet [--pow-limit-bits 0x...]
    python3 production_verifier.py verify \
        --bundle full.json --headers headers.json \
        --author-key <64 hex> --receipt-key <64 hex> \
        --recipient <address the receipt must name> \
        --checkpoint <height>:<64 hex> --chain bitcoin|regtest
    python3 production_verifier.py verify-lite \
        --bundle lite.json --headers headers.json \
        --checkpoint <height>:<64 hex> \
        --chain bitcoin|regtest|signet [--pow-limit-bits 0x...]
    python3 production_verifier.py verify-signed \
        --message message.eml --bundle message.eml.cronohash.json \
        [--public-key <64 hex>] \
        [--headers headers.json --checkpoint <height>:<64 hex> \
         --chain bitcoin] [--require-checked-anchor]

Exit codes: 0 = verified, 1 = bundle rejected (JSON verdict on
stdout), 2 = verifier-configuration / usage error (no verdict).
"""

import argparse
import hashlib
import heapq
import json
import re
import sys

from mail_canonical import canonicalize_mail
from mail_fe4 import canonicalize_mail_fe4, message_hash_fe4
from merkle_demo import (
    BITCOIN_POW_LIMIT_BITS,
    RECEIPT_STATUSES,
    author_verify_ed25519,
    bind_signature,
    compact_target,
    message_hash,
    parse_block_header,
    verify_issued_bundle,
    verify_issued_message,
    verify_receipt_against_issued,
)
# Regtest PoW limit bits; regtest_lab.REGTEST_BITS carries the same
# value and a test pins the two together against drift. Defined
# here, not imported, so signet_lab can use this profile without an
# import cycle (regtest_lab imports signet_lab).
REGTEST_POW_LIMIT_BITS = 0x207FFFFF

BUNDLE_FORMAT = "cronohash-bundle/1"
BUNDLE_FORMAT_V2 = "cronohash-bundle/2"
BUNDLE_FORMAT_V3 = "cronohash-bundle/3"
LITE_FORMAT = "cronohash-lite/1"

# Resource bounds for the raw-message formats (/2 and Lite), which
# /1 never had because it carries an already-extracted triple.
# 64 MiB is far past any ordinary mail store limit; the bound is
# checked on the hex text before decoding, so a giant exhibit is
# refused before the canonicalizer ever sees it.  64 Merkle steps
# address 2**64 leaves; a longer proof is not a bigger batch, it
# is work the presenter is making the verifier do for nothing.
MAX_MESSAGE_BYTES = 64 * 1024 * 1024
_MAX_PROOF_STEPS = 64

# PoW limit bits per chain, from sources already cited in this repo
# (see module docstring). Chains absent here need the operator to
# supply --pow-limit-bits explicitly.
CHAIN_POW_LIMIT_BITS = {
    "bitcoin": BITCOIN_POW_LIMIT_BITS,
    "regtest": REGTEST_POW_LIMIT_BITS,
}

_BUNDLE_KEYS = {
    "format", "body", "headers", "attachments_hex", "salt_hex",
    "author_signature_hex", "merkle_proof", "anchor", "freshness",
    "claimed_send_time",
}

# /2 is FE4 by definition, so it carries no digest-format field to
# relabel, no mode field to declare (the mode is derived), no
# readable summary (the message itself is present and recomputed)
# and no receipt (see module docstring): a presented "receipt",
# "mode" or "digest_format" key is an unknown field and rejects.
_BUNDLE_V2_KEYS = {
    "format", "message_hex", "salt_hex", "author_signature_hex",
    "merkle_proof", "anchor", "freshness", "claimed_send_time",
}

# /3 is /2 plus the receipt, whole: the signed FE-RECEIPT-3
# object, its Merkle proof and its anchor record, all three
# mandatory.  No mode field, no digest-format field, no optional
# receipt -- a /3 missing any of the three is malformed, not
# Standard under a stronger name, and a /2 carrying any of them
# is unknown-field malformed, not Full nobody checked.
_BUNDLE_V3_KEYS = _BUNDLE_V2_KEYS | {
    "receipt", "receipt_merkle_proof", "receipt_anchor",
}

# The FE-RECEIPT-3 object, exactly as merkle_demo signs it.  Its
# "recipient_public_key" is inside the signed payload and is only
# compared against the verifier-pinned key, which is why the
# nested trust-root rule does not reject it here: a receipt
# carrying its own key proves nothing until the pin matches, and
# the composition checks that before anything is credited.
_RECEIPT_KEYS = {
    "type", "version", "status", "signer_role", "message_hash",
    "author_leaf", "recipient", "recipient_public_key",
    "claimed_received_at", "signature",
}

# Lite names its digest format because H may be FE3 or FE4; the
# name cannot downgrade anything, since the verifier recomputes
# the named digest and the FE3/FE4 tag is inside H, so relabeling
# an FE4 commitment "FE3" recomputes a different leaf and rejects.
# No signature field exists: a signature added later is an unknown
# field, never an upgrade.
_LITE_KEYS = {
    "format", "digest_format", "message_hex", "salt_hex",
    "merkle_proof", "anchor", "freshness", "claimed_send_time",
}

# Keys a presenter must never supply: each names a trust root or a
# verifier setting. Rejected by name so the reason says which.
_TRUST_ROOT_KEYS = {
    "author_public_key", "author_public_key_hex", "checkpoint",
    "expected_chain", "chain_config", "pow_max_target",
    "pow_limit_bits", "require_real_anchor_tx",
    "require_difficulty_schedule", "k_a", "published_g_max",
    "headers_chain", "chain_headers",
    "recipient_public_key", "recipient_public_key_hex",
    "expected_recipient", "expected_signer_role",
    "expected_receipt_status", "receipt_public_key",
    "receipt_public_key_hex", "receipt_key",
    "max_receipt_anchor_delay_seconds",
    "max_server_receipt_anchor_delay_seconds",
}

# Result flags that must all be set for a production pass.
_REQUIRED_FLAGS = (
    "author_signature_checked",
    "freshness_checked_against_chain",
    "anchor_checked_against_chain",
    "anchor_real_tx_checked",
    "header_chain_checked",
    "header_pow_checked",
    "difficulty_schedule_checked",
    "checkpoint_checked",
    "chain_name_checked",
)

# Lite has no author and no signature, so its production pass is
# the same list minus exactly that one flag -- every chain check
# still runs, or the verdict is not a production verdict.
_REQUIRED_LITE_FLAGS = tuple(
    flag for flag in _REQUIRED_FLAGS
    if flag != "author_signature_checked")

# Full is every signed check plus the receipt whole: attestation
# verified under the pin, signed receipt anchored in a real
# transaction, checkpoint tied through the receipt bound, claimed
# time bounded and inside the published cap.  An ok with any of
# these unset is downgraded to a rejection, like every profile
# here -- a Full verdict is never an issuance verdict with a
# receipt nobody finished checking.
_REQUIRED_FULL_FLAGS = _REQUIRED_FLAGS + (
    "receipt_checked",
    "receipt_anchor_checked",
    "receipt_anchor_real_tx_checked",
    "receipt_checkpoint_checked",
    "receipt_claimed_time_checked",
    "receipt_anchor_delay_cap_checked",
)


class VerifierConfigError(ValueError):
    """The verifier's own configuration is incomplete or invalid.

    Distinct from a bundle rejection: no verdict exists, because
    running without a pinned trust root would manufacture one.
    """


# Round 208, speed only: the lone-surrogate scan below used to
# ask ord() about every character of every string in Python --
# most of the cost of parsing a presenter's bundle with a
# multi-megabyte string (5 MB: 0.33 s of which the scan was the
# larger part, 0.09 s now), paid before any field was judged.  The
# same range as a compiled class is searched in C; the set of
# strings it finds is identical, U+D800 to U+DFFF either way.
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def parse_strict_json(text):
    """JSON text -> value, rejecting duplicate keys and non-JSON
    constants (round 139).

    ``json.loads`` keeps the last of duplicate object keys, so a
    bundle file carrying two ``body`` fields verified against the
    second while a first-occurrence reader -- a human reading the
    exhibit, a tool that keeps the first -- saw tampered content
    under the ``ok`` verdict. RFC 8259 section 4: names within an
    object SHOULD be unique and duplicate handling is
    unpredictable, which is exactly the two-readings ambiguity the
    strict bundle exists to remove. Keys are compared after JSON
    string decoding, so ``"bod\\u0079"`` duplicates ``"body"``.
    ``NaN``/``Infinity`` are not JSON (RFC 8259 grammar) and
    reject instead of entering numeric fields as floats no other
    parser produces. Raises ValueError.

    Adversarial code audit (2026-12-17): four more presenter
    spellings crashed or split the verifier, each reproduced
    first.  Nesting past the parser's recursion raised
    RecursionError, which no caller catches, so a hostile bundle
    got a traceback instead of a verdict.  ``1e999`` is valid JSON
    grammar that Python reads as ``inf``, a float the NaN/Infinity
    rule meant to keep out.  An integer of 4300 digits parses, and
    a negative freshness height of that size crashed the verifier
    when a rejection reason formatted ``height - 10`` past
    Python's integer-string limit; no field in any format here
    (heights, times, sizes, counts) needs more than a signed
    64-bit integer, so wider integers reject at the door.  A lone
    surrogate escape (``"\\ud800"``) is not Unicode text: printing
    it crashes a UTF-8 terminal and re-emitting it gives other
    JSON readers a replacement character or an error, two
    readings of one exhibit again.
    """
    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                # Bounded echo (round 208): the key is presenter
                # text and may be megabytes long; a verdict must
                # not re-emit it whole.  Ordinary keys print as
                # before.
                raise ValueError(
                    f"duplicate JSON object key {key[:60]!r}"
                    + ("..." if len(key) > 60 else ""))
            obj[key] = value
        return obj

    def no_constants(name):
        raise ValueError(f"non-JSON constant {name!r}")

    def bounded_int(digits):
        value = int(digits) if len(digits) <= 20 else None
        if value is None or not -(2 ** 63) <= value < 2 ** 63:
            raise ValueError(
                "JSON integer outside the signed 64-bit range "
                "every field in these formats fits in")
        return value

    def finite_float(digits):
        value = float(digits)
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(
                "JSON number overflows to a non-finite float")
        return value

    try:
        value = json.loads(text, object_pairs_hook=no_duplicates,
                           parse_constant=no_constants,
                           parse_int=bounded_int,
                           parse_float=finite_float)
    except RecursionError:
        raise ValueError("JSON nesting is too deep") from None
    # Iterative, so the scan itself cannot be the recursion crash.
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if _LONE_SURROGATE.search(item):
                raise ValueError(
                    "JSON string carries a lone surrogate, which "
                    "is not Unicode text")
        elif isinstance(item, dict):
            pending.extend(item)
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return value


def _canonical_hex_bytes(value, nbytes=None):
    """Strict hex decode: lowercase, even length, exact size if given."""
    if not isinstance(value, str) or not value or len(value) % 2:
        return None
    # Round 210: an exact-size field is exactly twice that many
    # characters in canonical form, so the size is read before
    # the text is lowercased, decoded and re-spelled -- a
    # 20,000,000-character salt was three whole copies of itself
    # on its way to not being 32 bytes.  Same language: anything
    # of another length was refused below, spaces included,
    # because the re-spelling never matched it.
    if nbytes is not None and len(value) != 2 * nbytes:
        return None
    if value != value.lower():
        return None
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return None
    if raw.hex() != value:
        return None
    if nbytes is not None and len(raw) != nbytes:
        return None
    return raw


def parse_headers_file(data) -> list[dict]:
    """Parse the verifier's own SPV header file into header dicts.

    Accepts only a JSON list of {"height", "header_hex"} objects.
    Raises VerifierConfigError on anything else: this file is the
    verifier's own input, so a malformed one is its operator's
    error, not a bundle verdict.
    """
    if not isinstance(data, list) or not data:
        raise VerifierConfigError(
            "headers file must be a non-empty JSON list of "
            '{"height", "header_hex"} objects')
    headers = []
    for entry in data:
        if not isinstance(entry, dict) \
                or set(entry) != {"height", "header_hex"}:
            raise VerifierConfigError(
                'each header entry must carry exactly "height" and '
                '"header_hex"; stated fields are never trusted')
        height = entry["height"]
        if not isinstance(height, int) or isinstance(height, bool) \
                or height < 0:
            raise VerifierConfigError(
                f"header height {height!r} is not a non-negative integer")
        raw = _canonical_hex_bytes(entry["header_hex"], 80)
        if raw is None:
            raise VerifierConfigError(
                f"header at height {height} is not canonical "
                "80-byte hex")
        parsed = parse_block_header(raw)
        headers.append({
            "height": height,
            "hash": parsed["hash"],
            "prev_hash": parsed["prev_hash"],
            "merkle_root": parsed["merkle_root"],
            "time": parsed["time"],
            "header_bytes": raw,
        })
    return headers


def lite_leaf(digest: bytes) -> bytes:
    """The Lite leaf payload: SHA-256(b"FE-LITE-1\\x00" || H).

    H is a salted 32-byte FE3 or FE4 digest; which one is already
    inside H, because both formulas start with their own tag, so
    the Lite tag does not repeat it.  The tag is what keeps the
    modes apart: the signed payload is SHA-256(H || signature)
    over 96 bytes and the receipt payload is tagged
    b"FE-RECEIPT-LEAF-3\\x00" (merkle_demo.bind_signature /
    receipt_hash), so no Lite leaf is a signed or receipt leaf
    short of a SHA-256 collision, and the raw digest H itself is
    a leaf in no mode -- anchoring H directly would let a key
    obtained later sign it and claim the anchor, which is exactly
    what the signature-bound leaf exists to stop and what Lite
    must not reopen.  What a Lite anchor proves is existence of
    the committed form, by whoever anchored it; it is not
    authorship, and the salt holder can test candidate messages
    at one SHA-256 per candidate.
    """
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError("Lite digest must be 32 bytes")
    return hashlib.sha256(b"FE-LITE-1\x00" + digest).digest()


def _shape_reason(bundle, allowed_keys):
    """Strict top-level shape; a rejection reason, or None."""
    if not isinstance(bundle, dict):
        return "bundle is not a JSON object"
    trust = sorted(set(bundle) & _TRUST_ROOT_KEYS)
    if trust:
        return (
            "bundle supplies verifier trust root(s) "
            + ", ".join(trust)
            + "; author key, checkpoint and chain configuration are "
              "pinned by the verifier out of band, never by the "
              "presenter")
    unknown = set(bundle) - allowed_keys
    if unknown:
        # repr, not raw: a field name is presenter text, and a
        # newline or terminal escape in it must not speak in the
        # verdict's voice for a caller that prints the reason.
        # Bounded echo (round 210, the round-208 bundle rule at
        # this door too): 500,000 junk keys made a 5.4 MB reason,
        # sorted whole.  The first eight names in the same order,
        # each cut at sixty characters, and the count of the
        # rest; an ordinary handful prints as it always did.
        shown = heapq.nsmallest(8, unknown)
        return ("bundle carries unknown field(s): "
                + ", ".join(repr(name[:60])
                            + ("..." if len(name) > 60 else "")
                            for name in shown)
                + (f", and {len(unknown) - len(shown)} more"
                   if len(unknown) > len(shown) else ""))
    missing = sorted(allowed_keys - set(bundle))
    if missing:
        return "bundle is missing field(s): " + ", ".join(missing)
    return None


def _decode_proof(value, max_steps=None, label="merkle_proof"):
    """(proof, None) or (None, reason) for a strict Merkle proof."""
    if not isinstance(value, list):
        return None, f"{label} is not a list"
    if max_steps is not None and len(value) > max_steps:
        return None, (f"{label} carries {len(value)} steps; "
                      f"{max_steps} address every batch there could be")
    proof = []
    for step in value:
        if not isinstance(step, dict) \
                or set(step) != {"sibling", "is_left"} \
                or not isinstance(step["is_left"], bool):
            return None, f"a {label} step is malformed"
        sibling = _canonical_hex_bytes(step["sibling"], 32)
        if sibling is None:
            return None, f"a {label} sibling is not canonical hex"
        proof.append({"sibling": sibling, "is_left": step["is_left"]})
    return proof, None


def _decode_message_hex(value):
    """(raw message bytes, None) or (None, reason).

    Canonical lowercase hex only, non-empty, and at most
    MAX_MESSAGE_BYTES -- measured on the hex text first, so the
    giant exhibit is refused before it is decoded, let alone
    canonicalized.
    """
    if not isinstance(value, str) or not value:
        return None, "message_hex is empty or not a string"
    if len(value) > 2 * MAX_MESSAGE_BYTES:
        return None, (f"message_hex exceeds the {MAX_MESSAGE_BYTES} "
                      "byte verifier bound")
    raw = _canonical_hex_bytes(value)
    if raw is None:
        return None, "message_hex is not canonical lowercase hex"
    return raw, None


def _freshness_block_hash(freshness):
    """B_F from a freshness record, or None.  The record itself is
    checked against the verifier's chain by verify_issued_message;
    this only reads the hash the digest must commit to, canonical
    hex or nothing."""
    if not isinstance(freshness, dict):
        return None
    return _canonical_hex_bytes(freshness.get("block_hash"), 32)


# Verdict language, in fields rather than in a document the reader
# may never open.  "proved" is filled only on a pass; "not_proved"
# rides every verdict, because a rejection read beside an old ok
# must not silently widen what the ok said.
_SIGNED_NOT_PROVED = [
    "which person held the pinned key: possession is not identity, "
    "and a copied or stolen key signs just as well",
    "that the message was sent or delivered, or that the From "
    "header tells the truth: this bundle carries no delivery "
    "receipt",
    "an exact instant: the signed form is bounded by the window "
    "[F, A], and the claimed send time is a claim inside it",
    "anything outside the covered set: uncovered headers such as "
    "Reply-To and any declared X-Forensic-Mode, transport "
    "dressing, and how a reader renders the message",
]

_FULL_NOT_PROVED = [
    "which person held the pinned author key, or the pinned "
    "server key: possession is not identity, and a copied or "
    "stolen key signs just as well",
    "that delivery in fact happened: the receipt is the signed "
    "attestation of whoever held the pinned server key, and a "
    "dishonest or compromised key holder attests falsely with "
    "every cryptographic check passing",
    "that any person read, opened or understood the message, or "
    "was present: a server receipt says nothing about a person",
    "that the receipt signer is independent of the sender's "
    "operator: one operator can hold both keys, and only the "
    "verifier's own knowledge of whose keys it pinned can judge "
    "that",
    "an exact instant, for sending or for receipt: the signed "
    "form is bounded by the window [F, A], the claimed receipt "
    "time is a claim the receipt anchor bounds and the published "
    "delay cap limits, and the measured delay in this verdict is "
    "the backdating room the claim kept",
    "that the From header tells the truth, or that the pinned "
    "recipient is the address the message names: the recipient "
    "is the verifier's pin, checked against the signed receipt, "
    "not derived from the covered headers",
    "anything outside the covered set: uncovered headers such as "
    "Reply-To and any declared X-Forensic-Mode, transport "
    "dressing, and how a reader renders the message",
]

_LITE_NOT_PROVED = [
    "authorship: Lite has no signature and no key, and anyone can "
    "anchor a Lite leaf for any message they hold",
    "which person wrote, sent or received the message, or that "
    "the From header tells the truth",
    "sending or delivery: existence of the committed form is the "
    "whole claim",
    "an exact instant: the committed form is bounded by the "
    "window [F, A], and the claimed send time is a claim inside it",
    "confidentiality against anyone holding the salt: candidate "
    "messages test at one SHA-256 per candidate",
    "anything outside the covered set: uncovered headers such as "
    "Reply-To and any declared X-Forensic-Mode, transport "
    "dressing, and how a reader renders the message",
]

_FE3_METADATA_LIMIT = (
    "attachment names, types, dispositions and MIME-tree shape: "
    "FE3 binds body, covered headers and part bytes only, so the "
    "same bytes re-labeled invoice.pdf.exe keep this digest")


def _annotate(result, *, digest_format, mode, proved, not_proved):
    """Mode and limits, derived from the artifacts, on the verdict.

    The mode is never read from the message: X-Forensic-Mode is an
    unsigned, uncovered header, so a message declaring "full"
    beside standard artifacts is standard here, and one declaring
    "lite" beside a verified signature is not demoted either.
    """
    result["digest_format"] = digest_format
    result["mode"] = mode
    result["mode_derived"] = True
    result["attachment_metadata_bound"] = digest_format == "FE4"
    result["proved"] = list(proved) if result.get("ok") else []
    limits = list(not_proved)
    if digest_format == "FE3":
        limits.append(_FE3_METADATA_LIMIT)
    result["not_proved"] = limits
    return result


def _production_profile(headers, checkpoint, chain_name, pow_limit_bits):
    """The verifier's own trust roots, or VerifierConfigError.

    One profile for /1, /2 and Lite: a format that quietly ran
    fewer chain checks would be the downgrade a presenter wants.
    Returns (pow_limit_bits, pow_max_target).
    """
    if checkpoint is None:
        raise VerifierConfigError(
            "a checkpoint (height, block hash) from the verifier's "
            "own source is required; without one, chain identity is "
            "asserted by the presenter")
    if not isinstance(chain_name, str) or not chain_name:
        raise VerifierConfigError("expected chain name is required")
    if pow_limit_bits is None:
        pow_limit_bits = CHAIN_POW_LIMIT_BITS.get(chain_name)
        if pow_limit_bits is None:
            raise VerifierConfigError(
                f"no baked-in PoW limit for chain {chain_name!r}; "
                "the operator must supply pow_limit_bits explicitly")
    pow_max_target = compact_target(pow_limit_bits)
    if pow_max_target is None:
        raise VerifierConfigError(
            f"pow_limit_bits {pow_limit_bits!r} is not a valid "
            "compact target encoding")
    if not isinstance(headers, list) or not headers:
        raise VerifierConfigError(
            "the verifier's own header list is empty")
    return pow_limit_bits, pow_max_target


def _assert_flags(result, required):
    """An ok with any production check unset is a rejection."""
    if result["ok"]:
        unset = [flag for flag in required if not result.get(flag)]
        if unset:
            result["ok"] = False
            result["reason"] = (
                "production profile incomplete: check(s) did not run: "
                + ", ".join(unset))
    return result



def _decode_bundle(bundle):
    """Validate bundle shape; return (kwargs, None) or (None, reason)."""
    reason = _shape_reason(bundle, _BUNDLE_KEYS)
    if reason is not None:
        return None, reason
    if bundle["format"] != BUNDLE_FORMAT:
        return None, f"bundle format is not {BUNDLE_FORMAT!r}"
    salt = _canonical_hex_bytes(bundle["salt_hex"], 32)
    if salt is None:
        return None, "salt_hex is not canonical 32-byte hex"
    signature = _canonical_hex_bytes(bundle["author_signature_hex"], 64)
    if signature is None:
        return None, "author_signature_hex is not canonical 64-byte hex"
    if not isinstance(bundle["attachments_hex"], list):
        return None, "attachments_hex is not a list"
    attachments = []
    for item in bundle["attachments_hex"]:
        raw = _canonical_hex_bytes(item) if item != "" else b""
        if raw is None:
            return None, "an attachment is not canonical hex"
        attachments.append(raw)
    # No step cap on /1: that bound is new-format only.
    proof, reason = _decode_proof(bundle["merkle_proof"])
    if proof is None:
        return None, reason
    reason = _strict_records_reason(
        bundle["freshness"], bundle["anchor"], legacy_v1=True)
    if reason is not None:
        return None, reason
    return {
        "body": bundle["body"],
        "headers": bundle["headers"],
        "attachments": attachments,
        "salt": salt,
        "author_signature": signature,
        "proof": proof,
        "anchor": bundle["anchor"],
        "freshness": bundle["freshness"],
        "claimed_send_time": bundle["claimed_send_time"],
    }, None


_FRESHNESS_KEYS = {"block_hash", "height", "time", "block_time",
                   "chain", "g_max"}
# No "confirmations" in the new formats: merkle_demo.anchor_root
# writes one and no verifier has ever checked it -- the delayed
# bound is read from the verifier's own headers at h_A + K_A.  /1
# keeps the legacy snapshot, shape-checked and reported unchecked
# (see _strict_records_reason); a new format does not exhibit a
# number nothing checks.
_ANCHOR_KEYS = {"root", "block_time", "block_height",
                "chain", "external", "inclusion"}
_INCLUSION_KEYS = {"tx", "txid", "index", "branch"}


def _strict_records_reason(freshness, anchor, legacy_v1=False):
    """Exact nested shape, or a reason.

    The section-8 composition reads the fields it needs and
    ignores the rest.  An ignored ``anchor.checkpoint`` or
    ``freshness.author`` is a second, presenter-supplied claim
    left in the exhibit for a downstream reader, the same defect
    the top-level strict shape exists to remove -- reproduced on
    /1 in v1.3.0, where nested junk, ``confirmations: 999`` and
    uppercase or space-embedded anchor hex all verified.  The
    new formats never had the hole; /1 closes it now, which is a
    behavior change said out loud: an honest lab /1 bundle is
    unaffected (its nested keys are exactly these and its hex is
    canonical, pinned by test), and a /1 exhibit carrying nested
    junk, a nested trust root or a second hex encoding that
    passed before v1.3.0 no longer passes.  Hex here is canonical
    because the composition decodes with ``bytes.fromhex``, which
    also takes uppercase and embedded spaces, and one exhibit
    must not have two encodings.  Values themselves stay the
    composition's job -- heights, times, inclusion and the real
    transaction are checked against the verifier's chain there,
    not re-checked here.  The covered-headers object of /1 needs
    no exact-key rule: every header in it is hashed, so an added
    one breaks the signature rather than riding along ignored.

    ``legacy_v1`` admits exactly one extra anchor field, the
    historical ``confirmations``, and no step cap on the branch.
    That number cannot honestly be checked against the verifier's
    headers: confirmations grow with time, so any exact count is
    stale the moment the next block lands; the verifier's header
    file is a span it chose, not a promise to hold the tip, so a
    stated count past the span may still have been true; and the
    only producer this repo ever had writes ``anchor_root``'s
    default 1 while the lab chain already holds K_A blocks past
    the anchor, so an exact check would reject the honest bundle
    itself.  It is therefore shape-checked only (a positive
    integer, never a bool or a string) and the /1 verdict reports
    it as stated-but-unchecked beside the verifier's own count.
    The new formats do not carry the field at all.
    """
    if isinstance(freshness, dict):
        trust = sorted(set(freshness) & _TRUST_ROOT_KEYS)
        if trust:
            return ("freshness supplies verifier trust root(s) "
                    + ", ".join(trust)
                    + "; trust roots are pinned by the verifier "
                      "out of band, at every nesting level")
    if not isinstance(freshness, dict) \
            or set(freshness) != _FRESHNESS_KEYS:
        return ("freshness must carry exactly "
                + ", ".join(sorted(_FRESHNESS_KEYS)))
    if _canonical_hex_bytes(freshness["block_hash"], 32) is None:
        return "freshness block hash is not canonical 32-byte hex"
    return _strict_anchor_reason(anchor, "anchor",
                                 legacy_v1=legacy_v1)


def _strict_anchor_reason(anchor, label, legacy_v1=False):
    """One anchor record's exact nested shape, or a reason.

    The issuance anchor and the receipt anchor go through this one
    rule (round 202): a second anchor record with a looser shape
    would be the nested-junk hole of v1.3.0 reopened beside the
    record that closed it.  ``label`` only names which anchor the
    reason is about.
    """
    if isinstance(anchor, dict):
        trust = sorted(set(anchor) & _TRUST_ROOT_KEYS)
        if trust:
            return (f"{label} supplies verifier trust root(s) "
                    + ", ".join(trust)
                    + "; trust roots are pinned by the verifier "
                      "out of band, at every nesting level")
    anchor_keys = _ANCHOR_KEYS | ({"confirmations"} if legacy_v1
                                  else set())
    if not isinstance(anchor, dict) \
            or not _ANCHOR_KEYS <= set(anchor) <= anchor_keys:
        return (f"{label} must carry exactly "
                + ", ".join(sorted(_ANCHOR_KEYS))
                + (", plus the legacy confirmations snapshot"
                   if legacy_v1 else ""))
    if "confirmations" in anchor:
        stated = anchor["confirmations"]
        if not isinstance(stated, int) or isinstance(stated, bool) \
                or stated < 1:
            return (f"{label} confirmations is not a positive "
                    "integer snapshot")
    inclusion = anchor["inclusion"]
    if isinstance(inclusion, dict):
        trust = sorted(set(inclusion) & _TRUST_ROOT_KEYS)
        if trust:
            return (f"{label} inclusion supplies verifier trust "
                    "root(s) " + ", ".join(trust))
    if not isinstance(inclusion, dict) \
            or set(inclusion) != _INCLUSION_KEYS:
        return (f"{label} inclusion must carry exactly "
                + ", ".join(sorted(_INCLUSION_KEYS)))
    if _canonical_hex_bytes(anchor["root"], 32) is None:
        return f"{label} root is not canonical 32-byte hex"
    if _canonical_hex_bytes(inclusion["tx"]) is None:
        return f"{label} transaction is not canonical hex"
    if _canonical_hex_bytes(inclusion["txid"], 32) is None:
        return f"{label} txid is not canonical 32-byte hex"
    branch = inclusion["branch"]
    if not isinstance(branch, list) or (
            not legacy_v1 and len(branch) > _MAX_PROOF_STEPS):
        return f"{label} branch is not a bounded list of steps"
    for step in branch:
        if not isinstance(step, dict) \
                or set(step) != {"sibling", "is_left"} \
                or not isinstance(step["is_left"], bool) \
                or _canonical_hex_bytes(step["sibling"], 32) is None:
            return f"a {label} branch step is malformed"
    return None


def _own_headers_at_and_after(headers, height):
    """Consecutive verifier headers from ``height`` up, or None.

    Inclusive of the anchor block itself, and only while heights
    stay consecutive in the verifier's own file: a span with a
    hole proves nothing past the hole.  This is the count a /1
    verdict may state from its own evidence; the bundle's legacy
    ``confirmations`` snapshot is never it.
    """
    if not isinstance(height, int) or isinstance(height, bool):
        return None
    heights = {header.get("height") for header in headers
               if isinstance(header, dict)}
    if height not in heights:
        return None
    count = 0
    while height + count in heights:
        count += 1
    return count


def _decode_raw_message_bundle(bundle, allowed_keys, format_name):
    """Shared /2 and Lite shape: (fields, None) or (None, reason).

    Freshness is mandatory in both, and B_F must be readable before
    any digest exists: without it there is no two-sided form to
    verify, only a one-sided claim wearing a two-sided format.
    """
    reason = _shape_reason(bundle, allowed_keys)
    if reason is not None:
        return None, reason
    if bundle["format"] != format_name:
        return None, f"bundle format is not {format_name!r}"
    raw, reason = _decode_message_hex(bundle["message_hex"])
    if raw is None:
        return None, reason
    salt = _canonical_hex_bytes(bundle["salt_hex"], 32)
    if salt is None:
        return None, "salt_hex is not canonical 32-byte hex"
    proof, reason = _decode_proof(bundle["merkle_proof"],
                                  max_steps=_MAX_PROOF_STEPS)
    if proof is None:
        return None, reason
    reason = _strict_records_reason(bundle["freshness"],
                                    bundle["anchor"])
    if reason is not None:
        return None, reason
    block_hash = _freshness_block_hash(bundle["freshness"])
    if block_hash is None:
        return None, ("freshness block hash is absent or not "
                      "canonical 32-byte hex; this format is the "
                      "two-sided issuance form and has no "
                      "freshness-free reading")
    return {
        "message": raw,
        "salt": salt,
        "proof": proof,
        "anchor": bundle["anchor"],
        "freshness": bundle["freshness"],
        "freshness_block_hash": block_hash,
        "claimed_send_time": bundle["claimed_send_time"],
    }, None


def _digest_of(raw, salt, block_hash, digest_format):
    """(H, None) or (None, reason): recompute, never trust a digest.

    A message the canonicalizer rejects -- a multipart/signed
    security envelope among them -- is a rejection with the
    canonicalizer's reason, never a verifier crash and never a
    hash of some other reading of the bytes.
    """
    try:
        if digest_format == "FE4":
            return message_hash_fe4(
                canonicalize_mail_fe4(raw), salt,
                freshness_block_hash=block_hash), None
        body, headers, attachments = canonicalize_mail(raw)
        return message_hash(body, headers, attachments, salt,
                            freshness_block_hash=block_hash), None
    except ValueError as error:
        return None, (f"message does not canonicalize under "
                      f"{digest_format}: {error}")


def _issued(leaf, decoded, headers, *, checkpoint, chain_name,
            pow_limit_bits, pow_max_target):
    """The one section-8 composition, production settings, for a
    leaf this module recomputed from the message.  /1 reaches the
    same function through verify_issued_bundle; nothing here is a
    second window, inclusion or checkpoint implementation."""
    return verify_issued_message(
        leaf, decoded["proof"], decoded["anchor"],
        decoded["freshness"], decoded["claimed_send_time"],
        chain=headers,
        require_anchor_inclusion=True,
        require_real_anchor_tx=True,
        checkpoint=checkpoint,
        expected_chain=chain_name,
        pow_max_target=pow_max_target,
        pow_limit_bits=pow_limit_bits,
        require_difficulty_schedule=True)


def _fe4_issuance(decoded, signature, headers, *,
                  author_public_key, checkpoint, chain_name,
                  pow_limit_bits, pow_max_target):
    """(result, digest, leaf): the /2 issuance, shared with /3.

    Digest recomputed from the raw message, signature under the
    pinned key, signature-bound leaf, then the one section-8
    composition.  /3 adds a receipt over exactly this result, so
    the issuance a Full verdict stands on is the issuance a
    Standard verdict stands on, not a second copy of it.  On a
    digest or signature refusal the leaf is None and the result
    carries only the reason (and the recomputed hash, where one
    exists); annotation is the caller's, because the mode differs.
    """
    digest, reason = _digest_of(decoded["message"], decoded["salt"],
                                decoded["freshness_block_hash"], "FE4")
    if digest is None:
        return {"ok": False, "reason": reason}, None, None
    if not author_verify_ed25519(author_public_key, digest, signature):
        # Also where every relabeling dies: an FE3 signature, a
        # signature over another message, and the same bytes with
        # invoice.pdf renamed invoice.pdf.exe all recompute a
        # digest this signature was never made over.
        return ({"ok": False,
                 "reason": ("author signature does not verify over "
                            "the recomputed FE4 digest under the "
                            "verifier-pinned author key"),
                 "message_hash": digest.hex()}, digest, None)
    leaf = bind_signature(digest, signature)
    result = dict(_issued(leaf, decoded, headers,
                          checkpoint=checkpoint, chain_name=chain_name,
                          pow_limit_bits=pow_limit_bits,
                          pow_max_target=pow_max_target))
    result["production_profile"] = chain_name
    result["author_signature_checked"] = True
    result["receipt_checked"] = False
    result["message_hash"] = digest.hex()
    result["author_leaf"] = leaf.hex()
    return result, digest, leaf


_FE4_PROVED = [
    "whoever held the verifier-pinned key signed exactly "
    "this canonical FE4 content -- body, covered headers, "
    "and every part's bytes, name, type, disposition, "
    "order and MIME-tree shape",
    "the signature-bound form commits to the freshness "
    "block and sits in the anchored batch, so it is "
    "bounded by the window [F, A] on the verifier's own "
    "headers, checkpoint, proof of work and difficulty "
    "schedule",
]


def _verify_bundle_v2(bundle, headers, *, author_public_key,
                      checkpoint, chain_name, pow_limit_bits,
                      pow_max_target) -> dict:
    """cronohash-bundle/2: raw message, FE4, signature, [F, A]."""
    def reject(reason, extra=None):
        result = {"ok": False, "reason": reason,
                  "production_profile": chain_name,
                  "author_signature_checked": False,
                  "receipt_checked": False}
        result.update(extra or {})
        return _annotate(
            result, digest_format="FE4", mode="standard", proved=[],
            not_proved=_SIGNED_NOT_PROVED)

    decoded, reason = _decode_raw_message_bundle(
        bundle, _BUNDLE_V2_KEYS, BUNDLE_FORMAT_V2)
    if decoded is None:
        return reject(f"malformed bundle: {reason}")
    signature = _canonical_hex_bytes(bundle["author_signature_hex"], 64)
    if signature is None:
        return reject("malformed bundle: author_signature_hex is "
                      "not canonical 64-byte hex")
    result, _digest, leaf = _fe4_issuance(
        decoded, signature, headers,
        author_public_key=author_public_key, checkpoint=checkpoint,
        chain_name=chain_name, pow_limit_bits=pow_limit_bits,
        pow_max_target=pow_max_target)
    if leaf is None:
        return reject(result["reason"],
                      {key: result[key] for key in result
                       if key not in ("ok", "reason")})
    _assert_flags(result, _REQUIRED_FLAGS)
    if result["ok"]:
        result["reason"] = (
            "issuance verified inside [F, A] (FE4, standard mode, "
            "no delivery receipt)")
    return _annotate(
        result, digest_format="FE4", mode="standard",
        proved=_FE4_PROVED, not_proved=_SIGNED_NOT_PROVED)


def _verify_bundle_v3(bundle, headers, *, author_public_key,
                      checkpoint, chain_name, pow_limit_bits,
                      pow_max_target, receipt_public_key,
                      expected_recipient,
                      expected_receipt_status) -> dict:
    """cronohash-bundle/3: /2 plus an anchored server receipt.

    The pins arrive already validated by ``verify_production_bundle``
    (missing ones are a configuration error there, never a verdict
    here).  Order matters and is fail-closed at every step: exact
    shape, the receipt's own shape and Full's narrow rules (server
    role, a claimed time), the issuance exactly as /2, and only
    over a passing issuance the rounds 29-32 composition -- pinned
    key, recipient and role, signed status pinned or derived,
    receipt anchor in a real transaction on the verifier's own
    headers with linkage, work, schedule and checkpoint through
    its delayed bound, claimed time inside the published caps.
    Every Full flag must then be set, or the ok is a rejection.
    """
    def reject(reason, extra=None):
        result = {"ok": False, "reason": reason,
                  "production_profile": chain_name,
                  "author_signature_checked": False,
                  "receipt_checked": False}
        result.update(extra or {})
        return _annotate(
            result, digest_format="FE4", mode="full", proved=[],
            not_proved=_FULL_NOT_PROVED)

    decoded, reason = _decode_raw_message_bundle(
        bundle, _BUNDLE_V3_KEYS, BUNDLE_FORMAT_V3)
    if decoded is None:
        return reject(f"malformed bundle: {reason}")
    signature = _canonical_hex_bytes(bundle["author_signature_hex"], 64)
    if signature is None:
        return reject("malformed bundle: author_signature_hex is "
                      "not canonical 64-byte hex")
    receipt = bundle["receipt"]
    if not isinstance(receipt, dict) \
            or set(receipt) != _RECEIPT_KEYS:
        return reject(
            "malformed bundle: receipt must carry exactly "
            + ", ".join(sorted(_RECEIPT_KEYS))
            + " (the signed FE-RECEIPT-3 object, nothing beside it)")
    if receipt["signer_role"] != "server":
        # Not a signature judgment -- the composition would refuse
        # it under the pinned server role anyway -- but the reason
        # a reader needs: Full requires the Level 1 server receipt,
        # and a client attestation, however genuine, is not it.
        return reject(
            "receipt signer role is not 'server': Full requires "
            "the Level 1 server receipt, and a client receipt is "
            "additional assurance in a future format, never a "
            "substitute for it")
    if receipt["claimed_received_at"] is None:
        return reject(
            "receipt claims no receipt time: a signed statement "
            "with no claimed time has no delay to cap and is not a "
            "production Full verdict, however genuine the "
            "signature")
    receipt_proof, reason = _decode_proof(
        bundle["receipt_merkle_proof"], max_steps=_MAX_PROOF_STEPS,
        label="receipt_merkle_proof")
    if receipt_proof is None:
        return reject(f"malformed bundle: {reason}")
    reason = _strict_anchor_reason(bundle["receipt_anchor"],
                                   "receipt anchor")
    if reason is not None:
        return reject(f"malformed bundle: {reason}")
    result, digest, leaf = _fe4_issuance(
        decoded, signature, headers,
        author_public_key=author_public_key, checkpoint=checkpoint,
        chain_name=chain_name, pow_limit_bits=pow_limit_bits,
        pow_max_target=pow_max_target)
    if leaf is None:
        return reject(result["reason"],
                      {key: result[key] for key in result
                       if key not in ("ok", "reason")})
    _assert_flags(result, _REQUIRED_FLAGS)
    if result["ok"]:
        result = verify_receipt_against_issued(
            result, digest=digest, author_leaf=leaf,
            claimed_send_time=decoded["claimed_send_time"],
            freshness=decoded["freshness"],
            issuance_anchor=decoded["anchor"], chain=headers,
            receipt=receipt,
            recipient_public_key=receipt_public_key,
            expected_recipient=expected_recipient,
            expected_receipt_status=expected_receipt_status,
            expected_signer_role="server",
            receipt_proof=receipt_proof,
            receipt_anchor=bundle["receipt_anchor"],
            pow_max_target=pow_max_target,
            require_real_anchor_tx=True,
            checkpoint=checkpoint,
            expected_chain=chain_name,
            require_difficulty_schedule=True,
            pow_limit_bits=pow_limit_bits)
        _assert_flags(result, _REQUIRED_FULL_FLAGS)
    result["receipt_recipient"] = expected_recipient
    status = result.get("receipt_status")
    proved = list(_FE4_PROVED)
    if result["ok"]:
        attested = ("delivery to the pinned recipient"
                    if status == "delivered" else
                    "non-delivery to the pinned recipient")
        result["reason"] = (
            "issuance verified inside [F, A] (FE4, full mode); "
            f"server receipt attesting {status} anchored, claimed "
            "receipt time bounded by its anchor and inside the "
            "published delay cap -- an attestation by whoever held "
            "the pinned server key, not delivery observed")
        proved.append(
            "whoever held the verifier-pinned server key signed an "
            f"attestation of {attested} over exactly this digest "
            "and this signature-bound author leaf, in the server "
            "role, with the claimed receipt time inside the "
            "signature")
        proved.append(
            "the signed receipt sits in its anchored batch on the "
            "same chain, in a real transaction, with linkage, "
            "proof of work, difficulty schedule and the verifier's "
            "checkpoint checked through its confirmation-delayed "
            "bound, and the measured anchor delay fits the "
            "published cap for a server receipt")
    return _annotate(
        result, digest_format="FE4", mode="full",
        proved=proved, not_proved=_FULL_NOT_PROVED)


def verify_lite_bundle(bundle, headers, *, checkpoint, chain_name,
                       pow_limit_bits=None) -> dict:
    """Verify one cronohash-lite/1 bundle, production profile.

    No author key exists in this signature, deliberately: Lite
    proves existence of the committed form inside [F, A], and a
    key parameter would invite reading that as authorship.  The
    checkpoint, chain and verifier-owned headers are the same
    trust roots as the signed formats, and every chain check must
    run.  A signed bundle presented here rejects by format, as a
    Lite bundle does in ``verify_production_bundle``: each
    verifier recomputes its own leaf, so neither leaf can be
    spent in the other mode.
    """
    pow_limit_bits, pow_max_target = _production_profile(
        headers, checkpoint, chain_name, pow_limit_bits)
    digest_format = (bundle.get("digest_format")
                     if isinstance(bundle, dict) else None)
    if digest_format not in ("FE3", "FE4"):
        digest_format = "FE4"  # annotation only; shape rejects below

    def reject(reason):
        return _annotate(
            {"ok": False, "reason": reason,
             "production_profile": chain_name,
             "author_signature_checked": False,
             "receipt_checked": False},
            digest_format=digest_format, mode="lite", proved=[],
            not_proved=_LITE_NOT_PROVED)

    if isinstance(bundle, dict) \
            and bundle.get("format") in (BUNDLE_FORMAT,
                                         BUNDLE_FORMAT_V2,
                                         BUNDLE_FORMAT_V3):
        return reject(
            "a signed issuance bundle is not a Lite bundle; verify "
            "it with the pinned author key, or not at all")
    decoded, reason = _decode_raw_message_bundle(
        bundle, _LITE_KEYS, LITE_FORMAT)
    if decoded is None:
        return reject(f"malformed bundle: {reason}")
    if bundle["digest_format"] not in ("FE3", "FE4"):
        return reject("malformed bundle: digest_format is not "
                      "'FE3' or 'FE4'")
    digest_format = bundle["digest_format"]
    digest, reason = _digest_of(decoded["message"], decoded["salt"],
                                decoded["freshness_block_hash"],
                                digest_format)
    if digest is None:
        return reject(reason)
    leaf = lite_leaf(digest)
    result = dict(_issued(leaf, decoded, headers,
                          checkpoint=checkpoint, chain_name=chain_name,
                          pow_limit_bits=pow_limit_bits,
                          pow_max_target=pow_max_target))
    result["production_profile"] = chain_name
    result["author_signature_checked"] = False
    result["receipt_checked"] = False
    result["message_hash"] = digest.hex()
    result["lite_leaf"] = leaf.hex()
    _assert_flags(result, _REQUIRED_LITE_FLAGS)
    if result["ok"]:
        result["reason"] = (
            "lite commitment verified inside [F, A]: existence of "
            "the committed form only, no signature, no authorship")
    return _annotate(
        result, digest_format=digest_format, mode="lite",
        proved=[
            "the committed form -- this message's salted "
            f"{digest_format} digest, committing to the freshness "
            "block -- sits in the anchored batch, so it existed "
            "bounded by the window [F, A] on the verifier's own "
            "headers, checkpoint, proof of work and difficulty "
            "schedule",
        ],
        not_proved=_LITE_NOT_PROVED)


def verify_production_bundle(bundle, headers, *, author_public_key,
                             checkpoint, chain_name,
                             pow_limit_bits=None,
                             receipt_public_key=None,
                             expected_recipient=None,
                             expected_receipt_status=None) -> dict:
    """Verify one signed bundle under the full production profile.

    ``cronohash-bundle/1`` (FE3 triple), ``/2`` (raw message, FE4)
    and ``/3`` (/2 plus an anchored server receipt) dispatch on
    the format field and on nothing else; a Lite bundle rejects
    here by name, because running it under a pinned author key
    would dress an unsigned commitment as a signed verdict.
    ``headers`` is the parsed verifier-owned header list
    (``parse_headers_file``).  ``author_public_key`` (32 bytes),
    ``checkpoint`` ((height, hash) pair) and ``chain_name`` are the
    verifier's pinned trust roots; missing or malformed ones raise
    VerifierConfigError instead of producing a verdict.

    The receipt pins are trust roots of the same kind, and the
    expectation they state is enforced in both directions (round
    202).  A /3 bundle without ``receipt_public_key`` (the pinned
    server key, 32 bytes) and ``expected_recipient`` is a
    configuration error: no verdict exists, because checking a
    receipt against the key and recipient it names itself would
    manufacture one.  Any receipt pin supplied beside a bundle
    that carries no receipt rejects that bundle: a verifier who
    expected Full is never quietly handed Standard by a presenter
    who stripped the receipt fields.  ``expected_receipt_status``
    may pin the one status the verifier will credit; left None,
    the status is derived from the signed bytes and named in the
    verdict, a non-delivery verifying as exactly that.
    """
    if not isinstance(author_public_key, bytes) \
            or len(author_public_key) != 32:
        raise VerifierConfigError(
            "pinned author public key must be 32 bytes, supplied by "
            "the verifier out of band")
    if receipt_public_key is not None and (
            not isinstance(receipt_public_key, bytes)
            or len(receipt_public_key) != 32):
        raise VerifierConfigError(
            "pinned server receipt public key must be 32 bytes, "
            "supplied by the verifier out of band")
    if expected_recipient is not None and (
            not isinstance(expected_recipient, str)
            or not expected_recipient):
        raise VerifierConfigError(
            "pinned recipient must be a non-empty string")
    if expected_receipt_status is not None \
            and expected_receipt_status not in RECEIPT_STATUSES:
        raise VerifierConfigError(
            "expected receipt status must be 'delivered' or "
            "'non-delivered'")
    pow_limit_bits, pow_max_target = _production_profile(
        headers, checkpoint, chain_name, pow_limit_bits)
    receipt_expected = (receipt_public_key is not None
                        or expected_recipient is not None
                        or expected_receipt_status is not None)
    bundle_format = (bundle.get("format")
                     if isinstance(bundle, dict) else None)
    if bundle_format == BUNDLE_FORMAT_V3 and (
            receipt_public_key is None
            or expected_recipient is None):
        shape = _shape_reason(bundle, _BUNDLE_V3_KEYS)
        if shape is not None:
            # A /2 relabelled /3 is a malformed exhibit and gets a
            # verdict; only a well-shaped Full bundle makes the
            # missing pins the verifier's own error.
            return _annotate(
                {"ok": False, "reason": f"malformed bundle: {shape}",
                 "production_profile": chain_name,
                 "author_signature_checked": False,
                 "receipt_checked": False},
                digest_format="FE4", mode="full", proved=[],
                not_proved=_FULL_NOT_PROVED)
        raise VerifierConfigError(
            "a cronohash-bundle/3 receipt is checked only under a "
            "server key and a recipient the verifier pins out of "
            "band (--receipt-key and --recipient); the key and "
            "recipient inside the receipt are claims, never pins, "
            "and no Full verdict exists without them")
    if receipt_expected and bundle_format in (BUNDLE_FORMAT,
                                              BUNDLE_FORMAT_V2):
        # The downgrade a stripped receipt wants: the verifier
        # asked for a receipt and the exhibit carries none.  Said
        # as a rejection, never absorbed into a Standard ok.
        return _annotate(
            {"ok": False,
             "reason": ("receipt pins were supplied but this "
                        "bundle carries no receipt: a verifier "
                        "expecting Full is not handed Standard by "
                        "stripping the receipt fields"),
             "production_profile": chain_name,
             "author_signature_checked": False,
             "receipt_checked": False},
            digest_format=("FE3" if bundle_format == BUNDLE_FORMAT
                           else "FE4"),
            mode="standard", proved=[], not_proved=_SIGNED_NOT_PROVED)

    if isinstance(bundle, dict) \
            and bundle.get("format") == LITE_FORMAT:
        return _annotate(
            {"ok": False,
             "reason": ("a Lite bundle carries no signature and is "
                        "never verified under a pinned author key; "
                        "use verify-lite, whose verdict claims "
                        "existence only"),
             "production_profile": chain_name,
             "author_signature_checked": False,
             "receipt_checked": False},
            digest_format=(bundle.get("digest_format")
                           if bundle.get("digest_format")
                           in ("FE3", "FE4") else "FE4"),
            mode="lite", proved=[], not_proved=_LITE_NOT_PROVED)
    if isinstance(bundle, dict) \
            and bundle.get("format") == BUNDLE_FORMAT_V2:
        return _verify_bundle_v2(
            bundle, headers, author_public_key=author_public_key,
            checkpoint=checkpoint, chain_name=chain_name,
            pow_limit_bits=pow_limit_bits,
            pow_max_target=pow_max_target)
    if isinstance(bundle, dict) \
            and bundle.get("format") == BUNDLE_FORMAT_V3:
        return _verify_bundle_v3(
            bundle, headers, author_public_key=author_public_key,
            checkpoint=checkpoint, chain_name=chain_name,
            pow_limit_bits=pow_limit_bits,
            pow_max_target=pow_max_target,
            receipt_public_key=receipt_public_key,
            expected_recipient=expected_recipient,
            expected_receipt_status=expected_receipt_status)

    decoded, reason = _decode_bundle(bundle)
    if decoded is None:
        return {"ok": False, "reason": f"malformed bundle: {reason}",
                "production_profile": chain_name}
    result = verify_issued_bundle(
        decoded["body"], decoded["headers"], decoded["attachments"],
        decoded["salt"], author_public_key, decoded["author_signature"],
        decoded["proof"], decoded["anchor"], decoded["freshness"],
        decoded["claimed_send_time"],
        chain=headers,
        require_real_anchor_tx=True,
        checkpoint=checkpoint,
        expected_chain=chain_name,
        pow_max_target=pow_max_target,
        pow_limit_bits=pow_limit_bits,
        require_difficulty_schedule=True,
    )
    result = dict(result)
    result["production_profile"] = chain_name
    _assert_flags(result, _REQUIRED_FLAGS)
    # Added fields only, for an honest bundle: every /1 field, flag
    # and reason is what it always was, the FE3 limit now rides the
    # verdict itself instead of living only in documents, and the
    # legacy confirmations snapshot is named unchecked beside the
    # verifier's own inclusive header count.  Nested junk, nested
    # trust roots and non-canonical nested hex no longer reach
    # here at all (v1.3.0, _strict_records_reason).
    result["anchor_confirmations_stated"] = decoded["anchor"].get(
        "confirmations")
    result["anchor_confirmations_checked"] = False
    result["anchor_blocks_in_own_headers_inclusive"] = \
        _own_headers_at_and_after(
            headers, decoded["anchor"].get("block_height"))
    annotated = _annotate(
        result, digest_format="FE3", mode="standard",
        proved=[
            "whoever held the verifier-pinned key signed exactly "
            "this FE3 content -- body, covered headers and part "
            "bytes",
            "the signature-bound form commits to the freshness "
            "block and sits in the anchored batch, so it is "
            "bounded by the window [F, A] on the verifier's own "
            "headers, checkpoint, proof of work and difficulty "
            "schedule",
        ],
        not_proved=_SIGNED_NOT_PROVED)
    annotated["not_proved"].append(
        "the bundle's legacy anchor.confirmations snapshot: "
        "confirmations grow with time and the verifier's headers "
        "are a chosen span, so that number is stated, never "
        "checked -- anchor_blocks_in_own_headers_inclusive is "
        "the count from the verifier's own headers")
    return annotated


def _parse_checkpoint(text):
    height_text, sep, hash_text = text.partition(":")
    if not sep or not height_text.isdigit():
        raise VerifierConfigError(
            "checkpoint must be <height>:<64-char block hash hex>")
    block_hash = _canonical_hex_bytes(hash_text, 32)
    if block_hash is None:
        raise VerifierConfigError(
            "checkpoint hash is not canonical 32-byte hex")
    return (int(height_text), block_hash)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    def chain_args(command):
        command.add_argument("--bundle", required=True)
        command.add_argument(
            "--headers", required=True,
            help="verifier-owned SPV header file (JSON list)")
        command.add_argument(
            "--checkpoint", required=True,
            help="<height>:<block hash hex> from the verifier's "
                 "own source")
        command.add_argument("--chain", required=True)
        command.add_argument(
            "--pow-limit-bits", default=None,
            help="required for chains with no baked-in profile "
                 "(e.g. signet); integer or 0x...")

    verify = sub.add_parser(
        "verify",
        help="verify one signed issuance bundle "
             "(cronohash-bundle/1 FE3, /2 FE4, or /3 FE4 plus an "
             "anchored server receipt)")
    chain_args(verify)
    verify.add_argument("--author-key", required=True,
                        help="pinned author public key, 64 hex chars")
    verify.add_argument(
        "--receipt-key", default=None,
        help="pinned server receipt public key, 64 hex chars; "
             "required with --recipient for a /3 bundle, and "
             "supplying it beside a bundle with no receipt "
             "rejects that bundle")
    verify.add_argument(
        "--recipient", default=None,
        help="the recipient the signed receipt must name, from "
             "your own source")
    verify.add_argument(
        "--expected-receipt-status", default=None,
        choices=("delivered", "non-delivered"),
        help="credit only this signed status (default: derive it "
             "from the signed receipt and name it)")
    lite = sub.add_parser(
        "verify-lite",
        help="verify one cronohash-lite/1 bundle: existence of "
             "the committed form only, no author key exists")
    chain_args(lite)
    signed = sub.add_parser(
        "verify-signed",
        help="verify a CLI-signed FE4 e-mail and its OpenTimestamps "
             "sidecar, strictly (signed_bundle_verifier.py)")
    signed.add_argument("--message", required=True,
                        help="the .eml file")
    signed.add_argument("--bundle", required=True,
                        help="the .cronohash.json FE4 bundle")
    signed.add_argument("--public-key", "--author-key",
                        dest="public_key", default=None,
                        help="the 64-hex public key you expect, "
                             "obtained another way")
    signed.add_argument("--anchor", default=None,
                        help="anchor receipt (default: "
                             "<bundle>.ots.json, if it exists)")
    signed.add_argument("--no-anchor", action="store_true",
                        help="judge the signature alone")
    signed.add_argument("--headers", default=None,
                        help="verifier-owned SPV header file; with "
                             "--checkpoint and --chain, or not at all")
    signed.add_argument("--checkpoint", default=None,
                        help="<height>:<block hash hex> from the "
                             "verifier's own source")
    signed.add_argument("--chain", default=None)
    signed.add_argument("--pow-limit-bits", default=None,
                        help="required for chains with no baked-in "
                             "profile; integer or 0x...")
    signed.add_argument("--require-checked-anchor",
                        action="store_true",
                        help="reject anything short of a "
                             "header-checked Bitcoin attestation: "
                             "no receipt, pending, or unchecked")
    args = parser.parse_args(argv)
    if args.command == "verify-signed":
        # Loaded here, not at the top: the CLI imports this
        # module's strict JSON parser, and the signed verifier
        # reuses the CLI's bundle loaders rather than copying them.
        from signed_bundle_verifier import run_verify_signed_cli
        return run_verify_signed_cli(args)

    try:
        author_key = None
        receipt_key = None
        if args.command == "verify":
            author_key = _canonical_hex_bytes(args.author_key, 32)
            if author_key is None:
                raise VerifierConfigError(
                    "--author-key is not canonical 32-byte hex")
            if args.receipt_key is not None:
                receipt_key = _canonical_hex_bytes(
                    args.receipt_key, 32)
                if receipt_key is None:
                    raise VerifierConfigError(
                        "--receipt-key is not canonical 32-byte hex")
        checkpoint = _parse_checkpoint(args.checkpoint)
        pow_limit_bits = None
        if args.pow_limit_bits is not None:
            try:
                pow_limit_bits = int(args.pow_limit_bits, 0)
            except ValueError:
                raise VerifierConfigError(
                    "--pow-limit-bits is not an integer")
        try:
            with open(args.headers, encoding="utf-8") as handle:
                headers = parse_headers_file(
                    parse_strict_json(handle.read()))
        except ValueError as error:
            # The headers file is the verifier's own input: a
            # duplicate key or malformed JSON there is its
            # operator's error, never a bundle verdict.
            raise VerifierConfigError(
                f"cannot parse headers file: {error}") from error
        try:
            with open(args.bundle, encoding="utf-8") as handle:
                bundle = parse_strict_json(handle.read())
        except ValueError as error:
            # The bundle is the presenter's artifact: unparseable
            # or duplicate-key JSON is a malformed-bundle verdict
            # (exit 1), not a verifier-configuration error.
            print(json.dumps(
                {"ok": False,
                 "reason": f"malformed bundle: {error}",
                 "production_profile": args.chain},
                indent=2, sort_keys=True))
            return 1
        if args.command == "verify-lite":
            result = verify_lite_bundle(
                bundle, headers, checkpoint=checkpoint,
                chain_name=args.chain, pow_limit_bits=pow_limit_bits)
        else:
            result = verify_production_bundle(
                bundle, headers, author_public_key=author_key,
                checkpoint=checkpoint, chain_name=args.chain,
                pow_limit_bits=pow_limit_bits,
                receipt_public_key=receipt_key,
                expected_recipient=args.recipient,
                expected_receipt_status=(
                    args.expected_receipt_status))
    except VerifierConfigError as error:
        print(f"verifier configuration error: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"verifier configuration error: cannot read input: "
              f"{error}", file=sys.stderr)
        return 2

    printable = {
        key: (list(value) if isinstance(value, tuple) else value)
        for key, value in result.items()}
    print(json.dumps(printable, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
