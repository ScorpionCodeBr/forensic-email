#!/usr/bin/env python3
"""Strict CronoHash verifier: §8 bundles (round 132), signed FE4 mail (v1.2.0).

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
proof, possession never identity).  The section-8 issuance bundle
above still carries FE3; nothing here moves an FE3 hash.

Usage:
    python3 production_verifier.py verify \
        --bundle bundle.json --headers headers.json \
        --author-key <64 hex> --checkpoint <height>:<64 hex> \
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
import json
import sys

from merkle_demo import (
    BITCOIN_POW_LIMIT_BITS,
    compact_target,
    parse_block_header,
    verify_issued_bundle,
)
# Regtest PoW limit bits; regtest_lab.REGTEST_BITS carries the same
# value and a test pins the two together against drift. Defined
# here, not imported, so signet_lab can use this profile without an
# import cycle (regtest_lab imports signet_lab).
REGTEST_POW_LIMIT_BITS = 0x207FFFFF

BUNDLE_FORMAT = "cronohash-bundle/1"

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

# Keys a presenter must never supply: each names a trust root or a
# verifier setting. Rejected by name so the reason says which.
_TRUST_ROOT_KEYS = {
    "author_public_key", "author_public_key_hex", "checkpoint",
    "expected_chain", "chain_config", "pow_max_target",
    "pow_limit_bits", "require_real_anchor_tx",
    "require_difficulty_schedule", "k_a", "published_g_max",
    "headers_chain", "chain_headers",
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


class VerifierConfigError(ValueError):
    """The verifier's own configuration is incomplete or invalid.

    Distinct from a bundle rejection: no verdict exists, because
    running without a pinned trust root would manufacture one.
    """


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
    """
    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON object key {key!r}")
            obj[key] = value
        return obj

    def no_constants(name):
        raise ValueError(f"non-JSON constant {name!r}")

    return json.loads(text, object_pairs_hook=no_duplicates,
                      parse_constant=no_constants)


def _canonical_hex_bytes(value, nbytes=None):
    """Strict hex decode: lowercase, even length, exact size if given."""
    if not isinstance(value, str) or not value or len(value) % 2:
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


def _decode_bundle(bundle):
    """Validate bundle shape; return (kwargs, None) or (None, reason)."""
    if not isinstance(bundle, dict):
        return None, "bundle is not a JSON object"
    trust = sorted(set(bundle) & _TRUST_ROOT_KEYS)
    if trust:
        return None, (
            "bundle supplies verifier trust root(s) "
            + ", ".join(trust)
            + "; author key, checkpoint and chain configuration are "
              "pinned by the verifier out of band, never by the "
              "presenter")
    unknown = sorted(set(bundle) - _BUNDLE_KEYS)
    if unknown:
        return None, "bundle carries unknown field(s): " + ", ".join(unknown)
    missing = sorted(_BUNDLE_KEYS - set(bundle))
    if missing:
        return None, "bundle is missing field(s): " + ", ".join(missing)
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
    if not isinstance(bundle["merkle_proof"], list):
        return None, "merkle_proof is not a list"
    proof = []
    for step in bundle["merkle_proof"]:
        if not isinstance(step, dict) \
                or set(step) != {"sibling", "is_left"} \
                or not isinstance(step["is_left"], bool):
            return None, "a merkle_proof step is malformed"
        sibling = _canonical_hex_bytes(step["sibling"], 32)
        if sibling is None:
            return None, "a merkle_proof sibling is not canonical hex"
        proof.append({"sibling": sibling, "is_left": step["is_left"]})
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


def verify_production_bundle(bundle, headers, *, author_public_key,
                             checkpoint, chain_name,
                             pow_limit_bits=None) -> dict:
    """Verify one bundle under the full production profile.

    ``headers`` is the parsed verifier-owned header list
    (``parse_headers_file``). ``author_public_key`` (32 bytes),
    ``checkpoint`` ((height, hash) pair) and ``chain_name`` are the
    verifier's pinned trust roots; missing or malformed ones raise
    VerifierConfigError instead of producing a verdict.
    """
    if not isinstance(author_public_key, bytes) \
            or len(author_public_key) != 32:
        raise VerifierConfigError(
            "pinned author public key must be 32 bytes, supplied by "
            "the verifier out of band")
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
    if result["ok"]:
        unset = [flag for flag in _REQUIRED_FLAGS if not result.get(flag)]
        if unset:
            result["ok"] = False
            result["reason"] = (
                "production profile incomplete: check(s) did not run: "
                + ", ".join(unset))
    return result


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
    verify = sub.add_parser("verify", help="verify one bundle")
    verify.add_argument("--bundle", required=True)
    verify.add_argument("--headers", required=True,
                        help="verifier-owned SPV header file (JSON list)")
    verify.add_argument("--author-key", required=True,
                        help="pinned author public key, 64 hex chars")
    verify.add_argument("--checkpoint", required=True,
                        help="<height>:<block hash hex> from the "
                             "verifier's own source")
    verify.add_argument("--chain", required=True)
    verify.add_argument("--pow-limit-bits", default=None,
                        help="required for chains with no baked-in "
                             "profile (e.g. signet); integer or 0x...")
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
        author_key = _canonical_hex_bytes(args.author_key, 32)
        if author_key is None:
            raise VerifierConfigError(
                "--author-key is not canonical 32-byte hex")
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
        result = verify_production_bundle(
            bundle, headers, author_public_key=author_key,
            checkpoint=checkpoint, chain_name=args.chain,
            pow_limit_bits=pow_limit_bits)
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
