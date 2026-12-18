#!/usr/bin/env python3
"""Strict verification of a CLI-signed FE4 e-mail and its anchor.

This is the integration the v1.1.0 documents said was missing, and
only that integration -- no new cryptography.  ``cronohash.py``
signs a real ``.eml`` in FE4 and can keep an OpenTimestamps receipt
in a sidecar; ``production_verifier.py`` checks the section-8 FE3
issuance bundle against the verifier's own headers, proof of work,
difficulty schedule and checkpoint.  Neither consumed the other's
artifact, so a Bitcoin attestation in the sidecar stayed
present-but-unchecked forever.  This module joins them:

- the FE4 bundle is checked end to end, reusing the CLI's own strict
  bundle and sidecar loaders so the two readers cannot drift apart:
  the FE4 digest is recomputed from the message presented (body,
  covered headers, and the whole MIME tree -- attachment names,
  types, dispositions and order), the Ed25519 signature is checked,
  the unsigned readable summary is recomputed and compared, and a
  pinned public key is enforced when the verifier supplies one;
- the OpenTimestamps sidecar, when present, is refused unless it is
  this bundle's (commitment ``SHA-256(digest || signature)``
  recomputed, proof bytes replayed offline by ``ots_anchor.py``);
- a Bitcoin attestation is checked against the verifier's OWN
  headers with the same class of check, and the same code, as the
  FE3 path: ``merkle_demo.verify_header_chain``,
  ``verify_header_pow`` and ``verify_difficulty_schedule`` over the
  whole span between the verifier's checkpoint and the relied-on
  headers, the checkpoint hash itself, and only then the replayed
  commitment against bytes 36:68 of the header at the attested
  height.  Headers, checkpoint and chain profile are the verifier's
  trust roots, pinned out of band exactly as in
  ``production_verifier.py``; nothing in the bundle or the sidecar
  can supply them, and a partial set is a configuration error, never
  a silently weaker verdict.

Why a module beside ``production_verifier.py`` rather than inside
it: the CLI imports the production verifier's strict JSON parser,
so the production verifier importing the CLI's bundle loaders would
be a cycle, and copying those loaders would be two strict readers
waiting to disagree.  ``production_verifier.py verify-signed`` is
the entry point; it loads this module when that command runs.  The
FE3 freeze (``mail_canonical.py``, ``merkle_demo.py``) and the
section-8 issuance bundle are untouched: that bundle still carries
FE3, whose attachment names and types are unbound, and this module
does not pretend otherwise.  What changed is that the strict
verifier now also consumes the CLI's FE4 bundle and its sidecar.

FE4 only, deliberately.  A CLI bundle declaring FE3 is rejected
here rather than verified under the weaker binding -- that is the
downgrade a presenter would want, the same signed bytes exhibited
with a renamed attachment -- and a bundle relabelled either way
fails, because the digest tags differ and the signature is over
the digest.  FE3 CLI bundles still verify exactly as before in
``cronohash.py verify``, with their limits said there; strictness
here removes no old reading, it refuses to call the weaker one
strict.

The verifier's own headers: where they come from, and coverage.
``headers`` is the parsed SPV header file of
``production_verifier.parse_headers_file`` -- a JSON list of
``{"height", "header_hex"}``, 80 raw bytes each, exported from the
verifier's own node (``getblockheader <hash> false`` per height, or
its header sync) or another source the verifier itself chose and
cross-checked, never from the presenter or a calendar.  This module
never fetches headers.  To check an attestation at height ``h`` the
file must cover, consecutively, the whole span from the checkpoint
to ``h - 10`` through ``h + 6`` (the median-time window and the
same six confirmations the section-8 path waits for, ``K_A``), plus
the first block of the previous difficulty period for any
2016-block boundary inside that span, because a retarget whose
period start was not supplied is uncheckable.  Updating is
therefore appending newer headers (and moving the checkpoint to a
tip the verifier knows) -- old attestations stay checkable as long
as their span is kept.  An attestation whose block is outside that
coverage, or not yet six blocks deep in it, is reported
present-but-unchecked, in those words: not a failure of the
message, and not proof of time.  Headers that cover the span but
are not one linked, worked, schedule-conforming chain continuous
with the checkpoint are a verifier-configuration error -- they are
the verifier's own input, so their inconsistency is its operator's
to fix, not a verdict about the presenter.  An attestation inside
coverage whose replayed commitment is not that block's Merkle root
is false evidence, and rejects: it is not displayed beside an OK.
(The honest cost: a calendar path into a block later reorganised
out of the verifier's chain reads false here.  Re-upgrade the
receipt, or judge the signature alone with ``--no-anchor``; a
verifier that quietly ignored a false attestation because another
calendar told the truth would be shopping among exhibits.)

What a checked anchor proves, and the line it does not cross: the
signature-bound leaf existed **no later than** that block.  The
block height is the hard bound; the header stamp is miner-chosen,
accurate only to hours, so the raw block time and the
confirmation-delayed median time are reported as readings with
slop, never as the instant of signing.  The CLI anchor carries no
freshness commitment, so the bound is one-sided -- the content may
have existed any time before -- and it is not the section-8
issuance window.  Pending is a calendar promise, never proof.
Possession of the key is never which person held it, and nothing
here proves sending, delivery, or that the From header tells the
truth.  Every verdict carries ``proved`` and ``not_proved`` lists
saying so, because a verdict that needs a footnote elsewhere will
be quoted without it.

Usage (through the production verifier):

    python3 production_verifier.py verify-signed \
        --message message.eml --bundle message.eml.cronohash.json \
        [--public-key <64 hex>] \
        [--headers headers.json --checkpoint <height>:<64 hex> \
         --chain bitcoin] [--require-checked-anchor]

Exit codes: 0 = verified, 1 = rejected (JSON verdict on stdout),
2 = verifier-configuration / usage error (no verdict).
"""

import bisect
import json
import sys
from pathlib import Path

import cronohash
import ots_anchor
from merkle_demo import (
    DIFFICULTY_ADJUSTMENT_INTERVAL,
    K_A_REFERENCE,
    anchor_time,
    author_verify_ed25519,
    compact_target,
    header_at,
    median_time_past,
    verify_difficulty_schedule,
    verify_header_chain,
    verify_header_pow,
)
from production_verifier import (
    CHAIN_POW_LIMIT_BITS,
    VerifierConfigError,
)

# Headers before the attested block that the median-time readings
# and BIP 113 need, and confirmations past it before the anchor is
# read: the section-8 path's own numbers, not new ones.
_HEADERS_BEFORE = 10
_CONFIRMATIONS = K_A_REFERENCE

_ALWAYS_NOT_PROVED = [
    "which person held the key: possession is not identity, and a "
    "copied or stolen key signs just as well",
    "that the message was sent or received, or that the From "
    "header tells the truth",
    "anything outside FE4's covered set: uncovered headers such "
    "as Reply-To, unknown part headers, preamble and epilogue, "
    "remote content, and how a reader renders the message",
]


def _verdict(ok, reason, **fields):
    verdict = {"ok": ok, "reason": reason,
               "hash_format": "FE4",
               "signature_checked": False,
               "summary_checked": False,
               "pinned_public_key_checked": False,
               "anchor": {"state": "none", "time_proved": False,
                          "attestations": []},
               "proved": [], "not_proved": list(_ALWAYS_NOT_PROVED)}
    verdict.update(fields)
    return verdict


def _chain_profile(headers, checkpoint, chain_name, pow_limit_bits):
    """The verifier's trust roots: all of them, or none of them.

    Returns (pow_limit_bits, pow_max_target), or (None, None) when
    no headers were supplied at all.  A checkpoint or chain name
    without headers, or headers without a checkpoint, raises: a
    trust root supplied and silently unused would read as a check
    that never ran, and headers with no checkpoint are a chain
    somebody chose, not the chain the verifier meant.
    """
    if headers is None:
        if checkpoint is not None or chain_name is not None \
                or pow_limit_bits is not None:
            raise VerifierConfigError(
                "a checkpoint, chain or PoW limit was supplied "
                "without the verifier's own headers; trust roots "
                "are all-or-none, never silently unused")
        return None, None
    if not isinstance(headers, list) or not headers:
        raise VerifierConfigError(
            "the verifier's own header list is empty")
    if checkpoint is None:
        raise VerifierConfigError(
            "headers without a checkpoint (height, block hash) "
            "from the verifier's own source prove no chain "
            "identity; supply both or neither")
    if not isinstance(chain_name, str) or not chain_name:
        raise VerifierConfigError(
            "expected chain name is required with headers")
    if not isinstance(checkpoint, (tuple, list)) \
            or len(checkpoint) != 2 \
            or not isinstance(checkpoint[0], int) \
            or isinstance(checkpoint[0], bool) \
            or checkpoint[0] < 0 \
            or not isinstance(checkpoint[1], bytes) \
            or len(checkpoint[1]) != 32:
        raise VerifierConfigError(
            "checkpoint must be a (height, 32-byte block hash) pair "
            "from the verifier's own source")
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
    return pow_limit_bits, pow_max_target


class _HeaderIndex:
    """The verifier's own headers, read once per verification.

    Round 210.  Attestations are presenter text -- a fork entry
    in a 64 KiB proof is some eleven bytes, and calendar entries
    in a receipt are not counted at all -- but every Bitcoin
    attestation used to re-read the verifier's whole header file
    (the height set, a sort, three chain checks each scanning
    the list whole before scoping it, then the header and median
    lookups) and re-hash its whole checkpoint span.  Measured in
    CPU seconds on a shared machine: 200 identical attestations
    over a 1,897-header span cost 8.6 s, 200 distinct heights
    4.6 s, and 50 attestations at a small span beside 101,901
    own headers 7.4 s -- the presenter chose the multiplier, the
    verifier's own file chose the rest, and a proof inside the
    cap carries thousands of attestations.

    So the file is indexed once, coverage is a bisection, the
    chain checks are handed only the headers they can read (the
    span, the eleven predecessors the chain check's median
    windows reach, and a difficulty boundary's period start),
    and a check that has passed over a span is not run again
    over any span inside it.  `verify_signed_bundle` also names
    the union of the covered spans it is about to judge -- every
    span contains the checkpoint, so the union is one span --
    and that union is tried first: when it passes, each span
    inside it passes, because the chain, work and schedule
    checks judge headers and neighbours, and a sub-span's first
    header was judged against the same predecessor either way;
    when it fails, nothing is concluded and the exact span runs,
    so a configuration error still names the span and the header
    it always named.  Headers that are not one strictly
    ascending list of integer heights -- the form the chain
    checks refuse whole -- are handed over whole, exactly as
    before, so their refusal is theirs to word.
    """

    def __init__(self, headers):
        self.headers = headers
        self.heights = {h["height"] for h in headers
                        if isinstance(h, dict)
                        and isinstance(h.get("height"), int)}
        self.well_formed = all(
            isinstance(h, dict)
            and isinstance(h.get("height"), int)
            and not isinstance(h["height"], bool)
            for h in headers) and all(
            headers[i]["height"] < headers[i + 1]["height"]
            for i in range(len(headers) - 1))
        self.sorted_heights = ([h["height"] for h in headers]
                               if self.well_formed else [])
        self.by_height = ({h["height"]: h for h in headers}
                          if self.well_formed else {})
        self.union = None       # covered spans, named by the caller
        self._union_tried = set()
        self._exact = {}        # (label, from, through) -> (ok, why)
        self._passed = {}       # label -> [(from, through, why)]

    def first_missing(self, span_from, span_through):
        """The first height of the span not held, or None."""
        if not self.well_formed:
            present = sorted(h for h in self.heights
                             if span_from <= h <= span_through)
            expected = span_from
            for held in present:
                if held != expected:
                    break
                expected += 1
            return expected if expected <= span_through else None
        lo = bisect.bisect_left(self.sorted_heights, span_from)
        hi = bisect.bisect_right(self.sorted_heights, span_through)
        if hi - lo == span_through - span_from + 1:
            return None
        # Heights are unique and ascending, so the held prefix
        # of the span is exactly where height == span_from + i;
        # bisect that instead of walking a span a presenter can
        # ask about thousands of times.
        low, high = 0, hi - lo
        while low < high:
            mid = (low + high) // 2
            if self.sorted_heights[lo + mid] == span_from + mid:
                low = mid + 1
            else:
                high = mid
        return span_from + low

    def window(self, first, last):
        """The held headers in [first, last], or the whole list
        when it is not well formed and only the original reading
        may judge it."""
        if not self.well_formed:
            return self.headers
        lo = bisect.bisect_left(self.sorted_heights, first)
        hi = bisect.bisect_right(self.sorted_heights, last)
        return self.headers[lo:hi]

    def _relevant(self, span_from, span_through):
        if not self.well_formed:
            return self.headers
        picked = {h["height"]: h for h in
                  self.window(span_from - 11, span_through)}
        for boundary in _boundary_heights(span_from, span_through):
            start = boundary - DIFFICULTY_ADJUSTMENT_INTERVAL
            if start in self.by_height:
                picked[start] = self.by_height[start]
        return [picked[h] for h in sorted(picked)]

    def check(self, label, run, span_from, span_through):
        """One chain check over a span, once.  `run` takes the
        header list and the span and returns (ok, why), the
        merkle_demo checks' own shape."""
        for first, last, why in self._passed.get(label, ()):
            if first <= span_from and span_through <= last:
                return True, why
        if (self.union is not None and label not in self._union_tried
                and self.union != (span_from, span_through)
                and self.union[0] <= span_from
                and span_through <= self.union[1]):
            self._union_tried.add(label)
            ok, why = self._run_exact(label, run, *self.union)
            if ok:
                return True, why
            # A failed union concludes nothing about this span:
            # the bad header may sit in another attestation's
            # span, and the exact run below words any refusal.
        return self._run_exact(label, run, span_from, span_through)

    def _run_exact(self, label, run, span_from, span_through):
        key = (label, span_from, span_through)
        if key not in self._exact:
            ok, why = run(self._relevant(span_from, span_through),
                          span_from, span_through)
            self._exact[key] = (ok, why)
            if ok:
                self._passed.setdefault(label, []).append(
                    (span_from, span_through, why))
        return self._exact[key]


def _boundary_heights(span_from, span_through):
    """Difficulty boundaries inside a span, by arithmetic.

    The same heights the round-205 scan of the whole span found
    (positive multiples of the interval), without walking a
    span whose length the presenter's height chose.
    """
    interval = DIFFICULTY_ADJUSTMENT_INTERVAL
    first = max(interval,
                (span_from + interval - 1) // interval * interval)
    return range(first, span_through + 1, interval)


def _attestation_span(height, checkpoint):
    relied_from = height - _HEADERS_BEFORE
    return (relied_from, min(checkpoint[0], relied_from),
            max(checkpoint[0], height + _CONFIRMATIONS))


def _coverage(index, span_from, span_through):
    """(first missing height or None, missing period starts)."""
    missing = index.first_missing(span_from, span_through)
    if missing is not None:
        return missing, []
    return None, [
        h - DIFFICULTY_ADJUSTMENT_INTERVAL
        for h in _boundary_heights(span_from, span_through)
        if h - DIFFICULTY_ADJUSTMENT_INTERVAL not in index.heights]


def _check_bitcoin_attestation(attestation, headers, checkpoint,
                               pow_limit_bits, pow_max_target,
                               index=None):
    """One Bitcoin attestation against the verifier's own headers.

    Returns the attestation record with ``status`` one of
    ``checked``, ``present_unchecked`` (outside coverage, or not
    yet deep enough in it) or ``false`` (inside coverage, and the
    replayed commitment is not that block's Merkle root).  Own
    headers that cover the span but fail linkage, work, schedule
    or the checkpoint raise VerifierConfigError: the verifier's
    own input is inconsistent, which is no verdict about anyone
    else.  The chain, work and schedule checks are merkle_demo's,
    the FE3 path's own code, over the whole checkpoint span --
    continuity with a trusted block is evidence only if every
    header carrying it is worked (round 36).
    """
    height = attestation["height"]
    record = {"type": "bitcoin", "height": height,
              "commitment_hex": attestation["commitment_hex"],
              "calendar": attestation.get("calendar")}
    if headers is None:
        record.update(status="present_unchecked", reason=(
            "Bitcoin attestation present, block not checked: no "
            "verifier headers, checkpoint and chain were supplied, "
            "so no time is proved"))
        return record
    relied_from, span_from, span_through = _attestation_span(
        height, checkpoint)
    if index is None:
        index = _HeaderIndex(headers)
    # Coverage is measured against the headers actually held,
    # never by walking the span (adversarial code audit,
    # 2026-12-17): the attestation height is presenter-written
    # varuint, up to 2**64, and range(span_from, span_through)
    # over a height of 10**12 hung the verifier on a receipt of
    # a few hundred bytes.  Round 210 finds the first missing
    # height by bisection and the boundaries by arithmetic, so
    # asking thousands of times costs thousands of bisections,
    # not thousands of walks over the verifier's own file.  A
    # difficulty boundary inside the span is checkable only with
    # the previous period's first block; without it the schedule
    # is uncheckable, which is coverage, not a false attestation.
    missing_height, period_starts = _coverage(
        index, span_from, span_through)
    missing = [] if missing_height is None else [missing_height]
    if relied_from < 0 or missing or period_starts:
        if relied_from < 0:
            why = (f"height {height} has no {_HEADERS_BEFORE}-block "
                   "median-time window before it")
        elif missing:
            why = (f"the verifier's own headers do not cover "
                   f"{span_from}..{span_through} consecutively "
                   f"(the checkpoint span, {_HEADERS_BEFORE} blocks "
                   f"before the attestation and {_CONFIRMATIONS} "
                   f"confirmations past it); first missing height "
                   f"{missing[0]}")
        else:
            why = (f"a difficulty boundary in the span needs the "
                   f"previous period's first block at height "
                   f"{period_starts[0]}, which the verifier's "
                   "headers do not carry")
        record.update(status="present_unchecked", reason=(
            "Bitcoin attestation present but unchecked, outside "
            f"the coverage of the verifier's own headers: {why}. "
            "Not a failure of the message, and not proof of time; "
            "extend the header file and check again"))
        return record

    for label, run in (
            ("header chain", lambda held, first, last:
                verify_header_chain(held, from_height=first,
                                    through_height=last)),
            ("proof of work", lambda held, first, last:
                verify_header_pow(held, pow_max_target,
                                  from_height=first,
                                  through_height=last)),
            ("difficulty schedule", lambda held, first, last:
                verify_difficulty_schedule(
                    held, from_height=first, through_height=last,
                    pow_limit_bits=pow_limit_bits))):
        checked_ok, why = index.check(label, run, span_from,
                                      span_through)
        if not checked_ok:
            raise VerifierConfigError(
                f"the verifier's own headers fail the {label} "
                f"check over {span_from}..{span_through}: {why}; "
                "fix the header file or the chain profile -- this "
                "is no verdict about the bundle")
    checkpoint_header = header_at(
        index.window(checkpoint[0], checkpoint[0]), checkpoint[0])
    if checkpoint_header["hash"] != checkpoint[1]:
        raise VerifierConfigError(
            f"the verifier's own header at the checkpoint height "
            f"{checkpoint[0]} does not hash to the checkpoint "
            "hash; the header file and the checkpoint are not the "
            "same chain")
    header = header_at(index.window(height, height), height)
    if not ots_anchor.merkle_root_matches_header(
            attestation["commitment_hex"], header["header_bytes"]):
        record.update(status="false", reason=(
            f"the replayed commitment is not the Merkle root "
            f"(bytes 36:68) of the verifier's own header at height "
            f"{height}; the attestation is false on this chain "
            "(fabricated, or a block reorganised out of it)"))
        return record
    # Only the checked span counts (round 205, reproduced on the
    # real live-anchor vectors): headers past span_through were
    # scoped out of the chain, work and schedule checks above, so
    # counting their mere presence let twenty all-zero headers
    # turn six checked confirmations into twenty-six in the
    # verdict.  Every height in the span is present, consecutive,
    # linked and worked, so the span's own depth is the count.
    confirmations = span_through - height
    record.update(
        status="checked",
        block_hash_hex=header["hash"].hex(),
        block_time_unix=header["time"],
        median_time_past_unix=median_time_past(
            index.window(height - 10, height), height),
        delayed_anchor_time_unix=anchor_time(
            index.window(height + _CONFIRMATIONS - 10,
                         height + _CONFIRMATIONS), height),
        confirmations_in_own_headers=confirmations,
        header_chain_checked=True, header_pow_checked=True,
        difficulty_schedule_checked=True, checkpoint_checked=True,
        reason=(
            f"the replayed commitment is the Merkle root of the "
            f"verifier's own header at height {height}, in one "
            "linked, worked, schedule-conforming chain continuous "
            "with the verifier's checkpoint: the signature-bound "
            f"leaf existed no later than block {height}. The "
            "height is the hard bound; the header stamp is "
            "miner-chosen and accurate only to hours, so the "
            "times here carry block-stamp slop and none of them "
            "is the instant of signing"))
    return record


def verify_signed_bundle(message_path, bundle_path, *,
                         anchor_path=None, no_anchor=False,
                         headers=None, pinned_public_key=None,
                         checkpoint=None, chain_name=None,
                         pow_limit_bits=None,
                         require_checked_anchor=False) -> dict:
    """Verify one CLI-signed FE4 message, strictly, offline.

    ``headers`` is ``production_verifier.parse_headers_file`` output
    or None; ``checkpoint`` a (height, hash) pair; both, with
    ``chain_name``, or neither.  ``pinned_public_key`` (32 bytes)
    is the key the verifier obtained another way; without it the
    verdict says the bundle's own key was used.  Configuration
    problems raise VerifierConfigError; everything the presenter
    supplied that does not check out is a rejection verdict.
    ``require_checked_anchor`` makes anything short of a
    header-checked Bitcoin attestation -- no receipt, pending,
    present-but-unchecked -- a rejection, for a verifier who came
    for the time bound and must not be handed a signature instead.
    """
    pow_limit_bits, pow_max_target = _chain_profile(
        headers, checkpoint, chain_name, pow_limit_bits)
    if pinned_public_key is not None and (
            not isinstance(pinned_public_key, bytes)
            or len(pinned_public_key) != 32):
        raise VerifierConfigError(
            "pinned public key must be 32 bytes, obtained by the "
            "verifier another way")
    raw = Path(message_path).read_bytes()
    try:
        bundle = cronohash.load_bundle(bundle_path)
        digest, salt, public, signature = cronohash.bundle_crypto(bundle)
    except cronohash.CliError as exc:
        return _verdict(False, f"malformed bundle: {exc}")
    if bundle["hash_format"] != "FE4":
        return _verdict(False, (
            f"the bundle declares {bundle['hash_format']}, and the "
            "strict signed verifier accepts FE4 only: FE3 binds no "
            "attachment names, types or dispositions, so verifying "
            "it here would be the downgrade a presenter wants -- "
            "the same bytes exhibited renamed, under a strict "
            "verdict. cronohash.py verify still reads it, with "
            "those limits said there"))
    if pinned_public_key is not None and pinned_public_key != public:
        return _verdict(False, (
            "the bundle was signed with a different key than the "
            "one the verifier pinned out of band"),
            digest_hex=digest.hex(), public_key_hex=public.hex())
    try:
        summary, recomputed = cronohash.summary_and_digest(
            raw, "FE4", salt)
    except ValueError as exc:
        return _verdict(False, (
            f"the message has no FE4 form, so nothing in the bundle "
            f"can match it: {exc}"))
    if recomputed != digest:
        return _verdict(False, (
            "the message does not match the signed FE4 digest: "
            "something FE4 binds -- the body, a covered header, an "
            "attachment's bytes, name, type, disposition or order, "
            "or the MIME structure -- is different from what was "
            "signed (a bundle relabelled from another format fails "
            "here too; the digest tags differ)"),
            digest_hex=digest.hex(), public_key_hex=public.hex(),
            summary=summary)
    if not author_verify_ed25519(public, digest, signature):
        return _verdict(False, (
            "the FE4 digest matches, but the signature over it does "
            "not verify under the bundle's public key"),
            digest_hex=digest.hex(), public_key_hex=public.hex())
    if summary != bundle["summary"]:
        return _verdict(False, (
            "the signature verifies, but the bundle's readable "
            "summary is not the summary of this message; the "
            "unsigned summary was altered after signing and is not "
            "exhibited under an OK"),
            digest_hex=digest.hex(), public_key_hex=public.hex())

    verdict = _verdict(
        True, "the FE4 signature verifies",
        signature_checked=True, summary_checked=True,
        pinned_public_key_checked=pinned_public_key is not None,
        digest_hex=digest.hex(), public_key_hex=public.hex(),
        summary=summary,
        signer_clock_claim_utc=bundle["signer_clock_claim_utc"],
        proved=[
            "whoever held the private key for this public key "
            "signed exactly this canonical FE4 content -- body, "
            "covered headers, and every part's bytes, name, type, "
            "disposition and order",
            "the bundle's readable summary is the summary of this "
            "message, recomputed, not trusted"])
    if pinned_public_key is None:
        verdict["not_proved"].append(
            "that this is the key you mean: no public key was "
            "pinned, so the bundle is consistent with the key "
            "inside it; compare the fingerprint with one obtained "
            "another way")
    else:
        verdict["proved"].append(
            "the signing key is the key the verifier pinned out "
            "of band -- which key, never which person")

    path = None
    if not no_anchor:
        path = (Path(anchor_path) if anchor_path
                else cronohash.default_anchor_path(bundle_path))
        if anchor_path and not path.exists():
            raise VerifierConfigError(
                f"anchor receipt not found: {path}")
        if not path.exists():
            path = None
    if path is None:
        verdict["not_proved"].append(
            "when it was signed: the date written in the bundle "
            "is not signed -- anyone holding the file can change "
            "it, and at most it was the signer's clock -- and "
            "without an anchor there is no proof of time")
    else:
        try:
            _receipt, receipt_verdict = cronohash.load_anchor(
                path, digest, signature)
        except cronohash.CliError as exc:
            verdict.update(ok=False, reason=(
                "the signature itself verifies, but the anchor "
                f"presented with it does not: {exc}"))
            verdict["anchor"] = {"state": "invalid",
                                 "time_proved": False,
                                 "attestations": [],
                                 "receipt": str(path)}
            return verdict
        if receipt_verdict["state"] in ("invalid",
                                        "no_known_attestation") or any(
                c["state"] == "invalid"
                for c in receipt_verdict["calendars"]):
            verdict.update(ok=False, reason=(
                "the signature itself verifies, but the anchor "
                f"receipt {path} is {receipt_verdict['state']} with "
                "a broken or empty proof in it, so it is not "
                "displayed beside an OK"))
            verdict["anchor"] = {"state": "invalid",
                                 "time_proved": False,
                                 "attestations": [],
                                 "receipt": str(path)}
            return verdict
        # Every attestation, judged from replayed proof bytes only:
        # a receipt edited to claim "anchored" gains nothing, here
        # or in ots_anchor.status.  Round 210: the own headers are
        # indexed once for the whole receipt, and the union of the
        # covered checkpoint spans is named up front, so thousands
        # of forked attestations cost one chain reading, not one
        # per fork (see _HeaderIndex; a failed union concludes
        # nothing and each exact span still words its own refusal).
        index = _HeaderIndex(headers) if headers is not None else None
        if index is not None:
            covered = []
            for calendar in receipt_verdict["calendars"]:
                for attestation in calendar["attestations"]:
                    if attestation["type"] != "bitcoin":
                        continue
                    relied, first, last = _attestation_span(
                        attestation["height"], checkpoint)
                    missing, starts = _coverage(index, first, last)
                    if relied >= 0 and missing is None and not starts:
                        covered.append((first, last))
            if covered:
                index.union = (min(first for first, _ in covered),
                               max(last for _, last in covered))
        records = []
        for calendar in receipt_verdict["calendars"]:
            for attestation in calendar["attestations"]:
                attestation = dict(attestation,
                                   calendar=calendar["calendar"])
                if attestation["type"] == "bitcoin":
                    records.append(_check_bitcoin_attestation(
                        attestation, headers, checkpoint,
                        pow_limit_bits, pow_max_target, index=index))
                elif attestation["type"] == "pending":
                    records.append({
                        "type": "pending",
                        "calendar": calendar["calendar"],
                        "status": "pending",
                        "reason": "a calendar promise, unsigned, "
                                  "not proof of time"})
                else:
                    records.append({
                        "type": attestation["type"],
                        "calendar": calendar["calendar"],
                        "status": "present_unchecked",
                        "reason": "no verifier here checks this "
                                  "attestation kind; it counts for "
                                  "nothing"})
        checked = [r for r in records if r["status"] == "checked"]
        false = [r for r in records if r["status"] == "false"]
        state = ("bitcoin_attestation_false" if false else
                 "bitcoin_checked" if checked else
                 "bitcoin_present_unchecked" if any(
                     r["type"] == "bitcoin" for r in records) else
                 "pending" if any(r["status"] == "pending"
                                  for r in records) else
                 "present_unchecked")
        verdict["anchor"] = {
            "state": state, "time_proved": bool(checked) and not false,
            "receipt": str(path), "attestations": records,
            "chain": chain_name,
            "independent_groups_answered":
                receipt_verdict["independent_groups_answered"]}
        if false:
            verdict.update(ok=False, reason=(
                "the signature itself verifies, but a Bitcoin "
                "attestation presented with it is false against "
                "the verifier's own headers: "
                + "; ".join(r["reason"] for r in false)))
            return verdict
        if checked:
            best = min(checked, key=lambda r: r["height"])
            verdict["proved"].append(
                "the signature-bound leaf SHA-256(digest || "
                f"signature) existed no later than block "
                f"{best['height']} of the verifier's own checked "
                "chain -- one-sided, with block-stamp slop in any "
                "time reading of that block")
            verdict["not_proved"].append(
                "any earlier bound or instant: the CLI anchor "
                "carries no freshness commitment, so the content "
                "may have existed any time before that block; this "
                "is not the section-8 issuance window, and the "
                "unsigned date written in the bundle stays "
                "unproved -- anyone holding the file can change "
                "it")
        elif state == "pending":
            verdict["not_proved"].append(
                "when it was signed: a pending calendar promise is "
                "not proof of time, however the receipt is labelled")
        else:
            verdict["not_proved"].append(
                "when it was signed, yet: the Bitcoin attestation "
                "is present but unchecked (see the anchor records); "
                "no time is proved until the verifier's own headers "
                "cover and confirm it")

    if require_checked_anchor and not verdict["anchor"]["time_proved"]:
        verdict.update(ok=False, reason=(
            "a header-checked anchor was required and the anchor "
            f"state is {verdict['anchor']['state']}: the signature "
            "verifies, but no time bound is proved, and a promise "
            "or an unchecked attestation is not one"))
    return verdict


def run_verify_signed_cli(args) -> int:
    """``production_verifier.py verify-signed``, parsed there.

    Exit codes as the FE3 command: 0 verified, 1 rejected with the
    JSON verdict on stdout, 2 configuration error with no verdict.
    """
    from production_verifier import (  # the FE3 command's own readers
        _canonical_hex_bytes, _parse_checkpoint, parse_headers_file,
        parse_strict_json)
    try:
        pinned = None
        if args.public_key:
            pinned = _canonical_hex_bytes(args.public_key, 32)
            if pinned is None:
                raise VerifierConfigError(
                    "--public-key is not canonical 32-byte hex")
        checkpoint = (_parse_checkpoint(args.checkpoint)
                      if args.checkpoint else None)
        pow_limit_bits = None
        if args.pow_limit_bits is not None:
            try:
                pow_limit_bits = int(args.pow_limit_bits, 0)
            except ValueError:
                raise VerifierConfigError(
                    "--pow-limit-bits is not an integer")
        headers = None
        if args.headers:
            try:
                with open(args.headers, encoding="utf-8") as handle:
                    headers = parse_headers_file(
                        parse_strict_json(handle.read()))
            except ValueError as error:
                raise VerifierConfigError(
                    f"cannot parse headers file: {error}") from error
        for label, given in (("message", args.message),
                             ("bundle", args.bundle)):
            if not Path(given).is_file():
                raise VerifierConfigError(f"{label} not found: {given}")
        verdict = verify_signed_bundle(
            args.message, args.bundle, anchor_path=args.anchor,
            no_anchor=args.no_anchor, headers=headers,
            pinned_public_key=pinned, checkpoint=checkpoint,
            chain_name=args.chain, pow_limit_bits=pow_limit_bits,
            require_checked_anchor=args.require_checked_anchor)
    except VerifierConfigError as error:
        print(f"verifier configuration error: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"verifier configuration error: cannot read input: "
              f"{error}", file=sys.stderr)
        return 2
    # ASCII-escaped, like the production verifier's verdict, and
    # deliberately not ensure_ascii=False (round 200): a receipt's
    # calendar label is presenter-written, and JSON alone escapes
    # only controls and newlines -- a bidi override or U+2028 in
    # the label would otherwise reach the terminal raw, inside a
    # real verdict, and reorder or break its lines.  A JSON reader
    # decodes the escapes; a terminal never obeys them.
    print(json.dumps(verdict, indent=2, sort_keys=True))
    return 0 if verdict["ok"] else 1
