#!/usr/bin/env python3
"""Fetch real Bitcoin Signet block headers for CronoHash §8 test vectors.

Same approach as `fetch_real_headers.py` (mainnet), but against the
Signet chain — the chain the live §8 issuance lab will actually use
(PLANO GARGALOS §2: the Signet environment unlocks the live anchor
for this project and the SATD/SFD/Mirror prototypes). Reads public,
no-auth data from the blockstream.info Esplora API for Signet and
writes a static vector file
(proof-of-concept/test-vectors/signet-headers-YYYY-MM-DD.json) that
the offline tests load. No node, no wallet, no money, no broadcast:
this only reads headers that are already public.

Why Signet vectors, when mainnet vectors already exist (research
round 8)? The §8 reference window ("about one to two hours") assumes
mainnet's roughly 10-minute blocks. Signet's block production is
burstier — blocks are signed by a signer and can arrive seconds
apart or after long gaps — so the same G_max = 6 blocks spans a very
different wall-clock width, and MTP lags real time by a different
amount. The tests must check the §8 math on the chain the lab will
actually anchor on, not only on mainnet. This file fetches those
headers; `test_signet_vectors.py` runs the §8 verification on them.

Endpoints used (blockstream.info Esplora API, Signet, public, no auth):
  GET /signet/api/blocks/tip/height   -> current tip height (plain text)
  GET /signet/api/blocks/:startHeight -> 10 blocks counting down from
      :startHeight, each with id, height, version, timestamp,
      merkle_root, previousblockhash, mediantime, bits, nonce.

Each fetched block is verified before it is saved: the 80-byte header
is *reconstructed* from the JSON fields and double-SHA-256 of the
reconstruction, byte-reversed, must equal the block id — so the vector
file is self-authenticating and does not need the API to be trusted
afterwards.

Usage:
    python3 fetch_signet_headers.py [--count N] [--end-offset N]
    (defaults: 40 blocks ending 10 blocks behind the tip, so every
    block in the window is buried under at least 10 confirmations)
"""

import argparse
import hashlib
import json
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

BASE = "https://blockstream.info/signet/api"
USER_AGENT = "forensic-email-research/1.0 (read-only Signet header fetch)"


def get(url: str) -> bytes:
    """GET with a few retries on 429/5xx (public API rate limits)."""
    last_error = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=30) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"{url} -> HTTP {resp.status}")
                return resp.read()
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code in (429, 500, 502, 503) and attempt < 3:
                time.sleep(30 * (attempt + 1))
                continue
            raise
        except (TimeoutError, urllib.error.URLError) as exc:
            last_error = exc
            if attempt < 3:
                time.sleep(10 * (attempt + 1))
                continue
            raise
    raise last_error  # pragma: no cover - unreachable


def reconstruct_header(block: dict) -> bytes:
    """Rebuild the 80-byte header from the API's JSON fields.

    Wire format (all integers little-endian; hashes stored
    little-endian, i.e. the reverse of their display hex):
      version (4) | prev hash (32) | merkle root (32) | time (4)
      | bits (4) | nonce (4)
    """
    return (
        block["version"].to_bytes(4, "little")
        + bytes.fromhex(block["previousblockhash"])[::-1]
        + bytes.fromhex(block["merkle_root"])[::-1]
        + block["timestamp"].to_bytes(4, "little")
        + block["bits"].to_bytes(4, "little")
        + block["nonce"].to_bytes(4, "little")
    )


def verify_block(block: dict) -> dict:
    """Check the block hash against the reconstructed header; return the vector entry."""
    header = reconstruct_header(block)
    assert len(header) == 80
    block_hash = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()
    assert block_hash == block["id"], (
        f"hash mismatch at height {block['height']}: "
        f"reconstructed {block_hash}, API says {block['id']}")
    return {
        "height": block["height"],
        "hash": block["id"],
        "time": block["timestamp"],
        "prev_hash": block["previousblockhash"],
        "merkle_root": block["merkle_root"],
        "mediantime": block["mediantime"],
        "version": block["version"],
        "bits": block["bits"],
        "nonce": block["nonce"],
        "header_hex": header.hex(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=40)
    parser.add_argument("--end-offset", type=int, default=10,
                        help="blocks behind the tip the window ends at")
    args = parser.parse_args()

    tip = int(get(f"{BASE}/blocks/tip/height").decode().strip())
    end = tip - args.end_offset
    start = end - args.count + 1
    print(f"Signet tip height {tip}; fetching blocks {start}..{end} ({args.count} blocks)")

    # /api/blocks/:startHeight returns 10 blocks counting down.
    raw_blocks = []
    cursor = end
    while cursor >= start:
        page = json.loads(get(f"{BASE}/blocks/{cursor}"))
        raw_blocks.extend(page)
        cursor = page[-1]["height"] - 1
        time.sleep(1)  # be polite to the public API (rate limits apply)
    raw_blocks = [b for b in raw_blocks if start <= b["height"] <= end]
    raw_blocks.sort(key=lambda b: b["height"])
    assert len(raw_blocks) == args.count, (
        f"expected {args.count} blocks, got {len(raw_blocks)}")

    blocks = [verify_block(b) for b in raw_blocks]
    print(f"all {len(blocks)} block hashes verified against reconstructed headers")

    # Sanity: the window must chain (each prev_hash == previous hash).
    for prev, cur in zip(blocks, blocks[1:]):
        assert cur["prev_hash"] == prev["hash"], f"chain break at {cur['height']}"
    print("chain linkage verified (each prev_hash == previous block hash)")

    fetched_at = datetime.now(timezone.utc).isoformat()
    out_dir = Path(__file__).resolve().parent / "test-vectors"
    out_dir.mkdir(exist_ok=True)
    out_path = out_dir / f"signet-headers-{fetched_at[:10]}.json"
    payload = {
        "source": "blockstream.info Esplora API, Signet (public, no auth)",
        "chain": "signet",
        "fetched_at": fetched_at,
        "tip_height_at_fetch": tip,
        "note": ("Real Signet headers. Tests load this file offline; no "
                 "network is needed to run them. header_hex is the "
                 "80-byte header reconstructed from the API fields and "
                 "verified: double-SHA-256 of it equals the block hash. "
                 "mediantime is Bitcoin Core's own median-time-past for "
                 "each block, reported by the API — the tests cross-check "
                 "the PoC's MTP computation against it."),
        "blocks": blocks,
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"wrote {out_path} ({len(blocks)} blocks)")

    # Report what real timestamp behaviour the window contains.
    gaps = [b["time"] - p["time"] for p, b in zip(blocks, blocks[1:])]
    non_mono = [(b["height"], b["time"] - p["time"])
                for p, b in zip(blocks, blocks[1:]) if b["time"] < p["time"]]
    print(f"block-time gaps: min {min(gaps)} s, max {max(gaps)} s, "
          f"mean {sum(gaps) // len(gaps)} s (window spans "
          f"{blocks[-1]['time'] - blocks[0]['time']} s over {len(blocks) - 1} gaps)")
    print(f"non-monotonic timestamps (block time < previous block time): "
          f"{len(non_mono)}: {non_mono}")
    lags = [b["time"] - b["mediantime"] for b in blocks]
    print(f"MTP lag behind raw block time: min {min(lags)} s, "
          f"max {max(lags)} s, mean {sum(lags) // len(lags)} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
