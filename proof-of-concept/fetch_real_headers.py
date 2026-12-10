#!/usr/bin/env python3
"""Fetch real Bitcoin mainnet block headers for CronoHash §8 test vectors.

Reads public, no-auth data from the mempool.space REST API and writes a
static vector file (proof-of-concept/test-vectors/real-headers-YYYY-MM-DD.json)
that the offline tests load. No node, no wallet, no money, no broadcast:
this only reads headers that are already public.

Endpoints used (mempool.space REST API docs, https://mempool.space/docs/api/rest):
  GET /api/blocks/tip/height        -> current tip height (plain text)
  GET /api/block-height/:height     -> hash of the block at :height
  GET /api/v1/block/:hash           -> block JSON including `mediantime`
                                       (Bitcoin Core's own MTP) and
                                       `extras.header` (raw 80-byte header hex)

Each fetched header is verified before it is saved:
  - the 80-byte header decodes to version / prev hash / merkle root /
    time / bits / nonce, and the time field equals the JSON `timestamp`;
  - double-SHA-256 of the header, byte-reversed, equals the block id;
  - the header's prev-hash field equals the JSON `previousblockhash`,
    and the merkle-root field equals the JSON `merkle_root`.

Why this file exists: research rounds 6-7 implemented the CronoHash
issuance form (§8) against a *simulated* chain. The simulated chain
models the structure (chained hashes, regular 10-minute spacing) but
not real miner behaviour — real timestamps are irregular, sometimes
non-monotonic, and MTP lags real time by a varying amount. These
vectors let the tests check the §8 math (MTP, confirmation-delayed A,
issuance window) against real headers, including a cross-check of the
PoC's own MTP computation against the `mediantime` Bitcoin Core
reports for the same blocks.

Usage:
    python3 fetch_real_headers.py [--count N] [--end-offset N]
    (defaults: 40 blocks ending 10 blocks behind the tip, so every
    block in the window is buried under at least 10 confirmations)
"""

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE = "https://mempool.space/api"
USER_AGENT = "forensic-email-research/1.0 (read-only header fetch)"


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:
        if resp.status != 200:
            raise RuntimeError(f"{url} -> HTTP {resp.status}")
        return resp.read()


def decode_header(header_hex: str) -> dict:
    """Decode an 80-byte block header (little-endian fields)."""
    raw = bytes.fromhex(header_hex)
    if len(raw) != 80:
        raise ValueError(f"header is {len(raw)} bytes, expected 80")
    version = int.from_bytes(raw[0:4], "little")
    prev_hash = raw[4:36][::-1].hex()       # stored LE, displayed BE
    merkle_root = raw[36:68][::-1].hex()    # stored LE, displayed BE
    block_time = int.from_bytes(raw[68:72], "little")
    bits = int.from_bytes(raw[72:76], "little")
    nonce = int.from_bytes(raw[76:80], "little")
    block_hash = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
    return {
        "version": version,
        "prev_hash": prev_hash,
        "merkle_root": merkle_root,
        "time": block_time,
        "bits": bits,
        "nonce": nonce,
        "hash": block_hash,
    }


def fetch_block(height: int) -> dict:
    block_hash = get(f"{BASE}/block-height/{height}").decode().strip()
    info = json.loads(get(f"{BASE}/v1/block/{block_hash}"))
    header = decode_header(info["extras"]["header"])
    # Verify the API's own fields against the raw header bytes.
    assert header["hash"] == info["id"], f"hash mismatch at {height}"
    assert header["time"] == info["timestamp"], f"time mismatch at {height}"
    assert header["prev_hash"] == info["previousblockhash"], f"prev mismatch at {height}"
    assert header["merkle_root"] == info["merkle_root"], f"merkle mismatch at {height}"
    return {
        "height": height,
        "hash": info["id"],
        "time": info["timestamp"],
        "prev_hash": info["previousblockhash"],
        "merkle_root": info["merkle_root"],
        "mediantime": info["mediantime"],
        "header_hex": info["extras"]["header"],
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
    print(f"tip height {tip}; fetching blocks {start}..{end} ({args.count} blocks)")

    blocks = []
    for height in range(start, end + 1):
        blocks.append(fetch_block(height))
        time.sleep(0.2)  # be polite to the public API (rate limits apply)
        print(f"  {height} {blocks[-1]['hash'][:16]}… time={blocks[-1]['time']} "
              f"mediantime={blocks[-1]['mediantime']}")

    # Sanity: the window must chain (each prev_hash == previous hash).
    for prev, cur in zip(blocks, blocks[1:]):
        assert cur["prev_hash"] == prev["hash"], f"chain break at {cur['height']}"

    fetched_at = datetime.now(timezone.utc).isoformat()
    out_dir = Path(__file__).resolve().parent / "test-vectors"
    out_dir.mkdir(exist_ok=True)
    out_path = out_dir / f"real-headers-{fetched_at[:10]}.json"
    payload = {
        "source": "mempool.space REST API (public, no auth)",
        "chain": "bitcoin",
        "fetched_at": fetched_at,
        "tip_height_at_fetch": tip,
        "note": ("Real mainnet headers. Tests load this file offline; no "
                 "network is needed to run them. mediantime is Bitcoin "
                 "Core's own median-time-past for each block, reported by "
                 "the API — the tests cross-check the PoC's MTP "
                 "computation against it."),
        "blocks": blocks,
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"wrote {out_path} ({len(blocks)} blocks)")

    # Report what real timestamp behaviour the window contains.
    non_mono = [(b["height"], b["time"] - p["time"])
                for p, b in zip(blocks, blocks[1:]) if b["time"] < p["time"]]
    print(f"non-monotonic timestamps (block time < previous block time): "
          f"{len(non_mono)}: {non_mono}")
    lags = [b["time"] - b["mediantime"] for b in blocks]
    print(f"MTP lag behind raw block time: min {min(lags)} s, "
          f"max {max(lags)} s, mean {sum(lags) // len(lags)} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
