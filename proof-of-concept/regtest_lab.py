#!/usr/bin/env python3
"""Local regtest issuance/verification lab for CronoHash §8.

Round 131 (marco-primeiro, no-faucet contour): the live Signet anchor
(rounds 129-130) waits on a human faucet click, and the operator's
standing order is that no human click, faucet, account or physical
hardware may gate v1.0. This lab therefore runs the whole
issuance/verification path on a local regtest-format chain built and
mined here, stdlib only:

- Real 80-byte Bitcoin headers (version, prev hash, tx Merkle root,
  time, nBits, nonce), mined by nonce search against the regtest
  proof-of-work limit bits 0x207fffff. Headers are re-hashed from
  their raw bytes before verification, exactly as the production
  verifier reads them (`header_bytes` + PoW ceiling).
- A coinbase transaction per block paying the lab Taproot key;
  the anchor transaction spends a matured coinbase output (100-block
  maturity modelled: issuance starts only after it) into exactly one
  canonical OP_RETURN(root) output, built and Schnorr-signed by the
  same builder the Signet lab uses (`signet_lab.build_anchor_tx_taproot`).
- Issuance commits freshness at the current tip h_F (B_F inside the
  message hash), anchors at h_F+1, mines K_A confirmations past the
  anchor, and verifies with production settings:
  `require_real_anchor_tx=True`, checkpoint pinned to the lab tip
  read independently of the bundle, `expected_chain="regtest"`, and
  the regtest PoW ceiling as verifier configuration.

What this proves: §8 protocol correctness end to end -- freshness
commitment, verifiable issuance window [F, A], anchor inclusion
against re-hashed headers, and tamper rejection -- with no faucet,
no account, no external node and no human click.

What only Signet/mainnet would prove, and this lab does NOT: anchoring
in a public chain with real cost and third-party reorganization
resistance. That remains an honest post-v1.0 limit / opportunistic
item, not a v1.0 gate. This is a regtest-format chain implemented in
Python, not Bitcoin Core; consensus rules beyond header PoW, Merkle
commitment, coinbase maturity and the anchor transaction's own
validity (as the §8 verifier reads it) are modelled, not enforced by
an independent node -- stated here so the lab is never read as more
than it is.

Usage:
    python3 regtest_lab.py run     # issue + mine + verify, print verdict
"""

import hashlib
import secrets
import sys

from merkle_demo import (
    K_A_REFERENCE,
    anchor_root,
    author_sign_ed25519,
    bind_signature,
    compact_target,
    ed25519_public_key,
    freshness_record,
    merkle_proof,
    merkle_root,
    message_hash,
    parse_bitcoin_transaction,
    parse_block_header,
    tx_merkle_branch,
    tx_merkle_root,
    verify_issued_bundle,
)
from signet_lab import build_anchor_tx_taproot, taproot_output_key

REGTEST_BITS = 0x207FFFFF  # regtest proof-of-work limit, compact form
COINBASE_SATS = 50 * 100_000_000
COINBASE_MATURITY = 100
GENESIS_TIME = 1_700_000_000
BLOCK_INTERVAL = 600

LAB_BODY = (
    "CronoHash regtest issuance lab: this message was issued against "
    "a local regtest tip and anchored in a locally mined block. Its "
    "issuance window is whatever the lab chain did, measured, not "
    "assumed."
)
LAB_HEADERS = {
    "From": "lab@example.org",
    "To": "verifier@example.org",
    "Subject": "CronoHash regtest issuance",
    "Date": "Tue, 15 Dec 2026 00:00:00 +0000",
    "Message-ID": "<regtest-lab-1@example.org>",
}


def _dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def coinbase_tx(height: int, script_pubkey: bytes) -> bytes:
    """A regtest coinbase: BIP 34 height push, one output to the lab key."""
    height_push = height.to_bytes(max(1, (height.bit_length() + 7) // 8),
                                  "little")
    script_sig = bytes([len(height_push)]) + height_push + b"crono-regtest"
    return (
        (1).to_bytes(4, "little")
        + b"\x01" + bytes(32) + (0xFFFFFFFF).to_bytes(4, "little")
        + _varint(len(script_sig)) + script_sig
        + (0xFFFFFFFF).to_bytes(4, "little")
        + b"\x01" + COINBASE_SATS.to_bytes(8, "little")
        + _varint(len(script_pubkey)) + script_pubkey
        + (0).to_bytes(4, "little"))


def mine_header(prev_hash: bytes, merkle_root_internal: bytes,
                time: int) -> bytes:
    """Mine one 80-byte header at regtest bits; return the raw bytes.

    `prev_hash` and the Merkle root arrive in display order (as this
    PoC's header dicts carry them) and are reversed into the header's
    internal order. Nonce search from 0; at regtest bits roughly half
    of all nonces meet the target, so this is a couple of hashes.
    """
    target = compact_target(REGTEST_BITS)
    for nonce in range(0x1_0000_0000):
        raw = (
            (0x20000000).to_bytes(4, "little")
            + prev_hash[::-1]
            + merkle_root_internal[::-1]
            + time.to_bytes(4, "little")
            + REGTEST_BITS.to_bytes(4, "little")
            + nonce.to_bytes(4, "little"))
        if int.from_bytes(_dsha256(raw)[::-1], "big") <= target:
            return raw
    raise RuntimeError("no nonce meets the regtest target")


class RegtestChain:
    """A local regtest-format chain: blocks of raw txs + mined headers."""

    def __init__(self, privkey: int):
        _, output_key = taproot_output_key(privkey)
        self.script_pubkey = b"\x51\x20" + output_key
        self.blocks: list[dict] = []  # {height, header_bytes, txs}

    @property
    def tip_height(self) -> int:
        return len(self.blocks) - 1

    def mine_block(self, extra_txs: list[bytes] | None = None) -> dict:
        height = len(self.blocks)
        txs = [coinbase_tx(height, self.script_pubkey)] + list(extra_txs or [])
        # Txids commit to the stripped serialization (never the
        # wtxid): the anchor tx is SegWit, the coinbase is not.
        txids = [parse_bitcoin_transaction(tx)["txid"] for tx in txs]
        root_internal = tx_merkle_root(txids)
        prev_hash = (parse_block_header(self.blocks[-1]["header_bytes"])["hash"]
                     if self.blocks else bytes(32))
        raw = mine_header(prev_hash, root_internal[::-1],
                          GENESIS_TIME + height * BLOCK_INTERVAL)
        block = {"height": height, "header_bytes": raw, "txs": txs,
                 "txids": txids}
        self.blocks.append(block)
        return block

    def headers(self) -> list[dict]:
        """Header dicts re-hashed from raw bytes, verifier-shaped."""
        out = []
        for block in self.blocks:
            parsed = parse_block_header(block["header_bytes"])
            out.append({"height": block["height"], "hash": parsed["hash"],
                        "prev_hash": parsed["prev_hash"],
                        "merkle_root": parsed["merkle_root"],
                        "time": parsed["time"],
                        "header_bytes": block["header_bytes"]})
        return out

    def mature_coinbase_utxo(self):
        """Oldest coinbase output spendable at the next block, or None."""
        for block in self.blocks:
            if self.tip_height + 1 - block["height"] >= COINBASE_MATURITY:
                txid_display = _dsha256(block["txs"][0])[::-1].hex()
                return (txid_display, 0, COINBASE_SATS)
        return None


def issue_leaf_on_regtest(make_leaf, privkey: int | None = None) -> dict:
    """Mine a local chain and anchor one caller-made leaf.

    ``make_leaf(freshness)`` returns ``(leaf, fields)``: the leaf
    to anchor, made only after the freshness record exists (so a
    digest can commit to B_F, which is the whole point), and the
    caller's own fields to carry into the result.  This is the one
    issuance path -- maturity, freshness at the tip, OP_RETURN
    anchor spending a mature coinbase at h_F+1, K_A confirmations
    -- shared by the FE3 lab below and by the bundle/2 and Lite
    issuance in acceptance_lab.py, so no format gets its own,
    slightly different chain.  One anchor per chain: the lab
    models coinbase maturity but not a UTXO set, and a second
    anchor transaction here would re-spend the same mature
    coinbase, so anything needing two anchors (a receipt anchor
    beside an issuance anchor) is not modeled by this lab and
    must not be faked by calling this twice on one chain.
    """
    privkey = privkey or int.from_bytes(secrets.token_bytes(32), "big") % (
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 - 1) + 1
    chain = RegtestChain(privkey)
    # Mine past coinbase maturity plus the MTP window, so h_F sits on
    # a chain with a spendable coinbase and 11 headers of history.
    for _ in range(COINBASE_MATURITY + 12):
        chain.mine_block()
    h_f = chain.tip_height
    freshness = freshness_record(chain.headers(), h_f, chain_name="regtest")
    leaf, fields = make_leaf(freshness)
    root = merkle_root([leaf])
    utxo = chain.mature_coinbase_utxo()
    if utxo is None:
        raise RuntimeError("no mature coinbase output to fund the anchor")
    raw_tx, txid_display, _change = build_anchor_tx_taproot(
        privkey, [utxo], root, fee_sat=500)
    anchor_block = chain.mine_block([raw_tx])
    h_a = anchor_block["height"]
    for _ in range(K_A_REFERENCE):
        chain.mine_block()
    chain_headers = chain.headers()
    anchor = anchor_root(root, block_time=chain_headers[h_a]["time"],
                         block_height=h_a, chain="regtest", external=True)
    anchor["inclusion"] = {
        "tx": raw_tx.hex(),
        "txid": bytes.fromhex(txid_display)[::-1].hex(),
        "index": 1,
        "branch": [{"sibling": s["sibling"].hex(), "is_left": s["is_left"]}
                   for s in tx_merkle_branch(anchor_block["txids"], 1)],
    }
    out = {"h_f": h_f, "h_a": h_a, "gap_blocks": h_a - h_f,
           "tip": chain.tip_height, "anchor_txid": txid_display,
           "freshness": freshness, "anchor": anchor, "leaf": leaf,
           "claimed_send_time": GENESIS_TIME + h_a * BLOCK_INTERVAL,
           "chain": chain}
    out.update(fields)
    return out


def run_lab(privkey: int | None = None, author_seed: bytes | None = None,
            body: str = LAB_BODY, headers: dict | None = None,
            attachments: list[bytes] | None = None) -> dict:
    """Issue, anchor, mine confirmations, verify in production mode."""
    author_seed = author_seed or secrets.token_bytes(32)
    headers = LAB_HEADERS if headers is None else headers
    attachments = [] if attachments is None else attachments

    def make_leaf(freshness):
        salt = secrets.token_bytes(32)
        digest = message_hash(body, headers, attachments, salt,
                              freshness_block_hash=bytes.fromhex(
                                  freshness["block_hash"]))
        signature = author_sign_ed25519(author_seed, digest)
        return bind_signature(digest, signature), {
            "salt": salt, "signature": signature, "body": body,
            "author_public_key": ed25519_public_key(author_seed),
            "headers": headers, "attachments": attachments}

    out = issue_leaf_on_regtest(make_leaf, privkey=privkey)
    chain_headers = out["chain"].headers()
    out["result"] = verify_issued_bundle(
        body, headers, attachments, out["salt"],
        ed25519_public_key(author_seed), out["signature"],
        merkle_proof([out["leaf"]], 0), out["anchor"], out["freshness"],
        out["claimed_send_time"],
        chain=chain_headers,
        require_real_anchor_tx=True,
        checkpoint=(out["tip"], chain_headers[-1]["hash"]),
        expected_chain="regtest",
        pow_max_target=compact_target(REGTEST_BITS),
        pow_limit_bits=REGTEST_BITS,
    )
    return out


def main(argv) -> int:
    if argv[1:] not in ([], ["run"]):
        print(__doc__)
        return 2
    out = run_lab()
    result = out["result"]
    print(f"regtest lab: h_F={out['h_f']} h_A={out['h_a']} "
          f"gap={out['gap_blocks']} tip={out['tip']} "
          f"anchor_txid={out['anchor_txid']}")
    print(f"verdict ok={result['ok']} window={result.get('window')} "
          f"reason={result.get('reason')}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
