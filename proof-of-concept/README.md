# Proof of concept — Merkle-tree anchoring demo

Dependency-free Python (standard library only).

## What it proves

The *mechanism* of Pillars B and D of the proposal:

1. A salted hash binds a message (body + headers + attachments) to a fingerprint that reveals nothing and changes completely if one byte changes.
2. A signature over that hash binds the author to the fingerprint.
3. A Merkle tree aggregates many signature-bound message leaves (and receipt hashes) into a single 32-byte root. A message leaf is `SHA-256(H || sig)`, not the raw hash: the anchor then proves the *signature* existed no later than the anchor time, so a key obtained later cannot backdate a signature into the batch.
4. A logarithmic-size inclusion proof lets anyone verify that a given hash was in the batch that produced the root.
5. In production, that root — and only that root — is anchored in a public timechain (Bitcoin via OpenTimestamps). This demo prints the root instead of broadcasting a transaction.
6. A simulated timechain anchor records the root with a block time on an *external public blockchain* (Bitcoin in the demo). An anchor on a provider-operated chain is rejected even with a valid Merkle proof: the chain must be external to every party that could forge the email. A claimed send time `S` is consistent iff `S <= anchor time A` and is refuted iff `S > A`: the anchor proves the hash existed **no later than** `A`, within the anchor period (10 minutes in the reference design) — not to the exact second. A tampered message fails the anchored verification, and a late claim is refuted.
7. The CronoHash issuance form (`HASH_TIME_BINDING.md` §8): at issuance the issuer reads the latest block hash `B_F` and commits to it in the hash (`H = SHA-256(canonical || B_F || salt)`), so the signed form cannot predate block `h_F`; the anchor must follow within the published maximum gap `G_max` (reference: 6 blocks); verification reports the issuance window `[F, A]`, where `F` is the median-time-past at `h_F` and `A` is the confirmation-delayed anchor time — the median-time-past at `h_A + K_A` (reference `K_A` = 6), not the anchor block's raw timestamp — about one to two hours wide in the reference configuration, not minutes. "Median-time-past at height h" means the median of the timestamps of the 11 blocks ending at h (h itself and the 10 before it) — exactly the `mediantime` Bitcoin Core reports for that block. A backdated claim ("from 2010", anchored in 2026) fails issuance verification even though it passes the basic `S <= A` test; an anchor past `G_max` or a forged freshness hash is likewise rejected; and an honest bundle whose anchor block was stamped an hour low still verifies, because one low stamp moves the 11-block median by at most one block interval. The chain is simulated (a list of headers with chained hashes); a production verifier reads real headers from its own node or an SPV header chain. The §8 math is also checked against real mainnet headers: `test-vectors/real-headers-2026-12-10.json` holds 40 consecutive real blocks (979535..979574), fetched read-only from the public blockstream.info Esplora API (`fetch_real_headers.py`); `test_real_chain_vectors.py` runs the full issuance verification on them (window 115 minutes on real timestamps) and cross-checks the PoC's median-time-past against Core's `mediantime` for the same blocks — the check that caught the round-8 off-by-one between the two median definitions. It is also checked against real **Signet** headers — the chain the live-issuance lab will use: `test-vectors/signet-headers-2026-12-11.json` holds 40 consecutive real Signet blocks (334609..334648), fetched read-only from the public blockstream.info Signet Esplora API (`fetch_signet_headers.py`); `test_signet_vectors.py` runs the full issuance verification on them. Signet is burstier than mainnet (gaps 4 s–1800 s, mean 640 s), so the same `G_max` = 6 gives a wider window there — 8145 s (136 min) for the pinned case, 7063–9660 s across the file — and the freshness record now names its chain, so a Signet freshness record paired with a mainnet anchor is rejected as a chain mismatch. A live Signet anchor (real OP_RETURN, real confirmation wait) has not been run yet: the local Signet node cannot sync in this sandbox and the wallets hold no test coins — see the research log for round 9. Research round 10 (2026-12-11) measured the sustained low-stamp skew inside the consensus rules: the PoC now checks the BIP 113 timestamp rule (`block_time_valid`, `chain_time_valid`) and models the skew at the lowest stamp consensus accepts (`skew_chain_minimum_legal`) — minimum-legal stamping freezes the median (~1 s per block), both frozen real header windows pass the BIP 113 check, and the false-rejection threshold is pinned in the simulated geometry (a skew starting one block before the anchor false-rejects an honest bundle; a skew starting at the anchor still verifies by 6 s). That round also corrected round 7: its flat -7200 s shift builds a chain Bitcoin would reject (its first 6 restamped blocks violate BIP 113). Research round 11 (2026-12-11) ran the same experiment on the frozen real header windows (`minimum_legal_skew_outcomes`): 29 minimum-legal stamps advance the median 9 s on both mainnet and Signet (honest: 12,388 s and 20,931 s), and the threshold is geometry, not invariant — it depends on where `S` sits relative to the freshness block's raw stamp, and a skew starting after the anchor block can still false-reject the issuance form while the basic timestamp survives.

## What it does NOT prove

- It does not implement a real signature algorithm: Python's standard library has no Ed25519, so the demo uses HMAC with a device key as an explicit *stand-in* for a hardware-key signature. The binding (sign over H) is what is demonstrated.
- It does not broadcast to Bitcoin, run a mail server, or implement SMTP.
- It does not prove the exact minute of sending. The anchor proves existence no later than the block time; the send time is bounded by the anchor window, not pinned to a second. In the issuance form the window `[F, A]` is about one to two hours wide in the reference configuration, and the verifier reports the window, not an instant.
- It does not prove the deployment is secure. It proves the mathematics of the Merkle layer works.

## Run

```bash
python3 merkle_demo.py
python3 run_tests.py          # 71 tests, standard library only
```

`run_tests.py` is the test runner: pytest is not installed in this
environment, and `python3 -m unittest` silently runs zero of these
function-style tests, so the runner discovers every `test_*.py` here
and calls each `test_*` function directly (non-zero exit on failure).
`fetch_real_headers.py` re-fetches the real mainnet header test vectors
and `fetch_signet_headers.py` the real Signet ones (read-only, public
blockstream.info Esplora API, no node or wallet).
