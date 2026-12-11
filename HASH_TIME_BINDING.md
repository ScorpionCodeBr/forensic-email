# CronoHash — Hash-Time Binding, the reusable layer inside Forensic Email

**Português:** [HASH_TIME_BINDING.pt-BR.md](HASH_TIME_BINDING.pt-BR.md)

> **Name — CronoHash.** *Crono* (time, from the timechain) + *Hash* (the content). CronoHash is the short, memorable name for this layer, in English and in Portuguese. Its full technical name remains **Hash-Time Binding / Vínculo Hash-Tempo**. Do not confuse it with a time-lock puzzle: a CronoHash does not delay opening, it binds a hash to a time.

## 1. What it is

**CronoHash (Hash-Time Binding)** is the named layer of this project that fuses two things into one proof:

1. a **salted cryptographic hash** of a content, and
2. a **public timechain anchor** of that hash.

In its basic form it answers one question, and one question only: **did this exact content exist no later than this public time?**

In its issuance form (§8, the CronoHash issuance window), it answers a stronger question for communications and records such as emails and certificates: **was this exact content issued inside this narrow public time window?** That stronger form is the point of the name: a CronoHash is not only a timestamped hash, it is a hash bound to time on both sides, freshness below and anchor above.

It is the core of Forensic Email (Pillars B and D of the whitepaper), extracted and named so it can be understood, attacked, and reused on its own. It is *not* a new invention, and it is *not* the whole solution to email. Both points matter, and this spec states them plainly.

## 2. What it proves — and what it does not

**It proves:**

- **Content integrity.** Recompute `H` from the content and compare it with the signed `H`: one changed byte anywhere makes the hash, the signature, and the Merkle proof all fail. The alteration is detected, not prevented.
- **Existence no later than the anchor.** The anchor proves the hash existed **no later than** the anchor time `A`. A claimed creation time `S` is consistent iff `S ≤ A` and false iff `S > A`. With the reference 10-minute anchor period and six confirmations, the provable window is on the order of one to three hours — not the exact second, and not nothing — and it widens further under fee-market congestion if the anchorer defers rather than pays (see WHITEPAPER.md §3.5 and ARCHITECTURE.md §5.7).
- **Issuance inside a narrow window — only in the CronoHash issuance form (§8).** When a freshness commitment is included at issuance and the anchor follows within the published maximum gap `G_max`, the content is proved to have been created inside the interval `[F, A]`, where `F` is the median-time-past at `h_F` and `A` is the median-time-past at `h_A + K_A` (the confirmation-delayed anchor time, reference `K_A` = 6 — not the anchor block's raw, miner-chosen timestamp; see §8.3). "Median-time-past at height h" means the median of the timestamps of the 11 blocks ending at h (h itself and the 10 before it) — exactly the `mediantime` field Bitcoin Core reports for that block. This is a window, not an exact second, and it holds only if the issuer followed the issuance protocol at the moment of sending. Without freshness (§8), there is no lower bound: any earlier `S` passes the `S ≤ A` test.

**It does not prove:**

- **Who created the content.** A hash has no author in it. Anyone can hash anything. Authorship is a separate layer (in Forensic Email: the local author signature, Pillar A). When the anchored leaf binds the signature (§3, step 3), the anchor additionally proves the *signature* existed no later than `A` — the signature's time is bounded, even though authorship itself still comes from the signature, not from the hash.
- **That the content was delivered.** Existence is not communication. Delivery is a separate layer (in Forensic Email: the signed delivery receipt, Pillar C).
- **That the content is true.** A false statement hashes just as cleanly as a true one.
- **That the content was not altered before hashing.** The hash binds the content as it was at hashing time; it says nothing about earlier drafts, coercion, or a compromised device.
- **The exact second of creation, even in the CronoHash issuance form.** §8 narrows issuance to a window `[F, A]`, typically about one to two hours in the reference configuration (see §8.3). It does not prove a single second, and it does not prove the content did not exist before `F` in some other, unanchored form. "Insofismável" in the absolute sense is not claimed: the claim is a narrow, publicly checkable window plus a high cost of forgery, not a mathematical proof of an instant.

A system that offers only Hash-Time Binding and claims to solve email is overselling. A system that solves email without it has no proof of time at all.

## 3. How it works

```
content → canonicalize → [freshness B_F, §8, issuance form only] → H = SHA-256(canonical || B_F || salt)
H → Merkle tree (batch, period T) → root R
R → external public blockchain (OP_RETURN / OpenTimestamps) → anchor A
bundle = { content, salt, H, Merkle proof, anchor record [, freshness record B_F, h_F] }
```

1. **Canonicalize** the content into a deterministic byte form (ARCHITECTURE.md §2 for email; any other application defines its own canonical form before hashing).
2. **Hash** it with a fresh 256-bit random salt: `H = SHA-256(canonical || salt)`. The salt stops dictionary attacks on short, predictable contents. The salt is not secret — it travels with the bundle. In the CronoHash issuance form (§8), the freshness block hash `B_F` is also hashed in: `H = SHA-256(canonical || B_F || salt)`, so the hash commits to the freshness block as well as to the content.
3. **Batch** the hashes of period `T` (reference: 10 minutes) into a Merkle tree; compute the root `R` (32 bytes). The root is a cryptographic commitment to every hash in the batch: no hash can be changed, added, or removed without changing `R`. For signed content, the leaf is the **signature-bound leaf** `SHA-256(H || sig)`, not the raw hash: the anchor must bind the signature's time as well as the content's, or a key obtained later could sign an old anchored hash and backdate the bundle (see ARCHITECTURE.md §5.1 and `docs/research/2026-12-09-round-03-signing-mechanism.md`).
4. **Anchor** `R` on an **external public blockchain** (mandatory — see §4). Only the root goes on-chain; no content ever does. In the issuance form, the anchor must follow the freshness block within the published maximum gap `G_max` (§8); otherwise the bundle verifies only as a basic timestamp, not as a CronoHash issuance.
5. **Verify**, offline, without any provider: recompute `H` from the content, check `H → proof → R`, check `R` is in the stated block, check the chain is external and public, and check the claimed time `S ≤ A`. In the issuance form, also verify §8: that `B_F` is a real block hash at height `h_F` on a qualifying chain, that `h_A − h_F ≤ G_max`, and that the claimed issuance time `S` lies in `[F, A]`.

## 4. The mandatory rule: the blockchain must be external and public

The hash and the time must be stored on an external public blockchain, independent of every party that could forge the content. A chain qualifies only if it is public, permissionless, append-only in practice, independent, and durable (ARCHITECTURE.md §5.4). A private or permissioned chain run by the interested party, or that party's own log, does **not** count: it is the suspect witnessing itself under another name. At least one anchor must be on such a chain; a second independent chain is recommended for high-value content. A verifier must check the chain, not just the Merkle proof — an anchor on a provider-operated chain fails verification even if the proof is valid.

## 5. Prior art — this layer is not new

Hash-Time Binding, as a primitive, is established technology, and this project claims no novelty for it:

- **Haber & Stornetta (1991)** — the original timestamping work: hash a document, link it into a chain, publish the chain so the timestamp cannot be backdated.
- **RFC 3161 (2001)** — trusted timestamping by a timestamp authority. External, but a single point of trust — which is why this design prefers a distributed timechain over a single authority.
- **OpenTimestamps (2016)** — anchoring hashes in the Bitcoin blockchain via Merkle trees; the reference implementation of §3, step 4.
- **Certificate Transparency (RFC 6962)** — the Merkle-tree transparency-log model this design borrows for the intermediate layer.

What *is* new here is not the primitive. It is the application: binding this primitive to authorship and delivery, and mapping the resulting bundle onto the rules of evidence (LEGAL.md §6), so that a court can treat the bundle as proof rather than as a technical curiosity. The CronoHash issuance form (§8) adds one further, narrow contribution on top of the primitive: a freshness commitment plus a published maximum anchor gap, which turns a one-sided "existed by `A`" proof into a two-sided issuance window `[F, A]` for communications and records. That window is a protocol rule, not a new hash function, and it is stated as such.

## 6. Reuse — the layer is not email-specific

Hash-Time Binding works for any content that can be hashed: a contract, a photograph, a public record, a source-code release, a bank snapshot. To reuse it, an application needs only three things:

1. a canonical form for its content, defined before hashing;
2. a salt per item, stored with the bundle;
3. an anchorer that batches hashes and anchors roots on an external public blockchain, returning Merkle proofs. The anchorer is an untrusted convenience (§8.4): the issuer may anchor directly, and no time claim may depend on trusting the anchorer.

Forensic Email is the first application of the layer in this project. Others in the same family of ideas — for example, time-anchored snapshots of a bank's liabilities, or timestamps for oracle data — can reuse the same layer and the same proof-of-concept code, without re-arguing the primitive.

## 7. Reference implementation

`proof-of-concept/merkle_demo.py` implements this layer: salted hash, author signature over the hash, signature-bound Merkle leaves, Merkle tree and inclusion proof, simulated timechain anchor with block time and chain, and verification of the full chain including the external-chain check and the `S ≤ A` time claim. It also implements the CronoHash issuance form (§8): freshness commitment in the hash, a simulated chain of headers with median-time-past, the `G_max` maximum-gap check, and `[F, A]` window verification, including rejection of a backdated "from 2010" claim, of an anchor past `G_max`, and of a forged freshness hash. Since research round 7 (2026-12-10), `A` is the confirmation-delayed anchor time — the median-time-past at `h_A + K_A`, reference `K_A` = 6 — not the anchor block's raw timestamp, so a single miner stamping the anchor block low cannot false-reject an honest bundle; the PoC demonstrates that case. Since research round 8 (2026-12-10), the §8 math is also checked against real Bitcoin mainnet headers: `proof-of-concept/test-vectors/real-headers-2026-12-10.json` holds 40 consecutive real blocks (979535..979574), fetched read-only from the public blockstream.info Esplora API (`fetch_real_headers.py`), each hash verified against its reconstructed 80-byte header; `test_real_chain_vectors.py` runs the full issuance verification on them (window 115 minutes on real timestamps), cross-checks the PoC's median-time-past against the `mediantime` Bitcoin Core reports for the same blocks, and verifies an honest claim on the real low-stamped anchor 979567 (stamped 316 s behind its predecessor) that the raw-timestamp rule refutes. That cross-check caught and fixed a real off-by-one in the PoC: median-time-past is the median of the 11 blocks ending at the height, inclusive — exactly Core's `mediantime` — not the median of the 11 blocks before it (see §8.3). Since research round 9 (2026-12-10), the §8 math is also checked against real Bitcoin **Signet** headers — the chain the live-issuance lab will use: `proof-of-concept/test-vectors/signet-headers-2026-12-11.json` holds 40 consecutive real Signet blocks (334609..334648), fetched read-only from the public blockstream.info Signet Esplora API (`fetch_signet_headers.py`), each hash verified against its reconstructed 80-byte header; `test_signet_vectors.py` runs the full issuance verification on them (window 8145 s / 136 min — wider than the mainnet reference, because Signet blocks are burstier; see §8.3) and cross-checks the PoC's median-time-past against the `mediantime` Core reports for the same blocks. The freshness record now names the chain it was read from (`freshness_record(..., chain_name="signet")`), so a Signet freshness record paired with a mainnet anchor is rejected as a chain mismatch. Since research round 10 (2026-12-11), the PoC also checks the BIP 113 timestamp rule itself (`block_time_valid`, `chain_time_valid` — a block's time must exceed the median of the previous 11 blocks) and models the sustained low-stamp skew at the lowest stamp consensus accepts (`skew_chain_minimum_legal`): minimum-legal stamping freezes the median (~1 s per block), both frozen real header windows pass the BIP 113 check, and the false-rejection threshold is pinned in the simulated geometry — a skew starting one block before the anchor false-rejects an honest bundle, a skew starting at the anchor still verifies by 6 s. That round also corrected round 7: its flat −7200 s shift builds a chain Bitcoin would reject (its first 6 restamped blocks violate BIP 113). Since research round 11 (2026-12-11), the same minimum-legal experiment has run on the frozen real header windows (`minimum_legal_skew_outcomes`): 29 minimum-legal stamps advance the median 9 s on both mainnet and Signet (honest medians advance 12,388 s and 20,931 s), and the round-10 threshold turns out to be geometry, not a protocol invariant — it depends on where `S` sits relative to the freshness block's raw stamp, and a skew starting after the anchor block can still false-reject the issuance form (see §8.5). Run `python3 merkle_demo.py`; 71 tests cover the layer — run them with `python3 proof-of-concept/run_tests.py`, the standard-library runner (pytest is not installed in this environment, and `python3 -m unittest` silently runs zero of these function-style tests). The simulated chain stands in for real block headers: a production verifier reads headers from its own node or an SPV header chain, not from a simulated list.

## 8. CronoHash issuance form — bilateral time binding, trustless

This section is the issuance form. It applies to communications and records — emails, certificates (certidões), contracts issued at a moment — where issuance is an act, not a static file sitting on disk. It does not change the basic form; it adds a lower bound to it.

### 8.1 The problem it attacks

The basic form proves only an upper bound: the content existed no later than `A`. Any claimed date `S ≤ A` passes, so a fabrication allegedly from 2010, hashed and anchored in 2026, is "consistent". A planned adversary can pre-anchor a fabrication. The issuance form exists to attack exactly that: to bind issuance to a narrow public window, so a backdated claim outside the window fails verification.

### 8.2 Freshness commitment — the lower bound

At the moment of issuance, before signing, the issuer:

1. reads the latest block header hash `B_F` at height `h_F` from a qualifying external public chain (§4);
2. includes `B_F` in the hash: `H = SHA-256(canonical || B_F || salt)`;
3. signs `H`, so the signature also commits to `B_F`.

`B_F` was unpredictable before block `h_F` existed. A content whose hash commits to `B_F` cannot have been created before `h_F`, in the form that was signed. `F` is the median-time-past at `h_F`: the median of the timestamps of the 11 blocks ending at `h_F` (the block itself and the 10 before it) — exactly the `mediantime` field Bitcoin Core reports for `h_F` in `getblockheader`. Do not use the raw miner-chosen timestamp of `h_F` alone, and do not use the median of the 11 blocks *before* `h_F`: that is the BIP 113 validity bound for the block (the `mediantime` of block `h_F − 1`), one block earlier, and a verifier reading `mediantime` from headers would compute a different `F`. The PoC originally made that mistake; the first real-chain vectors caught it (research round 8, 2026-12-10). See ARCHITECTURE.md §5.7.

### 8.3 Maximum anchor gap — the window

The anchor block height `h_A` must satisfy:

```
0 ≤ h_A − h_F ≤ G_max
```

`G_max` is a published, per-chain maximum gap (reference: 6 blocks, about 1 hour on Bitcoin). It must be published with the bundle and fixed before issuance; an issuer or anchorer may not widen it after the fact.

If the gap is larger, or `h_A < h_F`, the bundle does **not** verify as a CronoHash issuance. It may still verify as a basic timestamp (§2, `S ≤ A`), but the issuance-window claim is rejected. This is what kills the 2010-claim-anchored-in-2026 attack: the gap is years, far above `G_max`.

The verified claim is then:

```
issuance time S ∈ [F, A]
```

A window, not an exact second. Reference window: about one to two hours in the reference configuration (`G_max` = 6, 10-minute blocks). The lower bound `F` is the median-time-past at `h_F`, which lags real time by roughly an hour (half the 11-block median window), so even a same-block anchor gives a window of about an hour, and with `G_max` = 6 the window is about two hours. An earlier draft said "minutes to about an hour"; that assumed `F` was the raw block timestamp of `h_F`, which §8.2 forbids — the raw timestamp is miner-chosen and must not be the freshness time. The verifier must report the window `[F, A]`, not a single instant.

**The window width is chain-dependent, not a property of `G_max` alone.** `G_max` counts blocks; how much wall-clock time those blocks span depends on the chain's block-time regime. On Bitcoin mainnet the reference holds: a gap-6 issuance on real headers (blocks 979550..979556, research round 8) gives a window of 6953 s (115 minutes). On Signet — the chain the live-issuance lab uses — the same `G_max` = 6 gives a wider window: blocks 334609..334648 (research round 9) have gaps from 4 s to 1800 s (mean 640 s) and MTP lags of 867–5192 s (mean 3125 s), so every gap-6 window in the file is 7063–9660 s (118–161 minutes, mean 8215 s ≈ 2.3 h). The window is still narrow and public; it is just wider on a slower, burstier chain. A verifier must report the measured `[F, A]` for the chain the bundle names — never the reference width, and never a width assumed from another chain.

**The upper bound `A` is confirmation-delayed.** `A` is the median-time-past at `h_A + K_A`, where `K_A` is a published confirmation delay (reference: 6 blocks, the same 6-confirmation convention the basic form already uses) — not the anchor block's raw timestamp. The raw timestamp is miner-chosen: a block is valid if its timestamp merely exceeds the median-time-past of the previous 11 blocks, so a miner may stamp a block up to about an hour behind real time, and an honest bundle whose anchor block was stamped low would fail `S ≤ A` under the raw-timestamp rule — a false rejection caused by one miner's stamp, punishing exactly the honest issuer. The median-time-past at `h_A + K_A` is the median of the 11 block times around `h_A` (blocks `h_A − 4 .. h_A + 6`), so one low stamp moves it by at most one block interval, and a verifier reads it straight from headers (Bitcoin Core reports it as `mediantime` in `getblockheader` — the median of the 11 blocks ending at that height, inclusive; see §8.2 for why the "ending at" matters). With regular 10-minute blocks, MTP(`h_A` + 6) is the timestamp of the block one after the anchor, so the delay costs no window width in the reference configuration: the confirmation delay compensates the MTP lag. (An earlier draft of this section said MTP(`h_A` + 6) is exactly the anchor block's own time; that held only for the median of the 11 blocks *before* the height, the pre-round-8 definition — the window width is the same either way, but the endpoint is one block later.) This is a deliberate departure from OpenTimestamps, which reports the raw header time of the anchor block — the right convention for a one-sided "existed by" proof, the wrong one for a two-sided issuance window, where a low stamp can only hurt the honest issuer.

Two consequences follow. First, the verifier needs headers through `h_A + K_A`: it must wait for `K_A` confirmations past the anchor before the issuance window can be checked (verification normally happens later anyway; if the headers are not yet available, verification fails with that reason stated, and the basic timestamp may still hold). Second, without headers at all the verifier falls back to the raw anchor block time and must report that the delayed check did not run — it must not pretend to have checked. What the delay does not fix: a sustained, network-wide low-stamp skew — the median of 11 consecutive block times running behind `S` — still pushes `A` below `S` and rejects an honest bundle (see §8.5). That needs a sustained majority of block production stamping at the lowest stamp consensus accepts, not one miner: each block time must only exceed the median-time-past of the previous 11 blocks (BIP 113), and the 2-hour rule bounds stamps in the *future*, not the past — so no consensus rule limits how far behind real time the median can be held. Research round 10 measured it in the PoC: stamping every block at the previous median plus one second freezes the median (7 s of advance over 12 blocks while 7200 s of real time pass), and in the simulated geometry a skew starting one block before the anchor false-rejects an honest bundle, while a skew starting at the anchor block itself still verifies — by 6 seconds. Round 11 ran the same experiment on the frozen real header windows and found that threshold is not a protocol invariant: because `A` reads stamps through `h_A + K_A`, a skew can start after the anchor block and still push `A` below `S` when `S` sits minutes after the freshness block's raw stamp (see §8.5 for the measured sweep).

### 8.4 Trustless — mandatory, not optional

CronoHash must be trustless in the trust-minimized sense. No trusted third party may be needed for the time proof to hold. That is a requirement, not a preference:

- **No timestamp authority (TSA).** No RFC 3161 authority, no central clock, no provider timestamp is accepted as `F` or `A`. `F` and `A` come only from the public chain itself.
- **Freshness comes from the chain, not from the anchorer.** The issuer reads `B_F` directly from chain headers (own node, or headers verifiable against the chain). A freshness value supplied by an anchorer, a server, or any intermediary is rejected unless the verifier can check it against the chain itself.
- **Anchoring is permissionless.** Anyone can submit the root to the chain. An anchorer is only a convenience for batching; it is untrusted for time and for inclusion. It cannot forge a time: it cannot invent a `B_F` from the future, and it cannot backdate an anchor block.
- **Verification is offline and independent.** A verifier needs only the content, the bundle, and the chain headers. It needs no anchorer, no TSA, no provider, and no permission.
- **Omission is a liveness failure, not a forgery.** A coerced or faulty anchorer can omit a hash from a batch, and that omission is undetectable by the verifier. That does not let it forge a time. The remedy is not trust: the issuer can re-submit, switch anchorers, or anchor directly, and a missing proof is treated as no proof, never as proof of a different time.

What trust remains, stated honestly: the qualifying chain's durability and majority honesty, the correctness of block headers the verifier checks, the issuer's device and key at the moment of signing, and the issuer actually following §8.2–§8.3 at issuance. "Trustless" here means no single authority, server, or provider to trust for the time — not zero assumptions.

### 8.5 What it still does not do

- It does not prove the exact second of issuance.
- It does not prove the content did not exist before `F` in some other, unsigned, unanchored form. It proves the signed, freshness-committed form did not exist before `F`.
- It does not stop an issuer who follows the protocol at issuance time and lies in the content itself: a false statement issued inside `[F, A]` still verifies as issued inside `[F, A]`.
- It does not help if the issuer does not use the issuance form at all. A basic timestamp without freshness has no lower bound, and a verifier must say so.
- It does not protect against a sustained, network-wide low-stamp skew: if the median of the 11 block times around `h_A` runs behind the claimed send time `S`, the confirmation-delayed `A` falls below `S` and an honest bundle is rejected as an issuance. Research round 10 (2026-12-11) measured the residual inside the consensus rules instead of asserting it: the only lower bound on a block time is the median-time-past of the previous 11 blocks (BIP 113 — a block's timestamp must be strictly greater than that median), and the 2-hour rule bounds stamps in the future only, so a sustained majority stamping every block at the previous median plus one second — the lowest legal stamp — freezes the median (it advances ~1 s per block while real time advances a full block interval per block; measured: 7 s over 12 blocks against 7200 s of real time, ending 7193 s behind the honest median). The false-rejection threshold is sharp and is set by the frozen *value*, not just by how many blocks are skewed: in the PoC's simulated reference geometry a skew starting one block before the anchor false-rejects an honest bundle, while a skew starting at the anchor block itself still verifies, by 6 seconds. Research round 11 (2026-12-11) ran the experiment on the frozen real header windows (a timestamp counterfactual — restamping real headers would change their hashes and proof-of-work, so only the BIP 113 time rule is measured): 29 minimum-legal stamps advance the median 9 s on both mainnet and Signet, against honest advances of 12,388 s and 20,931 s. The threshold itself is geometry, not invariant. On the pinned gap-6 issuances (`S = F + 3600`) mainnet reproduces the simulated threshold (start at `h_A − 1` rejects by 197 s, at `h_A` verifies by 315 s), but Signet does not: skews starting at `h_A`, `h_A + 1` and `h_A + 2` still false-reject, and only `h_A + 3` verifies. Sweeping every gap-6 position in both windows, the deciding variable is where `S` sits relative to the freshness block's raw stamp: with `S` at that stamp the first verifying skew start is the anchor block in 33 of 36 positions (range `h_A − 1`..`h_A + 1`); with `S` ten minutes after it, the threshold moves to `h_A + 1`..`h_A + 5` in every position — because `A` reads stamps through `h_A + K_A`, a skew that starts after the anchor block is already inside the window `A` is computed from. A single miner cannot do this, and a minority of honest stamps keeps the median above `S` — but no consensus rule stops a sustained majority from holding the median behind real time for as long as it keeps stamping. When the skew starts at or before the anchor block, that block is stamped at the frozen median, below `S`, so the basic timestamp fails together with the issuance form; when it starts after the anchor block, the anchor stamp is honest and the basic timestamp survives while the issuance form false-rejects — a verifier should report the two outcomes separately.
- The basic form itself (`S ≤ A`, §2) still uses the anchor block's raw timestamp as `A`, so the single low-stamp corner remains there: an honest claim can fail the basic consistency test if the anchor block was stamped behind the claimed send time. The issuance form is the recommended form for dated claims precisely because it closes that corner; the basic form's claim is only "existed no later than the block's stated time", and a verifier that reports it should say which `A` it used.
- "Median-time-past at height h" is pinned to the median of the 11 blocks ending at h, inclusive — Bitcoin Core's `mediantime` for h. The median of the 11 blocks *before* h is a different value (one block earlier) and must not be used as `F` or `A`; the PoC computed it until research round 8, when the first real-chain vectors caught the discrepancy against Core's reported `mediantime`.
- It does not narrow the window below what the chain's block-time regime allows: on a slower or burstier chain the same `G_max` spans more wall-clock time (on Signet, `G_max` = 6 gives ~2–2.7 h instead of the mainnet reference of ~1–2 h; see §8.3). The window is still narrow and public, but its width is a measured property of the chain, not a promise of the protocol.
- A live issuance on Signet (a real OP_RETURN anchor, a real confirmation wait for `K_A`) has not been run yet: the local Signet node cannot sync in this sandbox — its P2P traffic is blocked at the egress proxy (diagnosed by the sibling SATD loop, see its `prototype/WP1_ENVIRONMENT.md` §5) — and the wallets hold no test coins, because the faucet needs a browser interaction (Turnstile) that has repeatedly failed. The §8 math is verified on frozen real Signet headers; the live anchor remains the open lab step.
