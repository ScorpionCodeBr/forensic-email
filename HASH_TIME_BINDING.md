# Hash-Time Binding — the reusable layer inside Forensic Email

**Português:** [HASH_TIME_BINDING.pt-BR.md](HASH_TIME_BINDING.pt-BR.md)

## 1. What it is

**Hash-Time Binding** is the named layer of this project that fuses two things into one proof:

1. a **salted cryptographic hash** of a content, and
2. a **public timechain anchor** of that hash.

It answers one question, and one question only: **did this exact content exist no later than this public time?**

It is the core of Forensic Email (Pillars B and D of the whitepaper), extracted and named so it can be understood, attacked, and reused on its own. It is *not* a new invention, and it is *not* the whole solution to email. Both points matter, and this spec states them plainly.

## 2. What it proves — and what it does not

**It proves:**

- **Content integrity.** Recompute `H` from the content and compare it with the signed `H`: one changed byte anywhere makes the hash, the signature, and the Merkle proof all fail. The alteration is detected, not prevented.
- **Existence no later than the anchor.** The anchor proves the hash existed **no later than** the anchor time `A`. A claimed creation time `S` is consistent iff `S ≤ A` and false iff `S > A`. With the reference 10-minute anchor period, the provable window is tens of minutes — not the exact second, and not nothing (see WHITEPAPER.md §3.5 and ARCHITECTURE.md §5.7).

**It does not prove:**

- **Who created the content.** A hash has no author in it. Anyone can hash anything. Authorship is a separate layer (in Forensic Email: the local author signature, Pillar A). When the anchored leaf binds the signature (§3, step 3), the anchor additionally proves the *signature* existed no later than `A` — the signature's time is bounded, even though authorship itself still comes from the signature, not from the hash.
- **That the content was delivered.** Existence is not communication. Delivery is a separate layer (in Forensic Email: the signed delivery receipt, Pillar C).
- **That the content is true.** A false statement hashes just as cleanly as a true one.
- **That the content was not altered before hashing.** The hash binds the content as it was at hashing time; it says nothing about earlier drafts, coercion, or a compromised device.

A system that offers only Hash-Time Binding and claims to solve email is overselling. A system that solves email without it has no proof of time at all.

## 3. How it works

```
content → canonicalize → H = SHA-256(canonical || salt)
H → Merkle tree (batch, period T) → root R
R → external public blockchain (OP_RETURN / OpenTimestamps) → anchor A
bundle = { content, salt, H, Merkle proof, anchor record }
```

1. **Canonicalize** the content into a deterministic byte form (ARCHITECTURE.md §2 for email; any other application defines its own canonical form before hashing).
2. **Hash** it with a fresh 256-bit random salt: `H = SHA-256(canonical || salt)`. The salt stops dictionary attacks on short, predictable contents. The salt is not secret — it travels with the bundle.
3. **Batch** the hashes of period `T` (reference: 10 minutes) into a Merkle tree; compute the root `R` (32 bytes). The root is a cryptographic commitment to every hash in the batch: no hash can be changed, added, or removed without changing `R`. For signed content, the leaf is the **signature-bound leaf** `SHA-256(H || sig)`, not the raw hash: the anchor must bind the signature's time as well as the content's, or a key obtained later could sign an old anchored hash and backdate the bundle (see ARCHITECTURE.md §5.1 and `docs/research/2026-12-09-round-03-signing-mechanism.md`).
4. **Anchor** `R` on an **external public blockchain** (mandatory — see §4). Only the root goes on-chain; no content ever does.
5. **Verify**, offline, without any provider: recompute `H` from the content, check `H → proof → R`, check `R` is in the stated block, check the chain is external and public, and check the claimed time `S ≤ A`.

## 4. The mandatory rule: the blockchain must be external and public

The hash and the time must be stored on an external public blockchain, independent of every party that could forge the content. A chain qualifies only if it is public, permissionless, append-only in practice, independent, and durable (ARCHITECTURE.md §5.4). A private or permissioned chain run by the interested party, or that party's own log, does **not** count: it is the suspect witnessing itself under another name. At least one anchor must be on such a chain; a second independent chain is recommended for high-value content. A verifier must check the chain, not just the Merkle proof — an anchor on a provider-operated chain fails verification even if the proof is valid.

## 5. Prior art — this layer is not new

Hash-Time Binding, as a primitive, is established technology, and this project claims no novelty for it:

- **Haber & Stornetta (1991)** — the original timestamping work: hash a document, link it into a chain, publish the chain so the timestamp cannot be backdated.
- **RFC 3161 (2001)** — trusted timestamping by a timestamp authority. External, but a single point of trust — which is why this design prefers a distributed timechain over a single authority.
- **OpenTimestamps (2016)** — anchoring hashes in the Bitcoin blockchain via Merkle trees; the reference implementation of §3, step 4.
- **Certificate Transparency (RFC 6962)** — the Merkle-tree transparency-log model this design borrows for the intermediate layer.

What *is* new here is not the primitive. It is the application: binding this primitive to authorship and delivery, and mapping the resulting bundle onto the rules of evidence (LEGAL.md §6), so that a court can treat the bundle as proof rather than as a technical curiosity.

## 6. Reuse — the layer is not email-specific

Hash-Time Binding works for any content that can be hashed: a contract, a photograph, a public record, a source-code release, a bank snapshot. To reuse it, an application needs only three things:

1. a canonical form for its content, defined before hashing;
2. a salt per item, stored with the bundle;
3. an anchorer that batches hashes and anchors roots on an external public blockchain, returning Merkle proofs.

Forensic Email is the first application of the layer in this project. Others in the same family of ideas — for example, time-anchored snapshots of a bank's liabilities, or timestamps for oracle data — can reuse the same layer and the same proof-of-concept code, without re-arguing the primitive.

## 7. Reference implementation

`proof-of-concept/merkle_demo.py` implements this layer: salted hash, author signature over the hash, signature-bound Merkle leaves, Merkle tree and inclusion proof, simulated timechain anchor with block time and chain, and verification of the full chain including the external-chain check and the `S ≤ A` time claim. Run `python3 merkle_demo.py`; 18 tests in `test_merkle_demo.py` cover the layer, including tamper rejection, late-claim refutation, provider-chain rejection, and rejection of a signature made after anchoring.
