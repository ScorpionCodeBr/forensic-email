# Implementation — Suggested Path, Costs, and Open Questions

## 1. Guiding principles

1. **Optional and opt-in.** No user, organization, or provider is forced to use forensic mode. Ordinary email is untouched.
2. **Open and interoperable.** The formats are published as an open standard. A forensic email from Provider X must verify in Provider Y, and vice versa. No vendor lock-in.
3. **Incremental.** Each phase delivers value on its own. Phase 1 (signing) is useful without anchoring; anchoring is useful without receipts.
4. **Privacy-preserving, within stated limits.** No content and no identity goes to a public chain — only roots. Metadata still exists around it: the anchorer sees what it was given and when (and in Lite can anchor anyone's `H` itself), batch timing and volume leak something, and a salt-holder can dictionary-attack a short body (round 14).
5. **No new party trusted for time or content.** The anchorer is trusted for inclusion and liveness, miners for the chain's consensus, key issuers for the identity they certify, and the author for custody of a key nobody else can watch. Naming those is the design; pretending there are none is marketing.

---

## 2. Rollout phases

### Phase 0 — Standard (months 0–6)

- Publish this proposal as an Internet-Draft at the IETF (proposed venue: a new working group, or the existing `lamps` / `uta` groups as a starting point).
- Form a design team with the largest providers and independent cryptographers and lawyers.
- Freeze: canonicalization (§2 of ARCHITECTURE.md), hash input format, Merkle construction, header names, verification-bundle format, and the verifier's verdict semantics.
- Build a public test suite: a corpus of messages with known hashes, signatures, proofs, and anchors, so that independent implementations can be checked against each other.

**Exit criteria:** An Internet-Draft with at least two independent implementations of the hash + Merkle + verification logic (the proof of concept in this repository is the first).

### Phase 1 — Client signing (months 3–9)

- a major provider's mail service adds opt-in local signing:
  - In the web client and mobile clients, a "Forensic" toggle per message or per user/organization.
  - A **detached signature over the FE4 digest** (ARCHITECTURE.md §3.2: the domain-separated author payload naming the key and `H`, carried in the `X-Forensic-*` headers and the bundle), made with a key held on the device — a hardware key, or the key behind a user certificate (including ICP-Brasil / eIDAS qualified certificates where available), used detached. Not a `multipart/signed` message: FE3 rejects the security multiparts at any nesting depth (round 185) and FE4 inherits the rejection, so canonicalization runs on the inner message before any encapsulation, and S/MIME or PGP, where a deployment wants them, wrap the result as an outer transport envelope the verifier removes first. The proof of concept implements detached Ed25519 only; S/MIME, CMS, certificates and long-term validation are production design, and Phase 1 is where somebody would have to build them. FIDO2 / passkeys are NOT a signing mechanism — WebAuthn has no standard operation that signs document bytes; a passkey may authenticate the user and authorize the release of the signing key, but the document signature comes from that key (see `docs/research/2026-12-09-round-03-signing-mechanism.md`).
  - The client computes the salt and hash, signs the author payload, and adds the `X-Forensic-*` headers, `X-Forensic-Mode` included (ARCHITECTURE.md §3.4 — unsigned and informational, added after the hash; the bundle is authoritative and the verifier derives the mode from the artifacts it checked). A client with no key enrolled can still offer Forensic-Lite, provided the interface says what Lite is: a committed form fixed in time, attached to no one, anchorable by anyone holding `H`, and never promotable into a signed message afterwards (ARCHITECTURE.md §8.1). Shipping Lite with a badge that looks like the signed one would be worse than not shipping it.
  - The client stores the salt + signature with the message. A badge, if any, must mean "verified just now, against a pinned key, with these limits" and must be able to say *not verified* — a badge that merely reports headers are present is a forgery aid, and users will read any badge as "this person really wrote this", which no artifact here shows.
  - **Custody warning:** a web client whose code the provider serves each session can be made to ask the key to sign bytes other than the ones on screen. Local signing is only as local as the client; independently installed clients, reproducible builds and hardware keys with their own display are the strong form, provider-served JavaScript the weak one.
- Other providers implement the same client behavior using the same formats.

**Exit criteria:** A user can send a forensic-signed message from Server X to Server X and verify the signature in the recipient's client, without any server-side change beyond carrying the headers.

### Phase 2 — Signed delivery receipts (months 6–12)

- Providers that support the standard return a signed receipt (Level 1, server receipt) for forensic messages.
- Receipts are stored alongside the message in both mailboxes and included in the verification bundle.
- Signed non-delivery is implemented at the same time: a rejection without a signed non-delivery is a protocol violation, logged as such.

**Exit criteria:** A forensic message sent between two supporting providers returns a verifiable receipt; a suppressed message returns a signed non-delivery or a logged gap.

### Phase 3 — Anchoring (months 9–15)

- A provider (or an independent anchor service) batches leaf payloads (ARCHITECTURE.md §5.1 — signature-bound, receipt, or Lite; never a raw `H`) into Merkle trees every 10 minutes and anchors roots in a public timechain (Bitcoin via OpenTimestamps as the reference).
- A public verifier is published: a web page and a command-line tool that take a verification bundle and output a verdict naming the derived mode, the digest format and bundle form (`cronohash-bundle/1` FE3, names and types unbound, `cronohash-bundle/2` FE4 over the raw message with `B_F` and the two-sided window, `cronohash-bundle/3` that `/2` plus an anchored server receipt, or `cronohash-lite/1` unsigned, existence only), what was proved and what was not, with no account required. A bare VERIFIED / PARTIAL / FAILED is how a Lite anchor gets read as authorship.
- The anchorer publishes its roots and its batching policy publicly.

**Exit criteria:** A person holding the bundle, the pinned keys and the chain headers can verify a forensic message from three months ago offline, without contacting the provider — and a non-technical person has actually done it in testing, which is the part projects skip.

### Phase 4 — Ecosystem (months 12+)

- Other providers adopt the same format; the IETF draft advances to RFC.
- Courts, archives, and e-discovery tools accept the verification bundle as a standard exhibit format.
- Post-quantum second signatures (ML-DSA) are added alongside classical ones.
- Governments adopt forensic mode for official communications above a defined threshold, and require a verification bundle when the state relies on email as evidence.

**Exit criteria:** A forensic email is as routine to verify as a DKIM signature is to check today — and with its limits printed on the verdict rather than in a footnote.

---

## 3. Who should anchor?

Three models, in order of preference:

| Model | Pros | Cons |
|-------|------|------|
| **A. Independent non-profit anchor service** | Not the provider; no conflict of interest; can mix batches across providers for privacy | Needs funding; needs governance |
| **B. Each provider anchors its own roots** | Simple; provider already has the hashes | The anchorer is the party whose logs are in question (though the anchor itself is public and checkable) |
| **C. Both (dual anchoring)** | Redundancy; the independent service checks the provider's roots and vice versa | More coordination |

**Recommendation:** Start with C for high-value deployments (government, enterprise) and A as the default for everyone else. The standard must support all three, so that a message anchored by any of them verifies the same way.

A suitable home for the independent service is an existing non-profit with timestamping experience (e.g., an OpenTimestamps-style foundation) or a new foundation with a narrow, auditable mandate: *publish roots, nothing else*.

---

## 4. Costs (order of magnitude)

*Measured 2026-12-09; see `docs/research/2026-12-09-round-05-anchoring-costs.md`. Fee figures move with the Bitcoin fee market — this section states a dated measurement and a fee policy, not a permanent price.*

Assumptions: a provider anchors one root per 10 minutes (144 roots/day). An anchor transaction is a small native-SegWit transaction of about 140 vB (one input, two outputs, one `OP_RETURN` carrying the 32-byte root).

| Item | Estimate |
|------|----------|
| Bitcoin transaction per root (typical fees, Dec 2026: ~1–4 sat/vB, BTC ≈ US$ 50,000) | ~US$ 0.07–0.30 per anchor, i.e., ~US$ 10–45/day per anchorer |
| Bitcoin transaction per root (congestion spike — see below) | US$ 30–130 per anchor; at the April 2024 peak (1,805 sat/vB median) one anchor cost ≈ US$ 126, i.e., ≈ US$ 18,000/day at 144 anchors/day |
| Merkle-tree computation | Negligible (hashing is microseconds per message) |
| Storage per message (hash + salt + signature + proof) | ~2–5 KB per message |
| Verification | Seconds of CPU, offline; headers, pinned keys, tooling and expert time are not free |
| Client signing (hardware key) | No marginal cost beyond the key the user already has (or ~US$ 25–50 for a hardware key) |

For scale: at typical late-2026 fees, anchoring costs roughly US$ 4,000–16,000/year per anchorer — trivial against the value of the evidence for a government or a large enterprise, and shareable across many organizations if they use the same independent anchor service. If roots are anchored once per hour instead of every 10 minutes, the cost falls by 6× and the time granularity coarsens to one hour (still far better than "trust the log").

The cost per *message* tends to zero as the batch grows: one root can commit to ten messages or ten million. Collecting them, returning proofs, storing bundles, handling loss and support do not tend to zero, and a single anchorer for ten million messages is a liveness and metadata concentration, not just a bargain.

**The fee market is the honest caveat.** Bitcoin fees are an auction for limited block space, and the auction has spiked before: average fees reached ~US$ 31 in May 2023 (BRC-20 mania, 654 sat/vB), ~US$ 38 in December 2023, a record ~US$ 128 on 20 April 2024 (Runes launch, 1,805 sat/vB median), and ~US$ 83 in March 2025. Spikes last days to weeks and then collapse — but while one lasts, an anchorer paying the market rate faces a 100–400× cost increase, and an anchorer that refuses to pay faces a delay of hours or days. Either way the send-time window widens (ARCHITECTURE.md §5.7), and the fair-weather figure was never "tens of minutes" — round 5 corrected that everywhere it was found and this sentence kept the old words, which an external audit caught. In fair weather the basic window is on the order of **one to three hours** (the batching period, plus confirmation delay — six confirmations alone add about an hour — plus miner-chosen block-stamp slop), and it is unbounded under congestion unless the fee policy pays. The issuance form's two-sided window `[F, A]` is a different, narrower quantity and should not be conflated with it: about **one to two hours** in the reference configuration (`G_max` = 6, median-time-past bounds at both ends, the lower bound lagging real time by roughly an hour because a median of 11 blocks does; HASH_TIME_BINDING.md §8.3, where the width is measured per chain rather than promised). Congestion reaches that window differently: an anchor that misses `G_max` is not a wider issuance window, it is no issuance verdict at all, and what remains is the one-sided bound — which is a fee-policy failure a deployment should hear about, not a number quietly widened after the fact. A design with no fee policy has no answer to congestion, so the fee policy in §4.1 is part of the standard, not an operational detail.

### 4.1 Fee policy and anchorer accountability (normative)

The anchorer is trusted for **inclusion and liveness** — that a submitted root is anchored, and promptly. It is not trusted for authorship or time: the chain, not the anchorer, witnesses the time. That trust must be bounded and checkable, or the design reintroduces the single trusted party it was built to remove (adversarial review M2). An anchorer MUST publish, before operating:

1. **The anchor period `T` and its upper bound.** `T` MUST NOT exceed 60 minutes for Tier 3 mail. A longer period MUST be disclosed in the anchor record and in the verification verdict — it coarsens the time bound, and a verifier MUST report it.
2. **A fee policy.** The maximum fee rate the anchorer will pay per anchor (in sat/vB), whether it uses replace-by-fee (RBF) to raise a stuck transaction, and what happens when the market exceeds the cap: defer anchoring (and by how long, at most) or pay. The policy MUST state the maximum deferral: an anchorer that defers without a stated bound has an unbounded send-time window.
3. **A submission receipt.** When a sender submits a root, the anchorer MUST return a signed receipt stating the root, the submission time, and the intended anchor period — Note that an OpenTimestamps pending attestation is *not* this receipt: it is an unsigned statement that a calendar intends to anchor, so it does not even prove, to a third party, that the calendar received anything. A signed submission receipt has to be specified and built; it cannot be inherited from OTS. But it is what lets a sender *detect* omission: a root with a submission receipt and no anchor after the stated period is a provable failure, not a silent one.
4. **Public anchor records.** Every anchor record MUST be published (ARCHITECTURE.md §5.4) and MUST carry the fee actually paid and the submission time, so that the fee and block can be checked on-chain, and promptness checked against the submission receipts senders kept — the anchorer's own `submitted_at` is a claim, not an audit.
5. **Calendar-server honesty.** In the OpenTimestamps reference implementation, calendar servers aggregate hashes and submit the batch transaction. They are trusted for liveness (they must actually submit), for returning the proof later, and with the metadata of what was submitted when. A deployment MUST submit to at least two independent calendars, so that one calendar's failure or coercion does not silently drop a batch — and the sender keeps the submission receipts as evidence of which calendars received the root.

**What the anchorer cannot do, even if coerced:** it cannot insert a root into a past block, and it cannot alter an anchored root without breaking the proofs. It can anchor a fabrication on schedule for whoever holds the keys, delay selectively, and learn who submits what when. What it *can* do is omit or delay. The controls above — a published `T` with an upper bound, a published fee policy with a maximum deferral, submission receipts, and public anchor records — turn omission and delay from undetectable events into auditable ones. That is the most the protocol can do about the anchorer; the rest is the choice of anchorer, which is why Model A (independent non-profit) is the default and Model C (dual anchoring) is recommended for high-value deployments.

**Alternatives considered (not replacements).** OpenTimestamps is the reference because it is free to the user (calendars aggregate thousands of hashes into one transaction), open, and maintained — client 0.8.0 was released 27 October 2026, and the public calendars (alice, bob, btc.calendar, eternitywall) remain in service. It is not the only way to timestamp, and the standard MUST NOT mandate it:
- **RFC 3161 timestamp authorities** (free community endpoints exist; several commercial free endpoints have disappeared or become unstable) issue a signed token in seconds, cheaply, with mature tooling (`openssl ts`). But the token's authority is the TSA's key: a compromised or coerced TSA can backdate. An RFC 3161 token is a *second* time witness, not a substitute for the public chain — and where a qualified timestamp is needed for a legal presumption (eIDAS art. 43(2)), it is the only witness that carries one: commercial services already pair a blockchain anchor with a qualified TSA token for exactly that reason. A deployment MAY attach an RFC 3161 token to the verification bundle as a supplementary witness; it MUST NOT present it as the anchor.
- **Transparency logs** (e.g. Sigstore's Rekor) give an append-only, publicly auditable record with fast inclusion, but the log is operated by a known set of parties and its trust model is weaker than a proof-of-work chain's. Rekor-style logging is a useful *intermediate* layer (ARCHITECTURE.md §5.3) and a good place to publish anchor records — not the time witness itself.
- **Other chains.** Litecoin is the named candidate second chain (ARCHITECTURE.md §5.4): same UTXO/proof-of-work model, long public history (since 2011), lower fees — but the OpenTimestamps reference client does not yet support Litecoin *verification*, so it is a candidate pending a verifier, not a deployed second anchor. Ethereum timestamping is possible in the OTS format with the same verification gap, and a per-root Ethereum transaction costs more than a batched Bitcoin anchor at typical gas prices. A second chain MUST be measured against the five criteria of ARCHITECTURE.md §5.4 before it is named as a supported anchor, not after.

---

## 5. Implementation suggestions for a major provider

These are suggestions, not demands, and they are written to be as low-friction as possible for the provider:

1. **Reuse the certificate machinery, not the encapsulation.** Major enterprise mail suites already support S/MIME, which means enrolled keys, user certificates and a client that can ask a device to sign. Use that key **detached**, over the FE4 author payload, and add LTV embedding and the forensic headers; do not produce a `multipart/signed` message for the canonicalizer, which rejects the security multiparts at any depth (round 185, ARCHITECTURE.md §3.2). Where S/MIME carriage is wanted, it wraps the already-signed inner message as a transport envelope. Less of the code already exists than an earlier draft of this line claimed: key enrollment and certificates do, the detached signature, the bundle and the verifier do not, and none of S/MIME, CMS or LTV is implemented in this repository.
2. **Use FIDO2 / passkeys for sign-in and key release — not for signing.** Those suites already support security keys for sign-in. Keep them there: a passkey authenticates the user to the client and authorizes the release of the signing key held in the device's secure enclave or hardware token. It cannot sign a message hash — WebAuthn signs only `authenticatorData || SHA-256(clientDataJSON)` and has no standard document-signing operation (see `docs/research/2026-12-09-round-03-signing-mechanism.md`). No new enrollment is needed for users who already have a key; what changes is what the key is asked to do.
3. **Add a "Forensic" toggle, not a new product.** A per-message toggle, a per-user setting, and an admin policy (admin console → security → forensic email). Default: off. No user is forced to change their workflow.
4. **Anchor via an independent service first.** The provider does not need to run the anchorer. It can submit roots to an independent service (or to OpenTimestamps) and publish the anchor records. That removes the conflict of interest and which lets the provider say, truthfully: "We do not anchor our own history; the world does."
5. **Publish the verifier.** A public, open-source verifier — web + CLI — that anyone can run. The verifier is the product that makes the whole system credible. Without it, forensic email is a claim; with it, it is a checkable claim with printed limits.
6. **Start with Government and Enterprise.** Those customers already pay for compliance, e-discovery, and litigation hold. Forensic mode is a natural extension of those features, and those customers are the ones who will demand it in procurement.

---

## 6. Implementation suggestions for other providers and for the IETF

- **Another major provider:** The same design maps onto the certificate and device-key machinery in Provider Y — detached signature over the digest, S/MIME only as an outer envelope (ARCHITECTURE.md §3.2) — and onto another major provider's existing compliance and e-discovery tooling. A joint Internet-Draft by two major providers would carry far more weight than a single-vendor proposal.
- **Another major provider:** a major provider already ships hardware-backed keys in the device's secure enclave on every device. Signing a message hash in the secure enclave is a natural extension.
- **Privacy-focused providers:** These providers already sign or encrypt mail end-to-end in some form, usually inside exactly the security multiparts the freeze rejects as canonicalizer input. Adopting the same hash, Merkle, and anchor formats would mean canonicalizing and detached-signing the inner message first and keeping the forensic headers inside the encryption envelope, since `H` and the salt in clear outside an encrypted body are a dictionary test for every observer (ARCHITECTURE.md §3.2, §8.1). Done that way, their mail would verify in the same public verifier — a strong differentiator, and not a drop-in.
- **IETF:** The draft should be narrow: canonicalization, hash, headers, receipt, Merkle proof, verification bundle. It should *not* standardize the choice of timechain (Bitcoin is the reference, not a mandate) or the business model of the anchorer.

---

## 7. What not to do

- **Do not put content on-chain.** Ever. Not encrypted, not hashed with a weak salt, not "just the metadata." Only leaf payloads (ARCHITECTURE.md §5.1, never a raw `H`) and Merkle roots — and remember the salt in a header or bundle is a dictionary test for whoever holds it, so the bundle is confidential even though the chain carries nothing readable.
- **Do not make forensic mode mandatory.** A mandatory mode would be resisted, circumvented, and — worse — would create a two-tier system in which non-forensic mail is treated as suspicious. The mode must earn adoption by being useful.
- **Do not invent a new coin or token.** The timechain is a clock, not an investment. Using an existing, durable public chain is the point.
- **Do not trust the anchorer for time or content.** A malicious anchorer can still break liveness, delay selectively and harvest metadata, so "secure even if the anchorer is malicious" is too broad to print. If a design requires trusting the anchorer, it has reintroduced the problem it was meant to solve. That said, be precise about *what* the anchorer is trusted for: not who held the signing key and not time — the signature shows key possession, never personal identity, and the chain bounds the time — but inclusion and liveness: that a submitted root is actually anchored, and promptly. That residual trust is bounded by the published fee policy, the submission receipt, and the public anchor records of §4.1, which turn omission and delay into auditable failures instead of silent ones.
- **Do not over-claim.** A verified signed forensic email shows key possession at signing, integrity of the covered fields, a signed receipt attestation where one was checked, and a public time bound or window; a Lite one shows only that a committed form existed by a time, attached to no one. It does not prove personal authorship (a shared, leaked or stolen key signs identically), truth, willingness, or intent. Say so, in every document, every time.

---

## 8. Open questions

1. Should the anchorer mix batches across organizations by default? (Recommended: yes, for privacy.)
2. What is the right batching period — 10 minutes, 1 hour, or configurable? (Recommended: 10 minutes as the default, with the period published in the anchor record. The period MUST NOT exceed 60 minutes for Tier 3 mail — see §4.1 — and the fee policy MUST state what happens to the period when the fee market spikes.)
3. Should Level 2 (client) receipts be part of Forensic-Full, or a separate, higher mode? (Recommended: separate, opt-in, because of the read-receipt privacy implication.)
4. How should the standard handle messages that are *forwarded* or *quoted*? (Proposed: a forwarded message is a *new* message with its own hash; the original's proof is attached, not inherited.)
5. Who funds the independent anchor service, and under what governance? (Proposed: a non-profit foundation, funded by providers and governments, with a public, auditable mandate.)
6. What is the migration path for messages sent *before* forensic mode existed? (Answer: there is none — they can be frozen as they stand today (LEGACY_EMAIL.md §4), which proves nothing about the date they claim. They remain ordinary email, judged under the old rules. That is honest, and it is why adoption should start now.)

---

*See [WHITEPAPER.md](WHITEPAPER.md) for the argument and [ARCHITECTURE.md](ARCHITECTURE.md) for the protocol.*
