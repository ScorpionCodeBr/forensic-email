# Implementation — Suggested Path, Costs, and Open Questions

## 1. Guiding principles

1. **Optional and opt-in.** No user, organization, or provider is forced to use forensic mode. Ordinary email is untouched.
2. **Open and interoperable.** The formats are published as an open standard. A forensic email from Provider X must verify in Provider Y, and vice versa. No vendor lock-in.
3. **Incremental.** Each phase delivers value on its own. Phase 1 (signing) is useful without anchoring; anchoring is useful without receipts.
4. **Privacy-preserving.** No content, no metadata, and no identity goes to a public chain. Only hashes and roots.
5. **No new trusted third party.** The anchorer does not need to be trusted for authorship or time — the timechain is the trust anchor, and the author is the trust anchor for authorship. The anchorer is a convenience, not a trust root.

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
  - Signing via S/MIME with a user certificate (including ICP-Brasil / eIDAS qualified certificates where available), or via a hardware key / PGP key held on the device. FIDO2 / passkeys are NOT a signing mechanism — WebAuthn has no standard operation that signs document bytes; a passkey may authenticate the user and authorise the release of the S/MIME key, but the document signature comes from the S/MIME key (see `docs/research/2026-12-09-round-03-signing-mechanism.md`).
  - The client computes the salt and hash, signs the hash, and adds the `X-Forensic-*` headers.
  - The client displays a "forensic" badge on signed messages and stores the salt + signature with the message.
- Other providers implement the same client behavior using the same formats.

**Exit criteria:** A user can send a forensic-signed message from Server X to Server X and verify the signature in the recipient's client, without any server-side change beyond carrying the headers.

### Phase 2 — Signed delivery receipts (months 6–12)

- Providers that support the standard return a signed receipt (Level 1, server receipt) for forensic messages.
- Receipts are stored alongside the message in both mailboxes and included in the verification bundle.
- Signed non-delivery is implemented at the same time: a rejection without a signed non-delivery is a protocol violation, logged as such.

**Exit criteria:** A forensic message sent between two supporting providers returns a verifiable receipt; a suppressed message returns a signed non-delivery or a logged gap.

### Phase 3 — Anchoring (months 9–15)

- A provider (or an independent anchor service) batches hashes into Merkle trees every 10 minutes and anchors roots in a public timechain (Bitcoin via OpenTimestamps as the reference).
- A public verifier is published: a web page and a command-line tool that take a verification bundle and output VERIFIED / PARTIAL / FAILED, with no account required.
- The anchorer publishes its roots and its batching policy publicly.

**Exit criteria:** Any person can verify a forensic message from three months ago, offline, without contacting the provider.

### Phase 4 — Ecosystem (months 12+)

- Other providers adopt the same format; the IETF draft advances to RFC.
- Courts, archives, and e-discovery tools accept the verification bundle as a standard exhibit format.
- Post-quantum second signatures (ML-DSA) are added alongside classical ones.
- Governments adopt forensic mode for official communications above a defined threshold, and require a verification bundle when the state relies on email as evidence.

**Exit criteria:** A forensic email is as routine to verify as a DKIM signature is to check today — and as hard to forge as a handwritten signature witnessed by a notary.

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

Assumptions: a provider anchors one root per 10 minutes (144 roots/day).

| Item | Estimate |
|------|----------|
| Bitcoin transaction per root (at typical fees) | ~US$ 0.50–2.00 per anchor, i.e., ~US$ 70–300/day per anchorer |
| Merkle-tree computation | Negligible (hashing is microseconds per message) |
| Storage per message (hash + salt + signature + proof) | ~2–5 KB per message |
| Verification | Seconds, offline, free |
| Client signing (hardware key) | No marginal cost beyond the key the user already has (or ~US$ 25–50 for a hardware key) |

For scale: even at US$ 300/day, anchoring costs ~US$ 100,000/year per anchorer — trivial against the value of the evidence for a government or a large enterprise, and shareable across many organizations if they use the same independent anchor service. If roots are anchored once per hour instead of every 10 minutes, the cost falls by 6× and the time granularity coarsens to one hour (still far better than "trust the log").

The cost per *message* tends to zero as the batch grows: one anchor covers every forensic message in the period, whether that is ten messages or ten million.

---

## 5. Implementation suggestions for a major provider

These are suggestions, not demands, and they are written to be as low-friction as possible for the provider:

1. **Reuse S/MIME.** Workspace already supports S/MIME. Extend it: make the S/MIME signature cover the salted hash, add LTV embedding, and add the forensic headers. Most of the code already exists.
2. **Use FIDO2 / passkeys for sign-in and key release — not for signing.** Workspace already supports security keys for sign-in. Keep them there: a passkey authenticates the user to the client and authorises the release of the S/MIME key held in the device's secure enclave or hardware token. It cannot sign a message hash — WebAuthn signs only `authenticatorData || SHA-256(clientDataJSON)` and has no standard document-signing operation (see `docs/research/2026-12-09-round-03-signing-mechanism.md`). No new enrollment is needed for users who already have a key; what changes is what the key is asked to do.
3. **Add a "Forensic" toggle, not a new product.** A per-message toggle, a per-user setting, and an admin policy (Workspace Admin → Security → Forensic Email). Default: off. No user is forced to change their workflow.
4. **Anchor via an independent service first.** The provider does not need to run the anchorer. It can submit roots to an independent service (or to OpenTimestamps) and publish the anchor records. That removes the conflict of interest and which lets the provider say, truthfully: "We do not anchor our own history; the world does."
5. **Publish the verifier.** A public, open-source verifier — web + CLI — that anyone can run. The verifier is the product that makes the whole system credible. Without it, forensic email is a claim; with it, it is a proof.
6. **Start with Government and Enterprise.** Those customers already pay for compliance, e-discovery, and litigation hold. Forensic mode is a natural extension of those features, and those customers are the ones who will demand it in procurement.

---

## 6. Implementation suggestions for other providers and for the IETF

- **Another major provider:** The same design maps directly onto S/MIME in Provider Y and onto another major provider's existing compliance and e-discovery tooling. A joint Internet-Draft by two major providers would carry far more weight than a single-vendor proposal.
- **Another major provider:** a major provider already ships hardware-backed keys in the device's secure enclave on every device. Signing a message hash in the secure enclave is a natural extension.
- **Privacy-focused providers:** These providers already sign mail end-to-end in some form. Adopting the same hash, Merkle, and anchor formats would make their mail verifiable by the same public verifier — a strong differentiator.
- **IETF:** The draft should be narrow: canonicalization, hash, headers, receipt, Merkle proof, verification bundle. It should *not* standardize the choice of timechain (Bitcoin is the reference, not a mandate) or the business model of the anchorer.

---

## 7. What not to do

- **Do not put content on-chain.** Ever. Not encrypted, not hashed with a weak salt, not "just the metadata." Only salted hashes and Merkle roots.
- **Do not make forensic mode mandatory.** A mandatory mode would be resisted, circumvented, and — worse — would create a two-tier system in which non-forensic mail is treated as suspicious. The mode must earn adoption by being useful.
- **Do not invent a new coin or token.** The timechain is a clock, not an investment. Using an existing, durable public chain is the point.
- **Do not trust the anchorer.** The design must remain secure even if the anchorer is malicious, coerced, or compromised. If a design requires trusting the anchorer, it has reintroduced the problem it was meant to solve.
- **Do not over-claim.** A verified forensic email proves authorship, integrity, delivery, and time. It does not prove truth, willingness, or intent. Say so, in every document, every time.

---

## 8. Open questions

1. Should the anchorer mix batches across organizations by default? (Recommended: yes, for privacy.)
2. What is the right batching period — 10 minutes, 1 hour, or configurable? (Recommended: 10 minutes as the default, with the period published in the anchor record.)
3. Should Level 2 (client) receipts be part of Forensic-Full, or a separate, higher mode? (Recommended: separate, opt-in, because of the read-receipt privacy implication.)
4. How should the standard handle messages that are *forwarded* or *quoted*? (Proposed: a forwarded message is a *new* message with its own hash; the original's proof is attached, not inherited.)
5. Who funds the independent anchor service, and under what governance? (Proposed: a non-profit foundation, funded by providers and governments, with a public, auditable mandate.)
6. What is the migration path for messages sent *before* forensic mode existed? (Answer: there is none — they cannot be retroactively anchored as if they existed at a time they did not. They remain ordinary email, judged under the old rules. That is honest, and it is why adoption should start now.)

---

*See [WHITEPAPER.md](WHITEPAPER.md) for the argument and [ARCHITECTURE.md](ARCHITECTURE.md) for the protocol.*
