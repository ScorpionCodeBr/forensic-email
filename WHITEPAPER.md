# Forensic Email: An Auditable, Time-Anchored Standard for Email as Legal Evidence

**Version:** 0.1 — Proposal for public debate. This is the version of this proposal document, not of the software in this repository, whose release is in `VERSION` (v1.6.3) and stated in the status line below; the two numbers move for different reasons and neither implies the other.
**Status:** Draft proposal, with a tested proof of concept in this repository (v1.6.3, 517 tests, 2026-12-18: FE4 binding part metadata, a CLI to sign your own `.eml`, an opt-in OpenTimestamps anchor whose Bitcoin branch was observed live and checked offline for an unsigned test leaf — height 980581, one calendar of four, not a signed anchor and not §8 — the strict verifier consuming that FE4 bundle and receipt against its own headers, `cronohash-bundle/2` carrying FE4 through the two-sided §8 issuance window and `cronohash-bundle/3` adding the server receipt and Full in the production verifier over a lab chain with a real UTXO set — regtest laboratory only, no §8 anchor ever run live — six holes from an internal adversarial code audit closed, and a Portuguese-first local app installable on Windows since v1.6.0, unsigned, tested as a user under Wine in Windows 11 mode, not yet retested by the author on real Windows 11). Not a standard, not deployed, no adoption, no live issuance anchor, no live signed anchor, mail diversity measured on a synthetic corpus of 2,326 messages in 36 classes, per-class table in `docs/research/2026-12-17-round-203-mail-diversity.md` — a synthetic corpus measures the shapes it was told about, so that is not a percentage of real mail (HTML-only refused by decision), no licensed representative sample of real mail, no independent audit (the adversarial audit is internal) — see README.md for the current limits. An invitation to build the rest.
**Languages:** English (this file) · Português: [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md)

---

## Abstract

Email is treated by courts, governments, companies, journalists, and historians as a document — with an author, a date, recipients, and a content that can decide a trial, end a career, or move a market. Email was never designed to be a document. It was designed to deliver text between servers that trusted each other.

This whitepaper argues that the gap between *how email is used* and *how email is built* is now a systemic legal risk, and proposes a concrete, optional, open, and cheap remedy: a **Forensic / Auditable Email** mode built on four integrated layers — (1) local author signature, (2) salted cryptographic hash, (3) signed delivery receipt, and (4) public timechain anchoring of Merkle-tree roots — that together remove blind trust in any central server, keep content itself off the public chain (not "privacy at 100%" — a salt-holder can dictionary-attack a short body; round 14), and produce evidence that can be checked independently, years later, by anyone holding the bundle, the pinned public keys and the chain headers, without asking the provider to vouch for itself. What it proves is stated narrowly throughout: whoever held the key signed the covered content, and that content existed no later than a public bound (inside a two-sided window in the issuance form) — never, by itself, which person held the key.

The proposal is addressed first to the largest providers of institutional email in the world, and then to the IETF and every other provider as an open standard. It is deliberately incremental, backward-compatible, and opt-in. Ordinary email is untouched.

---

## 1. Context and legal relevance

### 1.1 Email is already a legal document in practice

In virtually every jurisdiction:

- An email from a public official ordering, authorizing, or approving an act is treated as an official act, or at least as evidence of one.
- An email between executives approving a transaction is treated as a corporate record.
- An email produced in discovery (*e-discovery*, *produção de provas*) is treated as a document whose authenticity can decide a case.
- An email leaked to the press is treated by the public as proof of what was said, by whom, and when.

Courts have adapted to this reality with rules about authentication (e.g., US Federal Rule of Evidence 901), chain of custody (e.g., Brazil, Code of Criminal Procedure, art. 158-A et seq., introduced by Law 13,964/2019), and electronic signatures (e.g., EU eIDAS Regulation 910/2014). But all of those rules assume, explicitly or implicitly, that the underlying record is *capable* of being authenticated. This paper argues that, in the dominant architecture, it often is not — at least not against the most dangerous adversary: the operator of the infrastructure itself.

### 1.2 The "fruit of the poisonous tree"

In criminal procedure, evidence obtained illegally — or a proof whose origin is compromised — can contaminate everything derived from it. In the United States this is the *fruit of the poisonous tree* doctrine (*Wong Sun v. United States*, 371 U.S. 471 (1963)). In Brazil, art. 5, LVI of the Constitution renders inadmissible evidence obtained by illicit means, and art. 157 of the Code of Criminal Procedure extends that inadmissibility to evidence derived from it. Similar principles exist in most civil-law and common-law systems.

The consequence is systemic, not individual: **a vulnerable original proof does not merely weaken one case; it creates nullities, retrials, and systemic legal insecurity.** If an email that grounds a search warrant, an indictment, an impeachment, or a corporate dismissal can plausibly have been fabricated by the party that controls the server, then every downstream act inherits that doubt. The defense does not need to *prove* forgery; it needs only to make forgery *plausible* — and under the current architecture, it is.

### 1.3 Why now

Three trends converge:

1. **Concentration.** A handful of providers carry most institutional email. Server X-to-Server X traffic is, for practical purposes, intra-provider: one operator controls both ends.
2. **Centralization of trust.** DKIM, SPF, and DMARC — valuable anti-spam and anti-phishing tools — have quietly become the *de facto* authenticity mechanism for email in court, even though they were never designed for forensic rigor.
3. **Capability.** The cryptographic primitives needed to fix this — hardware-backed signing, Merkle trees, public timechains, OpenTimestamps — are mature, cheap, and already deployed at scale in other domains (software supply chain, certificate transparency, document timestamping). The missing pieces are a standard, canonicalization that survives real-world mail, key custody people can actually keep, and a decision to deploy — the primitives alone were never the hard part.

---

## 2. The structural problem

### 2.1 What DKIM, SPF, and DMARC actually prove — and what they do not

| Mechanism | What it proves | What it does not prove |
|-----------|----------------|------------------------|
| **SPF** | The sending server was authorized by the domain owner (at the time of the check) | Who wrote the message; that the content was not altered after sending; anything years later |
| **DKIM** | A server holding the domain's private key signed the message (or selected headers + body hash) at some point | That a *human author* wrote it; that the server did not fabricate it; that the signature is still verifiable after key rotation |
| **DMARC** | The domain's policy for alignment of SPF/DKIM, and a reporting channel | Authorship, delivery, or long-term authenticity |

DKIM is the closest to a forensic tool, and its limits are instructive:

- **It is a server signature, not an author signature.** The private key lives on the provider's infrastructure, under the provider's administrative control. Whoever controls the server — a rogue administrator, an attacker who compromised it, or the provider itself under coercion — can sign *any* message as if it came from *any* user of that domain.
- **It is bound to a session, not to a person.** Authentication to the webmail session (password, cookie, OAuth token) is not cryptographic proof that the titular human composed the content. Session hijacking, admin impersonation ("send as"), and lawful-access tooling all break the link between "the account sent it" and "the person wrote it."
- **It expires by design.** DKIM keys rotate. Old public keys are removed from DNS. A message from five years ago may be cryptographically unverifiable today — not because it was forged, but because the infrastructure that could have verified it has moved on. For a legal system that must judge events years after they happened, that is a structural defect.
- **It proves nothing about delivery.** DKIM says nothing about whether the message reached its recipient, when, or in what form.

None of this is a criticism of DKIM's designers. DKIM was designed to fight spam and phishing at internet scale, and it does that well. The error is *ours*: treating an anti-spam mechanism as a forensic standard.

### 2.2 The four critical fragilities

**Fragility 1 — Dependence on the server (the single-operator problem).**
When the same provider controls origin and destination, or retains old private keys after rotation, there is no mathematically independent proof that a message was not altered or fabricated retroactively. The provider is simultaneously the witness, the custodian, and a potential interested party. No legal system would accept that arrangement for a paper archive: the archivist cannot also be the sole witness to the archive's integrity. Yet we accept it for email.

**The point, stated as a principle — the server cannot be its own witness.** There is not even a timechain that proves when an email was really issued. Every timestamp in a message — `Date:`, DKIM `t=`, `Received:`, the server log — is the server's own assertion about time. We are therefore *forced to believe the server*: forced trust, not proof. That is why the design requires an **external validator** — a witness that is independent of the provider, independent of sender and recipient, public and verifiable by anyone, append-only in practice, and distributed rather than a single trusted party that could itself be coerced (a single RFC 3161 timestamp authority is external but still a single point of trust; a public timechain is external *and* distributed, maintained by thousands of independent parties with no interest in any particular email). The external validator does not prove the content is true, and it proves existence *no later than* the anchor, not the exact minute of creation — but it breaks the server's monopoly on time, and without it the other proofs collapse too: a retained key can backdate a signature just as easily as it can backdate a log.

**Fragility 2 — Authorship tied to a session, not to the author.**
The server signs the sending; it does not cryptographically prove that the human holder drafted the content outside the cloud's control. Delegated sending, shared mailboxes, admin "send as," API sending, and compromised sessions all create plausible deniability — in both directions. A genuine author can deny a real message ("someone used my account"), and a forger can attribute a fake message to a real author ("it came from their account").

**Fragility 3 — "Drawer proof" (existence without transmission).**
A timestamp — even a trusted timestamp (RFC 3161) — attests that a hash existed no later than the authority's stated time, if you trust the authority. It does not prove that the file was *transmitted* to anyone, *received* by anyone, or received *in that form*. A party can timestamp a message it never sent, or send a different message from the one it timestamped. Forensic evidence of an email should also attest the *communication*, not merely the existence of a document in a drawer — with the limit, stated in §3.3, that a receipt is a key holder's attestation, not an observation of delivery.

**Fragility 4 — Expiration of validation.**
Key rotation and DNS removal make independent audit difficult or impossible years after sending. Long-term validation (LTV) — embedding revocation status and timestamps so a signature remains verifiable after certificate expiry — exists for PDF and S/MIME signatures (ETSI EN 319 142, RFC 4998 Evidence Record Syntax) but is not the default for email. The result: the older and more important a message becomes, the harder it is to verify.

### 2.3 The adversary, stated plainly

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full model. In brief, the design must withstand:

- **A malicious insider** at the provider (administrator, engineer, contractor) with access to mail stores, logs, and signing keys;
- **An external attacker** who has compromised provider infrastructure;
- **A coerced provider** — compelled by a state, by a court order, or by extortion to fabricate, alter, or delete a message, and to produce a plausible log trail;
- **A malicious sender or recipient** who later denies, alters, or fabricates a message for litigation advantage;
- **A compromised endpoint** — the author's device — which is *out of scope* for server-side defenses, but which local hardware signing raises the cost of significantly.

The design does **not** need to withstand a state that can rewrite a major public timechain, or an author who willingly signs a false statement. No system can prove that a signed statement is *true*; it can only prove that *whoever held a specific key signed a specific content, that the signature existed by a public bound, and that whoever held a receipt key attested to that hash* — key possession, not personal authorship, which remains a rebuttable inference. That is already far more than email proves today.

---

## 3. The proposal: four pillars

The proposal is that the largest providers develop and offer an optional **"Forensic / Auditable Email"** mode — initially for a major provider's enterprise and government offering, then as an open standard — eliminating blind trust in the server through four integrated layers. Each pillar is necessary; none is sufficient alone.

### 3.1 Pillar A — Local cryptographic signature (key possession, not authorship)

**Rule:** The message must be signed digitally *on the sender's device*, with a private key under the sender's exclusive control *as a deployment premise* — the protocol cannot observe custody, and exclusive control is a goal to be evidenced, not a guarantee it supplies — before the message reaches the server.

**Mechanisms (any of them, interoperably):**

- **S/MIME** with a certificate issued to the natural person (not to the domain), with long-term validation (LTV) — embedded OCSP/CRL status and a trusted timestamp so the signature remains verifiable after expiry;
- **OpenPGP** with a key held on a hardware token or in the device's secure enclave;
- **Official certificates** — e.g., ICP-Brasil (Brazil), eIDAS qualified certificates (EU), or government-issued certificates elsewhere — so the signature may carry the legal effect the applicable regime gives that certificate — a legal presumption about the signer, which is not the same thing as cryptographic proof of who held the key. A certificate does not remove the verifier's own work either: the public key it will accept for an author must be pinned from the verifier's own source, because a bundle carrying its own key and certificate chain can nominate its own author.

**What FIDO2 / passkeys cannot do.** A passkey cannot sign a message hash. WebAuthn defines only two ceremonies — registration and authentication — and an assertion signs only `authenticatorData || SHA-256(clientDataJSON)`; the only relying-party-controlled input is the `challenge`, and there is no standard operation that signs caller-supplied document bytes (W3C WebAuthn issue #1608, open since 2021, proposes general hardware-backed signatures; none has shipped). A passkey's real role in this design is narrower and honest: it authenticates the user to the mail client, authorizes the release of the S/MIME key held in the device's secure enclave or hardware token, and supplies the user-verification gesture (biometric / PIN) as the activation factor for signing. The document signature itself comes from the S/MIME / PGP key, never from the passkey. Synced passkeys are copyable by design — their keys must be exportable to sync — so a forensic signature must record whether its key was device-bound or syncable, and a verifier must report it (NIST SP 800-63B-4, July 2025, bars syncable authenticators from AAL3 for exactly this reason). See `docs/research/2026-12-09-round-03-signing-mechanism.md`.

**The adoption problem, stated plainly.** S/MIME is the only real mechanism, and it has roughly 25 years of near-zero consumer adoption behind it: certificates cost money and identity proofing, key management fails for ordinary users. This proposal does not claim to solve S/MIME adoption. Its honest sequencing is enterprise and government first — the customers who already hold user certificates — with consumer use following only if client support and certificate issuance ever become frictionless. The standard makes S/MIME *usable as forensic evidence*; it does not make S/MIME *popular*.

**What it changes:** If custody holds, forging a verifying message requires the key, the author's device, or control of the signing client — not merely admin access to a cloud account. That last route is real: a web client whose code the provider serves each session can be made to ask the key to sign something other than what the author sees, so independently installed clients and hardware keys with a trusted display are a stronger story than provider-served JavaScript. A server administrator can still *delete* a message (availability is a separate problem), but cannot, alone and without the key, *create* one that verifies under the author's key.

**What it does not do:** It does not prove the *content is true*, and it does not prove *who* signed it. It proves whoever held the key signed that exact covered content; personal authorship is a rebuttable inference from custody evidence, and a shared, leaked or stolen key produces an identical signature. It also does not help if the author's device is compromised — but compromising one device at a time is a fundamentally different (and far more expensive) attack from compromising one server that serves millions.

**Improvement over the original draft:** The signature must cover the *salted hash* defined in Pillar B, not the raw body alone — so that a single signature simultaneously attests to content, attachments, critical headers, and the salt. And the signature must be LTV: a signature that cannot be verified in ten years is not a forensic signature. The signed payload must also be domain-separated — naming this protocol, the author role, a version and the intended public key alongside `H` (proof-of-concept `FE-AUTHOR-1`, research round 28): a signature over the bare digest, however genuine in another context where the same key signed the same 32 bytes (a document hash, a hash challenge, another protocol), must not verify as a forensic-email signature, because that act never meant this protocol. There is no legacy bare-digest form to fall back to; domain separation still does not stop an author tricked into signing this payload, which is a user-interface and key-custody problem.

**Canonicalize first, encapsulate never (in the recommended form).** The message is canonicalized and hashed as authored, *before* any `multipart/signed` encapsulation: wrapping it first would change the MIME tree FE4 binds — a new container, a signature part, re-encoded entities — so the digest would be of the wrapper, not of the message the author wrote, and every mail agent that re-wraps differently would hash differently. The recommended form is therefore a **detached signature over the FE4 digest**, in the domain-separated payload above, transported beside the message (headers or bundle), leaving the canonicalized message byte-identical to what was hashed. A deployment that insists on `multipart/signed` transport must define which inner entity is canonicalized and prove the two readings agree; this proposal does not define that profile. And the honest status of the mechanisms listed above: the proof of concept signs with **Ed25519 only — it does not implement S/MIME, CMS or OpenPGP**. S/MIME with LTV is the proposed deployment mechanism, unimplemented and unmeasured in this repository, and nothing in the test suite is evidence about it.

### 3.2 Pillar B — Cryptographic hash with high entropy (integrity and privacy)

**Rule:** For every forensic message, compute the digest of its format — FE3 (frozen) or FE4 (the MIME tree bound) — exactly as specified here and in the normative files. An earlier draft of this section printed a one-line sketch with the fields in the wrong order and none of the framing; it was not implementable, and a forensic standard must not carry a copyable wrong formula. `framed(x)` is an 8-byte big-endian length prefix followed by `x`; every count is 8-byte big-endian; `freshness_flag` is the single byte `0x00`, or `0x01` followed by `B_F`, the 32-byte freshness block hash, in the §8 issuance form (HASH_TIME_BINDING.md §8) and only there.

```
FE3:  H = SHA-256( "FE3"
                 || framed(canonical_body)
                 || framed(covered_headers)
                 || count64(attachments)
                 || SHA-256(attachment_1) || ... || SHA-256(attachment_n)
                 || freshness_flag [|| B_F]
                 || framed(salt) )

FE4:  H = SHA-256( "FE4"
                 || framed(canonical_body)      # FE3's, exactly
                 || framed(covered_headers)     # FE3's, exactly
                 || framed(entity_tree)         # names, types, dispositions,
                                                # parameters, order, nesting
                 || freshness_flag [|| B_F]
                 || framed(salt) )              # exactly 32 bytes
```

The tag is each format's own, so an FE3 digest never verifies as FE4 and a presenter cannot downgrade a signed message to the format whose names are unbound. Every field is length-prefixed and the count and the freshness presence are explicit, so no bytes can be shifted between body, headers and the attachment run, and absent never collides with empty. `salt` is a fresh 256-bit random value generated per message. The formula alone is still not the specification: what `canonical_body`, `covered_headers` and `entity_tree` are — and which mail is rejected rather than guessed at — is normative in ARCHITECTURE.md §2.4–§2.5 (FE3) and `proof-of-concept/FE4.md` (FE4), implemented as `message_hash` in `proof-of-concept/merkle_demo.py` and `message_hash_fe4` in `proof-of-concept/mail_fe4.py`, with golden vectors pinning both. Implement from those; this section exists so that no reader implements from a sketch.

**Why a salt matters — and its limit (corrected, round 14):** A hash of a short, predictable message ("Approved.", "Yes.", "Proceed.") is vulnerable to dictionary attack. A fresh 256-bit salt makes *precomputation* infeasible and blocks the attack by an observer who does not hold the salt (a reader of the public anchor/log alone), and makes identical messages unlinkable by hash. It does **not** make brute force meaningless against a salt-holder: the salt is *not* secret — it is stored with the message, travels in a header, and is transmitted with the verification bundle — so a holder who also knows the covered headers (which travel in clear) tests each candidate body with one SHA-256; the known salt adds no work. Measured in the proof-of-concept: "Approved." is recovered from a 2,000-candidate dictionary in 375 attempts, and 200,001 candidates take ~7.9 s in the unoptimized Python demo (~25,000 candidates/s; an optimized attacker is far faster). The salt must be fresh and unpredictable per message — reuse leaks equality of identical messages — but freshness is unlinkability, not dictionary resistance.

**Why the hash covers headers and attachments:** A message is not only its body. The `To`, `Cc`, `Date`, `Subject`, `Message-ID`, and `In-Reply-To` headers are part of what a court must establish. Attachments are part of the document. A hash that covers only the body lets an attacker change the recipient list or swap an attachment without detection.

**Privacy (corrected, round 14):** To an observer without the salt, the hash gives no practical way to test guesses about the content (assuming a fresh unpredictable salt and SHA-256 behaving as expected; "reveals nothing" in the absolute sense is not a claim a hash can make), and publishing the Merkle root discloses no text. That is narrower than "privacy at 100%": a salt-holder can dictionary-attack a short body (above); the set/volume of anchored hashes can leak metadata (§7, item 6); and the bundle (message + salt) is itself confidential. Public anchoring (Pillar D) is compatible with confidentiality only under those stated limits — a short privileged instruction ("Approved.") is exactly the case a salt-holder can recover.

### 3.3 Pillar C — Cryptographic delivery receipt (signed attestation of transmission)

**Rule:** The recipient's server — and, in the strongest mode, the recipient's client — signs the hash it received and returns a verifiable receipt.

**Design:**

- The receipt signs `H` (the message hash), the signature-bound author leaf `SHA-256(H || sig)` — so it cannot be transplanted onto a different author signature over the same `H` — the recipient's identity, the delivery status (`delivered` or `non-delivered`, so a signed bounce cannot be flipped into a delivery), and a timestamp from the recipient's clock (or, better, from a trusted time source). That timestamp is the recipient's assertion; signing it does not make it true, and only anchoring the receipt bounds when the signed receipt existed. The signature must be asymmetric (the proof-of-concept uses Ed25519 since research round 26): a symmetric receipt lets whoever can verify it forge delivery that never happened, and the verifier must pin the recipient's public key from its own source, because a receipt carrying its own key proves nothing about whose key it is. The receipt must also sign which key holder signed it — the recipient's server or the recipient's client (proof-of-concept version 3, research round 27, required with no default): a server receipt is the server key holder attesting acceptance, a client receipt the client key holder attesting arrival on the device — attestations by key holders, not independent observations, and a compromised or dishonest key holder can attest falsely — and an unlabeled receipt lets the weaker artifact be presented as the stronger one with no forgery at all. The signed role stops relabeling after issuance; the verifier must still pin the (public key, role) pair from its own source, because the role is the signer's assertion and only the verifier's record stops a server key holder asserting "client" at issuance — which also means distinct keys per role, since one key used for both collapses the distinction.
- The receipt is returned to the sender and stored alongside the message in both mailboxes.
- The receipt is itself hashed and included in the Merkle batch for anchoring (Pillar D), so the *attestation* is also time-anchored: the anchor bounds when the signed receipt existed, not when delivery in fact happened, and the time claimed inside the receipt remains the signer's claim.
- A **signed non-delivery receipt** is equally required: if a message is rejected, bounced, quarantined, or suppressed, the recipient's server must sign a statement to that effect. A cooperating provider cannot suppress a message without leaving that signed trace. A provider that drops the message and signs nothing cannot be compelled by cryptography: the sender holds an absence where a receipt was due — a gap that is itself evidence, but not proof of suppression, since outages and misconfiguration leave gaps too. And a dishonest receipt key holder can attest delivery that never happened; the receipt's value is that the claim is signed, specific and anchored, not that it cannot be false.

**Why this matters:** This narrows the "drawer proof" gap. A timestamp bounds existence; a receipt adds a signed, anchored attestation of *communication* by whoever held the receipt key. The full chain is:

```
author signs H  →  sender's server transmits H  →  recipient signs receipt(H)  →  receipt is anchored
```

Each step is signed by a different *key*, which is not always a different party: when sender and recipient share a provider, the server receipt comes from the same operator, and a verifier must say so. To fabricate the whole chain after the fact an attacker would need the author key, a receipt key the verifier pins, and a place in a past anchor — the last being what the chain makes costly. Fabricating it *prospectively*, with the keys in hand and anchoring on schedule, needs no attack on the chain at all; no timestamp stops a planner.

**Relationship to existing standards:** This builds on, rather than replaces, Message Disposition Notifications (MDN, RFC 8098) and Delivery Status Notifications (DSN, RFC 3464). Those standards define *that* a receipt exists; this proposal defines *that the receipt is cryptographically signed over the hash* and *that it is anchored*.

### 3.4 Pillar D — Anchoring in a public timechain via Merkle trees (public time, append-only in practice)

**Rule:** Periodically, the leaves of messages and receipts are grouped into a Merkle tree — a leaf never being the raw message hash `H` (step 1 below). Only the tree's root is anchored in a public, distributed timechain.

**How it works (see ARCHITECTURE.md §5 and the proof of concept):**

1. Over a period (e.g., 10 minutes), collect the leaves `L_1 … L_n` of all forensic messages and receipts in that period. In a signed mode a message's leaf payload is the signature-bound `SHA-256(H || sig)` (ARCHITECTURE.md §5.1), so the anchor dates the signature as well as the content; **raw-`H` leaves are prohibited in signed modes**, because a key obtained later could sign any old anchored hash. The unsigned Lite mode (§4, item 9) has its own domain-separated leaf, `SHA-256("FE-LITE-1" || 0x00 || H)` — existence only, never authorship or delivery, and never upgradeable into a signed claim after the fact, since no signature was in the anchored leaf. A receipt enters as its own signed artifact.
2. Build a Merkle tree; compute its root `R` (32 bytes).
3. Anchor `R` in a public timechain — for example, by embedding it in a Bitcoin transaction (OP_RETURN) via OpenTimestamps, or by publishing it to a transparency log that is itself anchored.
4. Publish, alongside each message, a **Merkle inclusion proof**: the logarithmic-size list of sibling hashes that lets anyone recompute `R` from `L_i`.
5. Anyone holding the bundle and the chain headers can verify offline, years later: `L_i` → (proof) → `R` → (block) → the block's place in the chain. Therefore `L_i` — and, in a signed mode, the signature inside it — existed **no later than** that block's inclusion — a bound with the block-stamp slop of §3.5, not an instant, and only as durable as the chain and the headers the verifier trusts.

**Why Merkle trees:** Anchoring every message individually would be expensive and wasteful. A Merkle tree aggregates an arbitrary number of messages into a single 32-byte root. One root can commit to one message or to a very large batch; the on-chain cost per message falls as the batch grows, while collecting hashes, distributing proofs, storing bundles and supporting users still cost real money. The inclusion proof is `O(log n)` — for a million messages, about 20 hashes.

**Why a public timechain:** A timestamp issued by the same provider accused of forgery is not independent evidence. A timestamp in a public, distributed ledger, append-only in practice — maintained by thousands of independent parties with no interest in any particular email — is. To backdate a message, an attacker would need to rewrite the public chain: rewriting Bitcoin's history at depth would require redoing that work faster than the honest network extends it — enormously costly and publicly visible, not "infeasible" in any proven sense, and shallow reorganizations are routine, which is why confirmations and a checkpoint matter. That is the difference between "trust the provider's log" and "verify the world's clock."

**Mandatory rule — the blockchain must be external and public.** The hash and the time must be stored on an external public blockchain, independent of the sender, the recipient, and every mail provider involved. A private or permissioned chain run by the provider, or a provider's own log, does not count: it is the server witnessing itself under another name. The hash is stored on-chain in committed form — the Merkle root commits to every hash in the batch, so no committed hash can be altered without changing the root, short of a SHA-256 collision — and anyone must be able to verify `leaf → proof → root → block` without a provider account or cooperation. A chain qualifies only if it is public, permissionless, append-only in practice, independent, and durable (ARCHITECTURE.md §5.4). "Public" alone is not enough: a small chain one party could cheaply rewrite does not qualify.

**Why not put the hash of every message directly on-chain:** Cost and scale. A Merkle root is one anchor per period per anchorer. The reference design anchors one root per 10-minute period per participating provider (or per independent anchor service). At Bitcoin fee levels measured in December 2026 (~1–4 sat/vB, BTC ≈ US$ 50,000), that is roughly US$ 10–45 per day per anchorer — trivial against the value of the evidence. But the fee market spikes: average fees reached ~US$ 31 (May 2023), ~US$ 38 (December 2023), a record ~US$ 128 (20 April 2024), and ~US$ 83 (March 2025). At the April 2024 peak, one anchor cost ≈ US$ 126 and a day of 10-minute anchoring ≈ US$ 18,000. The anchorer therefore needs a published fee policy — pay, defer, or raise via replace-by-fee — and a stated maximum deferral, because deferral widens the send-time window (see §3.5 and IMPLEMENTATION.md §4.1). The cost claim is a dated measurement plus a policy, not a permanent price.

**Multi-chain anchoring (improvement):** The standard should permit — and high-value deployments should use — anchoring the same root in *two or more* independent timechains (e.g., Bitcoin and Litecoin, the named candidate second chain — ARCHITECTURE.md §5.4 — or Bitcoin and a transparency log anchored in Bitcoin). Redundancy protects against the failure or compromise of any single chain.

**What anchoring proves — stated precisely:** Anchoring proves that the hash existed **no later than** the anchor time. It does *not* prove that the message was created *at* that time (it could be older), and it does not prove the content is true. Combined with the author signature (which binds the content to whoever held the key — not, by itself, to a person) and the delivery receipt (a receipt key holder's signed attestation over that hash), the three together give: *whoever held this key signed this covered content, whoever held the receipt key attested to it, and both existed no later than their public bounds*. That is the forensic core.

### 3.5 The two proofs the whole design rests on — content hash and time anchor (the Hash-Time Binding layer)

Pillars B and D together form a named, reusable layer of this project: **Hash-Time Binding** — the fusion of a salted content hash with a public timechain anchor, specified on its own in [HASH_TIME_BINDING.md](HASH_TIME_BINDING.md). They are not two features among four. They are the two proofs on which everything else hangs, and they must be stated precisely, because each proves one thing and one thing only.

**Proof 1 — the hash proves the content itself was not altered.** Recompute `H` from the message the verifier holds (body, attachments, critical headers, salt, in canonical form) and compare it with the `H` the author signed. If the covered content changed after the hash was computed in any way that survives canonicalization — one word in the body, one digit in an attachment's bytes, one recipient in a covered header — the recomputed hash is different (short of a SHA-256 collision) and verification fails; what canonicalization deliberately normalizes away, line endings for instance, changes nothing, because the proof is of the same canonical covered content, not of the same raw file. The alteration is *detected*, not prevented, and only inside the covered set: transport headers and how a client renders the message are outside it in every format here, and attachment filenames and declared types are outside FE3 (FE4, v1.1.0, binds them and the MIME tree, since v1.2.0 the strict verifier checks the FE4 CLI bundle and its anchor sidecar against its own headers, one-sided in time; and `cronohash-bundle/2` carries FE4 through the two-sided §8 issuance window `[F, A]` in the production verifier — a regtest laboratory, never anchored live — while `cronohash-bundle/1` remains FE3, names and types unbound, and must be read with that limit), so an edit there is not hidden by the hash — it is simply not addressed by it, which is why the covered set must be read as part of the verdict. That is the whole point of a forensic proof.

Three limits must be stated honestly. First, the hash proves the content was not altered *after* it was hashed and signed; it says nothing about content that was already altered *before* hashing — a message written under coercion, or a draft the author never saw, hashes just as cleanly. Second, a hash alone proves nothing about *who* created the content: that is what the author signature (Pillar A) narrows, by binding `H` to whoever held a key the server is not supposed to hold — still key possession, not a person. Third, a hash alone proves nothing about *when*: a hash has no clock in it. That is what the anchor adds.

**Proof 2 — the timechain bounds the date and time; it does not prove the real instant.** The anchor proves that the hash existed **no later than** the anchor time `A` — the block time of the transaction that carries the Merkle root. It does not prove the message was created *at* `A`, and it does not prove it to the second. What it proves about the claimed send time `S` is a consistency test with a window:

- Let `S` be the send time the author claims (the `Date:` header covered by the hash).
- Let `A` be the anchor time, and `T` the anchor period (10 minutes in the reference design).
- `S ≤ A` means only *not contradicted*: every earlier date passes a one-sided test, so a fabrication claiming 2010 and anchored today is "consistent" in the basic form. `S > A` against a raw miner-chosen stamp is not clean falsity either — a block stamped low can false-reject an honest claim (HASH_TIME_BINDING.md §8.5). The two-sided issuance window `[F, A]`, with confirmation-delayed bounds, is the form in which a claimed date outside the window actually fails.
- The provable statement is therefore: *this exact content existed no later than `A`, and its claimed send time `S` is not later than `A`*. With a 10-minute anchor period and six block confirmations, the window between the earliest the message could have been anchored and `A` is on the order of **one to three hours** — not seconds, and not "tens of minutes": block timestamps are miner-chosen (valid if greater than the median of the previous 11 blocks and less than network time + 2 hours), and six confirmations add about an hour. Under fee-market congestion the window grows further if the anchorer defers rather than pays (IMPLEMENTATION.md §4.1), and in the worst case it is unbounded — a verifier MUST report the actual window, including any congestion delay. Shortening `T` tightens the window; it cannot eliminate it, because anchoring is periodic by design. Do not confuse that slop with the issuance form's window: `[F, A]` in the reference configuration is about **one to two hours** (HASH_TIME_BINDING.md §8.3), and it is two-sided, which the basic anchor's bound never is.
- The delivery receipt, itself anchored (Pillar C), adds a second bound: the signed attestation existed no later than the receipt's anchor. It does not bound when the message in fact reached anyone.

**Why the two proofs need each other.** A hash without an anchor is undated: a retained key can re-sign an old hash with a backdated `Date:` header and the hash still verifies. An anchor without a hash is empty: a root proves *something* existed at that time, but without the hash there is nothing to tie it to *this* message. Together, and only together, they give the sentence the whole proposal exists to make true: *whoever held this key signed this exact content, and this exact content existed no later than this public time*. The signature binds the hash to the key-holder (personal authorship is a further, rebuttable inference from key custody); the Merkle proof binds the hash to the root; the anchor binds the root to public time. Break any link and verification fails — which is exactly what a forensic standard must do. That sentence is true only because the anchored leaf binds the signature: the Merkle leaf for a message is `SHA-256(H || sig)` (ARCHITECTURE.md §5.1), so the anchor proves the signature existed no later than `A` as well. Under raw-`H` leaves it would be false — a key obtained later could sign any old anchored hash — which is why raw-`H` leaves are not permitted in signed modes, and the unsigned Lite leaf is domain-separated (`SHA-256("FE-LITE-1" || 0x00 || H)`) and proves existence only: no signature can be read into it afterwards.

---

## 4. What the design improves on — a summary of enhancements

The original draft proposed the four pillars correctly. This whitepaper strengthens it in the following ways (each is developed in the companion files):

1. **LTV signatures.** Signatures must remain verifiable after certificate expiry, with embedded revocation status (ARCHITECTURE.md §3).
2. **Canonicalization.** A precise canonical form for body, headers, and attachments is defined *before* hashing, so that two implementations produce the same hash for the same message (ARCHITECTURE.md §2).
3. **Signed non-delivery.** Suppression by a cooperating server leaves a signed trace; silence leaves a reportable gap, not proof (§3.3 above).
4. **Multi-chain anchoring.** One chain is a single point of failure; the standard permits several (ARCHITECTURE.md §5).
5. **Transparency log as an intermediate layer.** A Certificate-Transparency-style log (e.g., Trillian) can provide fast, auditable, append-only publication of roots, with the timechain as the ultimate anchor (ARCHITECTURE.md §5.3).
6. **Post-quantum readiness.** Classical signatures (Ed25519 / ECDSA) are the default today; the format reserves a field for a second, post-quantum signature (ML-DSA, FIPS 204) so that signatures made *before* a cryptographically relevant quantum computer exists, and anchored then, keep a second leg to stand on (ARCHITECTURE.md §6). Adding the field later rescues nothing already signed classically alone, and the anchor chain's own assumptions would be under pressure at the same time.
7. **Key-compromise and key-loss handling.** A revocation and rotation protocol, and a rule for what a verifier should conclude when a key is later reported compromised (THREAT_MODEL.md §4).
8. **Verification bundle.** A single, portable exhibit — message + salt + signature + receipt + Merkle proof + anchor reference. Deliberately *not* self-contained as to trust: the author and receipt keys, the chain checkpoint and the headers must come from the verifier's own sources, because a bundle that carries its own trust roots can nominate its own author (ARCHITECTURE.md §7).
9. **Graduated modes.** Not every email needs the full stack. The standard defines *Forensic-Lite* (no signature, no receipt: the domain-separated leaf payload `SHA-256("FE-LITE-1" || 0x00 || H)` anchored — existence no later than the bound, and nothing else; any earlier claimed date passes a one-sided test, and authorship and delivery are not addressed at all) and *Forensic-Full* (signature + hash + receipt + anchor), so adoption can start where the value is highest (ARCHITECTURE.md §8). As implemented (v1.3.0, `cronohash-lite/1`, `production_verifier.py verify-lite`), Lite requires the freshness commitment, so the production verdict is the two-sided window `[F, A]` for the committed form, with no author key; one-sided Lite (anchor only) is analyzed as a bound and is deliberately not a production path. Lite is not a first step that a signature later completes: the signed modes anchor a different leaf, `SHA-256(H || sig)`, so a Lite anchor can never be upgraded into evidence that a key holder signed anything by that bound. Since v1.4.0 the receipt and Full do exist in the production verifier, in a regtest laboratory and nowhere live: `cronohash-bundle/3` is `/2` plus exactly three mandatory fields (a server — Level 1 — receipt under the unchanged `FE-RECEIPT-3`, its Merkle proof and its anchor), `/1`, `/2` and Lite still reject a presented receipt as an unknown field, the receipt composition was decoupled from the FE3 form without changing a signed byte, and the lab chain carries a real UTXO set, so the receipt anchor spends the issuance anchor's change instead of re-spending its coin (scripts and signatures still unmodeled). The server key and the recipient are pinned out of band, the expectation enforced in both directions — a `/3` without the pins is a configuration error with no verdict, and any receipt pin beside `/1` or `/2` rejects it — the claimed time mandatory and capped (7 days generic, 24 hours server, the smaller governing, never bundle- or CLI-widened), and non-delivery verifies as its own attestation, with no reason code in `FE-RECEIPT-3`: named, not filled with unsigned prose. The ceiling is a passing test: the lab delivers no mail, a pinned server key signs "delivered" anyway and every check passes, so a Full verdict credits the signed attestation of whoever held that key, delay and backdating room stated — never delivery observed, never reading, never identity, never operator independence. No client (Level 2) receipt in production yet; a genuine anchored one refuses.
10. **Abuse and coercion analysis.** The design explicitly addresses compelled fabrication, compelled deletion, and the "willing author" problem — and states what it cannot solve (THREAT_MODEL.md §5).

---

## 5. Strategic impact

If the largest providers lead this as an open standard and implement it natively in their mail services, they do not merely protect its government and enterprise customers against fraud and chain-of-custody challenges. It establishes the new global standard of documentary authenticity in electronic communication — turning part of what email claims about the past — covered content, key possession, a public time bound — into something checkable, and leaving the rest honestly labeled as claim.

The competitive and institutional logic is straightforward:

- **For governments:** A government that adopts forensic email can show, years later, that an order's covered content was signed under a given key inside a public window, and can expose an attributed order that has no such signature or anchor — while who held the key, and whether the order was lawful or wise, remain questions of custody and law. That is a sovereignty interest, not a feature request.
- **For enterprises:** Compliance, internal investigations, and litigation hold all depend on email a single administrator, without the keys, cannot fabricate into a verifying bundle — denial by a key holder who claims the key was shared or stolen remains possible, and is a custody dispute, not a cryptographic one.
- **For courts:** A standard verification bundle reduces the cost and uncertainty of authenticating email, and reduces the number of cases that turn on a "he said, the server said" dispute.
- **For providers:** The first provider to offer forensic email credibly differentiates itself on trust — the one asset a communications provider cannot buy back after losing it. And because the standard is open, the provider does not lock customers in; it gives up the ability to forge alone.
- **For the public:** The citizen gains a defense that does not depend on trusting the state or the provider: if the state produces an email as evidence against them, they can demand the verification bundle — and if it does not verify, the email should not carry decisive weight on a server's word alone — what a court admits remains the court's call.

---

## 6. Costs, scale, and feasibility

| Item | Cost / scale |
|------|--------------|
| Per-message hash + salt | Microseconds of CPU; 32 bytes + 32 bytes stored |
| Per-message signature | One hardware-key operation (already done for S/MIME users) |
| Per-message receipt | One signed response; stored with the message |
| Per-period Merkle tree | `O(n)` hashing; trivial for any mail server |
| Per-period anchor | One 32-byte root per period; one on-chain transaction per period per anchorer (US$ 10–45/day at fees measured Dec 2026; US$ 100+/anchor in congestion — see IMPLEMENTATION.md §4) |
| Inclusion proof per message | `O(log n)` hashes (e.g., ~20 × 32 bytes for a million-message batch) |
| Verification | Offline, open-source, seconds |

There is no per-message on-chain transaction and no content published. There *are* new parties and costs, stated rather than wished away: an anchorer trusted for inclusion and liveness (not for time), miners paid for block space, key issuance and custody, and changes to clients and to the receipt flow even where SMTP transport itself is untouched. The anchorer does not need to be the provider: an independent non-profit anchor service can anchor roots on behalf of many providers, and a provider can anchor its own roots as well (dual anchoring).

The hard part is not cryptography or cost. It is agreement on formats, canonicalization, and the semantics of verification — that is, a standard. That is why this proposal is published as a draft for public debate, not as a finished product.

---

## 7. Limitations — stated honestly

1. **It does not prove truth.** A person can sign a false statement. The system shows key possession at signing, integrity of the covered fields, a signed receipt attestation, and a public time bound or window — not personal authorship, not delivery as an observed fact, and not veracity. A shared, leaked or stolen key signs identically.
2. **It does not protect a compromised author device.** If the author's hardware key is stolen and used, the forgery will verify. Mitigations (PIN, biometrics, revocation, and the fact that compromising devices one by one does not scale) raise the cost, but do not eliminate the risk.
3. **It does not guarantee availability.** A provider can still delete a message. What a provider without the keys cannot do is delete it *and* produce a different history that verifies under those keys in that past anchor. The root remains, but a root alone does not name a message: the absence is only demonstrable to someone who kept the bundle or the proof — especially if the recipient holds a copy and a receipt.
4. **It does not solve compelled signing.** A person coerced into signing a message produces a valid signature. No cryptographic system solves coercion; legal systems address it through duress doctrines and corroboration.
5. **It depends on the long-term survival of the timechain.** Multi-chain anchoring and the transparency-log layer mitigate this, but the ultimate anchor is only as durable as the public ledger it uses. Bitcoin's ledger is the most durable public ledger that exists today; that is a factual claim about its history, not a guarantee about its future.
6. **It creates a new metadata risk if implemented carelessly.** The *set* of hashes anchored in a period could, in principle, reveal the *volume* of forensic mail sent by an organization in that period. The mitigation is aggregation: anchor roots that mix many organizations' hashes, or anchor at a coarse granularity, so that a single organization's volume is harder to isolate — the anchorer itself still sees what it was given and when, and timing correlation is reduced, not eliminated. The standard must address this explicitly.
7. **It does not fix the past.** A message from 2010 — or from before forensic mode existed — cannot be retroactively made trustworthy. A DKIM check conducted years later neither proves such a message genuine (a retained key can sign it at any time) nor proves it forged (rotation and DNS removal break genuine mail). See [LEGACY_EMAIL.md](LEGACY_EMAIL.md) for the full analysis, the temporal asymmetry principle ("a proof of authenticity must be created at sending time"), the proposed evidentiary tiers (Tier 0 legacy through Tier 3 forensic-full), and the archive-freeze protocol.

---

## 8. Call to action

1. **To the largest providers:** Implement Forensic Mode in their enterprise / government offerings as an opt-in feature, publish the formats as an Internet-Draft, and invite other providers and the IETF to co-author the standard.
2. **To the IETF:** Charter a working group on auditable email. The primitives exist; what is needed is a canonicalization, a header format, a receipt format, and a verification-bundle format.
3. **To governments:** Require forensic email for official communications above a defined sensitivity threshold — and, symmetrically, require the state to produce a verification bundle whenever it relies on an email as evidence in a criminal case.
4. **To courts and bar associations:** Develop evidentiary guidance for the verification bundle, so that a judge does not need to be a cryptographer to admit or reject it.
5. **To cryptographers, lawyers, and engineers reading this:** Attack it. Find the flaw. Propose the better design. Open an issue in this repository.

Email will continue to be used as evidence whether or not it is built to be evidence. The only question is whether we will keep asking judges, juries, and citizens to trust the server — or whether we will give them mathematics instead.

---

## References

- OpenTimestamps — https://opentimestamps.org/ — scalable Bitcoin timestamping; its own material says "trustless", a word this project avoids: calendars are trusted for liveness and for returning proofs, the chain's consensus is an assumption, and verification needs headers.
- RFC 3161 — Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP).
- RFC 3464 — An Extensible Message Format for Delivery Status Notifications.
- RFC 8098 — Message Disposition Notification (MDN).
- RFC 4998 — Evidence Record Syntax (ERS) for long-term archiving.
- ETSI EN 319 122 / 319 142 — CAdES / PAdES digital signatures, long-term validation.
- EU Regulation 910/2014 (eIDAS) — electronic identification and trust services.
- Brazil, Law 13,964/2019 — chain of custody (CPP art. 158-A et seq.); Law 14,063/2020 — electronic signatures; ICP-Brasil.
- US Federal Rules of Evidence, Rule 901 (authenticating evidence); *Wong Sun v. United States*, 371 U.S. 471 (1963).
- Certificate Transparency (RFC 6962) — the model for the transparency-log layer proposed here.
- Haber & Stornetta (1991) — the original timestamping work that underlies timechains.
- NIST FIPS 204 (ML-DSA) — post-quantum digital signatures.

---

*This whitepaper is a proposal for public debate. It does not allege that any provider has forged any email. It argues that the architecture should make forgery *without the author's key* infeasible under standard cryptographic assumptions — a server alone could then neither forge a signature nor retroactively insert one into a past anchor — while a shared, leaked or stolen key still signs identically, so key custody and corroboration remain part of every real case — so that nobody ever needs to trust a denial or an accusation on faith alone.*
