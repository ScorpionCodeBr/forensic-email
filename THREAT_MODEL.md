# Threat Model — Forensic Email

This document states the adversary model explicitly, because a security proposal that does not name its adversary cannot be evaluated. Each threat is stated with: the adversary, their capabilities, what the design defends against, and what it does not.

---

## 1. Adversaries

### A1. Malicious insider at the provider

A system administrator, engineer, contractor, or support agent with privileged access to mail stores, logs, search tooling, and (in the current architecture) DKIM signing keys.

**Capabilities:** Read, alter, delete, or create messages in any mailbox on the provider; alter logs; sign messages with the domain's DKIM key; impersonate a user via admin tooling ("send as", e-discovery export, lawful-access interfaces).

**What the design defends:** Pillar A (local author signature) — the insider does not hold the author's hardware key and cannot produce a valid author signature. Pillar D (timechain anchoring) — the insider cannot backdate a message, because the anchor is outside the provider. A fabricated message will fail verification: no author signature, no Merkle proof.

**What it does not defend:** Availability. The insider can still delete a message. Mitigation is replication: the recipient's copy, the receipt, and the anchor survive deletion from one mailbox. Deletion of *both* copies plus the receipts is detectable as a gap, but not preventable by cryptography alone.

### A1b. The worst case: same company, same provider, same tenant

The easiest forgery is not Server X-to-Server Y. Server X-to-Server X is worse — although both servers can be threatened by an external agent interested in the case. It is an email from an address of a company to another address of the *same* company, inside the *same* tenant of the *same* provider.

In that case there is no second provider at all:

- **One admin console controls both mailboxes.** A super-administrator (or anyone who compromises that account) can read, write, and delete mail in every mailbox in the tenant, impersonate any user, and use the provider's own lawful-access / e-discovery tooling, which, in the wrong hands, is a forgery toolkit with an official interface.
- **One DKIM key signs both sides.** The same operator holds the signing key for the domain. There is no independent signature to compare against.
- **No independent hop exists.** The message never leaves the provider. There is no second server's `Received:` header, no second `Authentication-Results`, no second log. Every artifact that could corroborate the message comes from the same source that is accused of fabricating it.
- **The public launch is the payoff.** The fabricated mail is then "leaked" to the press or published as if it were solid proof. The public cannot verify it: a screenshot is trivially forgeable, and an exported `.eml` file carries headers that are themselves self-asserted. What the public sees is not evidence; it is a *presentation* of evidence, with the verification step removed. Reputational damage is done long before any court examines the file — and often that damage is the entire objective.

**Design consequence (important):** in the intra-tenant case, a *server* delivery receipt adds almost nothing — the same operator signs both the sending and the receipt. For intra-tenant forensic mail, the pillars that matter are A (the author's device signature, which the tenant admin does not hold) and D (the public anchor, which the tenant cannot rewrite), plus, where available, a Level 2 *client* receipt signed on the recipient's device rather than by the server. A design that relied on server receipts alone would fail exactly where forgery is easiest. See ARCHITECTURE.md §4.2.

### A2. External attacker who compromised the provider

An attacker who has gained the same privileges as A1 through a vulnerability, phishing, or supply-chain compromise.

**Capabilities:** Same as A1, for as long as the compromise persists.

**What the design defends:** Same as A1. The design's security does not depend on the provider's perimeter holding. That is the point: the provider is *not* a trusted party for authorship or time.

### A3. Coerced provider

A provider compelled — by a state, by a court order (lawful or abusive), by extortion, or by commercial pressure — to fabricate, alter, or delete a message, and to produce a plausible log trail supporting the fabrication.

**Capabilities:** Same as A1, plus legal authority to demand cooperation from staff, plus the ability to present a *coherent* false narrative (logs, timestamps, and DKIM signatures that all agree with each other).

**What the design defends:** The same as A1, with one addition: coercion that compels the provider to *anchor* a false hash is detectable, because the anchor is public and the author signature is missing. A coerced provider can anchor a hash of a fabricated message — anchoring proves *existence*, not *authorship* — but without the author's signature the bundle fails verification as an authentic message from that author. The public nature of the anchor also means the fabrication leaves a permanent, public trace, which raises the cost of coercion.

**What it does not defend:** A provider coerced into *refusing* to anchor, or into delaying anchoring, can degrade the service. Mitigation: independent anchor services (not the provider) and multi-provider anchoring, so that no single coerced party can block anchoring entirely.

### A3b. The Leviathan scenario — a state that wants to incriminate someone

This is A3 in its most consequential form, stated as a scenario because it is the case the whole proposal is ultimately about. Suppose a state — Hobbes's Leviathan, holding the monopoly on legitimate coercion — wants to incriminate a person. Under the current architecture, fabricating emails to subsidize the evidentiary framework is sufficient, cheap, and deniable:

1. **Choose the narrative first, the evidence second.** The target "ordered" an act, "received" an instruction, "accepted" a bribe, "conspired" with a co-defendant. The story is written before any email exists.
2. **Fabricate to fit.** With provider access, the emails are written to fit the narrative exactly: the right dates, the right thread, the right tone — today, generative models can imitate a person's writing style from their real mail, so even stylistic objections fail.
3. **Insert and align.** The messages are placed in both mailboxes, with consistent `Received:` headers, DKIM signatures, and logs. Every artifact agrees, because every artifact comes from the same source.
4. **"Discover" them lawfully.** The fabricated mail is then "found" in a search, produced in discovery, or leaked to the press. The discovery looks lawful; the evidence looks ordinary.
5. **Let the process do the rest.** The email grounds a search warrant, which grounds further evidence, which grounds an indictment. Even if the target is eventually acquitted, the process itself — detention, exposure, cost — is the punishment. And the standard of proof at the early stages (probable cause, *fumus boni iuris*) is far lower than at trial, so a plausible forgery is enough to start the machine.

**Why the defense cannot stop it today:** the defense cannot prove a negative. It cannot show that a message was *not* written, when the only witness to the message's history is the infrastructure of the accuser. It can hire an expert, request the logs, and point to inconsistencies — but the logs are the forger's own product, and the absence of an inconsistency is not proof of genuineness. The burden, in practice, shifts to the accused to disprove the state's exhibit, which is the opposite of the presumption of innocence.

**What forensic email changes:** it breaks step 2 and step 3. To fabricate a Tier 3 message, the Leviathan would need the author's hardware key (not just the server), the recipient's signed receipt, *and* a public anchor that predates the accusation — i.e., it would need to have fabricated the message *before* it decided to incriminate the person, and to have done so in a public ledger where the fabrication leaves a permanent trace. That does not make incrimination impossible: a state with physical power can seize a device, coerce a signature, or simply rely on other kinds of evidence. But it changes the cost from "one phone call to a provider" to "a physical operation against a person, plus a public forgery, plus a conspiracy that must hold across independent systems." And it gives the defense a question that has a verifiable answer — *"show the bundle"* — instead of a debate about whom to believe.

**What it does not change:** a Leviathan that refuses to adopt forensic mode can still rely on Tier 0 legacy mail, which is why the legal rule matters as much as the cryptography: Tier 0 mail alone should not ground a decisive finding without corroboration (see LEGACY_EMAIL.md §6). Technology without that rule leaves the door open; the rule without the technology leaves the judge with nothing to verify. Both are needed.

A party to a dispute who later denies a real message, alters a message they hold, or fabricates a message to support their case.

**Capabilities:** Full control of their own mailbox and device (but not the other party's, and not the provider's — unless combined with A1–A3).

**What the design defends:**
- *Denial:* A sender who denies sending a message is refuted by their own signature + the recipient's receipt + the anchor.
- *Alteration:* A recipient who alters a message they received is refuted by the hash: the altered message does not hash to the anchored leaf.
- *Fabrication:* A party who fabricates a message purporting to be from the other party cannot produce the other party's signature.

**What it does not defend:** A party who *willingly* signs a false statement. See §5.

### A5. Compromised author device

An attacker who has compromised the author's phone, laptop, or hardware key (by theft, malware, or coercion of the author).

**Capabilities:** Can sign messages as the author, for as long as they hold the key.

**What the design defends:** Very little, directly — this is the residual risk of any signature system. Mitigations:
- Hardware keys with PIN / biometrics raise the cost of use after theft.
- Revocation: once the compromise is reported, new signatures are distrusted; old signatures remain valid *as of their anchor time* if the anchor predates the revocation (see ARCHITECTURE.md §9, question 4).
- The attack does not scale: compromising one author's device gives the attacker one author's messages, not a whole organization's.

This is a deliberate trade-off: the design moves the attack from "compromise one server, forge for millions" to "compromise one device at a time, forge for one person." That is a qualitative improvement, not a perfect defense.

### A6. Attacker against the timechain

An adversary who attempts to rewrite the public timechain's history to backdate a message.

**Capabilities:** Depends on the chain. For Bitcoin: would require a sustained 51% attack, rewriting history at a cost of billions of dollars, in a way that is publicly visible to every node on the network.

**Assessment:** Out of scope for any realistic adversary except a nation-state willing to spend billions and be detected doing so. Multi-chain anchoring raises the cost further: the attacker must rewrite *two* independent chains. The design treats the timechain as the trust anchor precisely because attacking it is orders of magnitude more expensive and more visible than attacking a provider.

---

## 2. What each pillar defends — summary matrix

| Threat | Pillar A (signature) | Pillar B (hash) | Pillar C (receipt) | Pillar D (anchor) |
|--------|---------------------|-----------------|--------------------|--------------------|
| Insider fabricates a message | ✓ Blocks | — | ✓ Receipt missing | ✓ No valid anchor for a signed message |
| Insider alters a message | ✓ Signature fails | ✓ Hash fails | ✓ Receipt hash fails | ✓ Anchor binds original hash |
| Insider backdates a message | — | — | — | ✓ Requires rewriting the chain |
| Insider deletes a message | — | — | Partial (recipient copy survives) | Partial (anchor + receipt survive) |
| Sender denies a real message | ✓ Signature | ✓ Hash | ✓ Receipt | ✓ Anchor |
| Recipient alters a received message | ✓ Signature fails | ✓ Hash fails | — | ✓ Anchor binds original |
| Provider coerced to fabricate | ✓ No author key | — | ✓ No valid receipt | Partial (public trace) |
| Author device compromised | ✗ | — | — | — (time proof survives) |
| Timechain rewritten | — | — | — | ✗ (assumed infeasible) |

---

## 3. Attacks the design does NOT prevent

Stated explicitly, so that no one over-claims:

1. **False content, willingly signed.** A person can sign a lie. The system proves *who* said it, not *whether it is true*.
2. **Coerced signing.** A person threatened into signing produces a valid signature. Legal systems address coercion through duress, not cryptography.
3. **Deletion.** A message can be deleted from a mailbox. The anchor and the other party's copy survive, but the deleted copy is gone.
4. **Endpoint compromise.** See A5.
5. **Metadata inference from anchoring volume.** If a single organization's hashes are anchored in a separate, identifiable batch, an observer can infer the *volume* of that organization's forensic mail. Mitigation: mix batches across organizations (see ARCHITECTURE.md §9).
6. **A future break of the signature algorithm.** A cryptographically relevant quantum computer would break Ed25519/ECDSA. Mitigation: post-quantum second signature (ARCHITECTURE.md §6) and the fact that the *time* proof is hash-based and survives.

---

## 4. Key compromise and revocation — proposed rules

1. Keys MUST be revocable, with revocation published in a public, timestamped revocation list.
2. A signature is evaluated **as of its anchor time**, not as of verification time. If the anchor predates the revocation, and the revocation does not state that the key was compromised *before* the anchor, the signature is treated as valid at that time.
3. If a revocation states a compromise date *before* the anchor, the verifier MUST flag the message as "signature validity uncertain — key reported compromised before anchor" and MUST NOT report it as cleanly verified.
4. Key loss (as opposed to compromise) does not invalidate past signatures: loss prevents *future* signing, not verification of the past.

These rules need legal review: they encode a judgment about how courts should weigh a later revocation against a contemporaneous anchor. That judgment belongs in the standard and in evidentiary guidance, not in code alone.

Rules 2–3 rest on the signature-bound leaf (ARCHITECTURE.md §5.1): the anchored leaf is `SHA-256(H || sig)`, so the anchor proves the signature bytes existed no later than the anchor time. Under raw-`H` leaves these rules would be unsound — a key obtained later could sign any old anchored hash — which is why raw-`H` leaves are not permitted. See `docs/research/2026-12-09-round-03-signing-mechanism.md`.

---

## 5. Coercion and the "willing author" problem

The hardest case is not a hacker. It is a state or an organization that compels a person to sign, or that signs *in the person's name* after seizing their device.

No cryptographic design solves this. What the design *does* do is:

- Make the coercion *visible* in the sense that a signature produced under coercion is indistinguishable from a willing signature — which is why legal systems must retain duress doctrines and require corroboration for high-stakes claims, rather than treating a verified signature as conclusive proof of willing authorship.
- Make *server-side* coercion (compel the provider, not the person) ineffective, by removing the provider's ability to sign as the author.
- Create a *public* trace for any anchoring act, so that mass fabrication leaves mass evidence.

The proposal's claim is deliberately narrow: **it removes the server as a single point of forgery. It does not remove the human as a point of failure.** Anyone who claims otherwise is overselling it.

---

## 6. Assumptions

1. SHA-256 is collision-resistant and preimage-resistant for the relevant time horizon.
2. At least one public timechain used for anchoring remains append-only and publicly verifiable.
3. Authors can keep a hardware key (or equivalent) under their exclusive control, at least for high-value mail.
4. Verifiers have access to a copy of, or a trusted view of, the timechain and to the author's public key / certificate chain.
5. The legal system is willing to treat a verification bundle as evidence — a matter for LEGAL.md, not for this file.

If any assumption fails, the corresponding guarantee degrades gracefully (see §3) rather than failing silently. That graceful degradation is itself a design requirement.
