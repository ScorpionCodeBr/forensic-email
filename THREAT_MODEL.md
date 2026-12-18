# Threat Model — Forensic Email

This document states the adversary model explicitly, because a security proposal that does not name its adversary cannot be evaluated. Each threat is stated with: the adversary, their capabilities, what the design defends against, and what it does not.

---

## 1. Adversaries

### A1. Malicious insider at the provider

A system administrator, engineer, contractor, or support agent with privileged access to mail stores, logs, search tooling, and (in the current architecture) DKIM signing keys.

**Capabilities:** Read, alter, delete, or create messages in any mailbox on the provider; alter logs; sign messages with the domain's DKIM key; impersonate a user via admin tooling ("send as", e-discovery export, lawful-access interfaces).

**What the design defends:** Pillar A (local author signature) — the insider does not hold the author's hardware key and cannot produce a valid author signature. Pillar D (timechain anchoring) — the insider cannot insert a hash into a *past* batch without rewriting the chain from that block. That is not the same as "cannot backdate": in the basic form a hash anchored today may claim any earlier date and pass a one-sided test, and a planner can anchor a fabrication on schedule. The issuance window is what a claimed date outside `[F, A]` fails. A fabricated message without the author key fails verification in every signed mode — no author signature under the pinned key — which is the load-bearing fact here. The insider can still anchor it Forensic-Lite (ARCHITECTURE.md §8.1), because anyone holding `H` can; a Lite anchor says a committed form existed by a time and attaches no one to it, so the fabrication gains a date and not an author, and a verdict that reports the derived mode is what keeps those apart.

**What it does not defend:** Availability. The insider can still delete a message. Mitigation is replication: the recipient's copy, the receipt, and the anchor survive deletion from one mailbox. Deletion of *both* copies plus the receipts is detectable only by someone who kept a bundle, a proof or an expectation of one; a root on a chain does not name a message, so to everyone else the deletion is simply invisible. Cryptography does not prevent it either way.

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

**What the design defends:** Same as A1. The signature and the time bound do not depend on the provider's perimeter holding — provided the keys and the signing client were never inside it. Availability, metadata, delivery and a same-provider recipient's receipt key all still do.

### A3. Coerced provider

A provider compelled — by a state, by a court order (lawful or abusive), by extortion, or by commercial pressure — to fabricate, alter, or delete a message, and to produce a plausible log trail supporting the fabrication.

**Capabilities:** Same as A1, plus legal authority to demand cooperation from staff, plus the ability to present a *coherent* false narrative (logs, timestamps, and DKIM signatures that all agree with each other).

**What the design defends:** The same as A1, with one addition: a coerced provider can anchor a hash of a fabricated message — in Lite, legitimately and indistinguishably from anyone else anchoring it, since anchoring bounds *existence* and says nothing about authorship — but without the author key no signed bundle verifies under the pinned key, and the Lite payload in the tree cannot be traded up into one later (ARCHITECTURE.md §8.1). Do not over-read the "public trace": what is public is a 32-byte root among thousands, which identifies no message and no fabricator to anyone who does not already hold the proof. The cost coercion pays here is the missing signature, not exposure.

**What it does not defend:** A provider coerced into *refusing* to anchor, or into delaying anchoring, can degrade the service. Mitigation: independent anchor services (not the provider) and multi-provider anchoring, so that no single coerced party can block anchoring entirely.

### A3b. The Leviathan scenario — a state that wants to incriminate someone

This is A3 in its most consequential form, stated as a scenario because it is the case the whole proposal is ultimately about. Suppose a state — Hobbes's Leviathan, holding the monopoly on legitimate coercion — wants to incriminate a person. Under the current architecture, fabricating emails to subsidize the evidentiary framework is sufficient, cheap, and deniable:

1. **Choose the narrative first, the evidence second.** The target "ordered" an act, "received" an instruction, "accepted" a bribe, "conspired" with a co-defendant. The story is written before any email exists.
2. **Fabricate to fit.** With provider access, the emails are written to fit the narrative exactly: the right dates, the right thread, the right tone — today, generative models can imitate a person's writing style from their real mail, so even stylistic objections fail.
3. **Insert and align.** The messages are placed in both mailboxes, with consistent `Received:` headers, DKIM signatures, and logs. Every artifact agrees, because every artifact comes from the same source.
4. **"Discover" them lawfully.** The fabricated mail is then "found" in a search, produced in discovery, or leaked to the press. The discovery looks lawful; the evidence looks ordinary.
5. **Let the process do the rest.** The email grounds a search warrant, which grounds further evidence, which grounds an indictment. Even if the target is eventually acquitted, the process itself — detention, exposure, cost — is the punishment. And the standard of proof at the early stages (probable cause, *fumus boni iuris*) is far lower than at trial, so a plausible forgery is enough to start the machine.

**Why the defense cannot stop it today:** the defense cannot prove a negative. It cannot show that a message was *not* written, when the only witness to the message's history is the infrastructure of the accuser. It can hire an expert, request the logs, and point to inconsistencies — but the logs are the forger's own product, and the absence of an inconsistency is not proof of genuineness. The burden, in practice, shifts to the accused to disprove the state's exhibit, which is the opposite of the presumption of innocence.

**What forensic email changes:** it breaks step 2 and step 3. To fabricate a Tier 3 message, the Leviathan would need the author's hardware key (not just the server), the recipient's signed receipt, *and* a public anchor that predates the accusation — i.e., it would need to have fabricated and anchored it *inside the window it later claims* — which a state planning ahead can do, keys in hand, since no timestamp stops a planner — and the public ledger records a root, not a confession. That does not make incrimination impossible: a state with physical power can seize a device, coerce a signature, or simply rely on other kinds of evidence. But it changes the cost from "one phone call to a provider" to "a physical operation against a person, plus a public forgery, plus a conspiracy that must hold across independent systems." And it gives the defense a question that has a verifiable answer — *"show the bundle"* — instead of a debate about whom to believe.

**What it does not change:** a Leviathan that refuses to adopt forensic mode can still rely on Tier 0 legacy mail, which is why the legal rule matters as much as the cryptography: Tier 0 mail alone should not ground a decisive finding without corroboration (see LEGACY_EMAIL.md §6). Technology without that rule leaves the door open; the rule without the technology leaves the judge with nothing to verify. Both are needed.

### A4. Malicious sender or recipient

A party to a dispute who later denies a real message, alters a message they hold, or fabricates a message to support their case.

**Capabilities:** Full control of their own mailbox and device (but not the other party's, and not the provider's — unless combined with A1–A3).

**What the design defends:**
- *Denial:* **Not refuted.** A signature shows whoever held the key signed; "the key was shared / my laptop was unlocked / it was stolen" is consistent with every artifact in the bundle. What the bundle does is move the dispute to custody, where it belongs, and make a bare "I never sent anything and the server invented it" much harder to sustain.
- *Alteration:* A recipient who alters a *covered* field is refuted by the hash. Altering transport headers, or the rendering a court is shown, is not, in any format here. An attachment's filename or declared type depends on the format, and the verdict must say which: FE3 does not bind part metadata, so a presenter can mislead with a verifying FE3 bundle — `cronohash-bundle/1`, the FE3 issuance form, still verifies and still leaves names and types unbound, which is why its limit must travel with the verdict — while FE4 (v1.1.0, `proof-of-concept/FE4.md`) binds names, types, dispositions and the MIME tree, so the rename fails. Since v1.2.0 the strict verifier's `verify-signed` checks the CLI's FE4 bundle and its anchor sidecar against the verifier's own headers and refuses FE3 outright rather than verifying the weaker binding under a strict verdict (a false attestation inside header coverage rejects; one outside it is present but unchecked, never proof), and `cronohash-bundle/2` puts FE4 inside the issuance form itself — raw message, `B_F` in the digest, the full production checks and the two-sided window of HASH_TIME_BINDING.md §8 — so the bounded window no longer comes only with the weaker binding. A bundle relabeled between the two forms fails on the digest tags, and `cronohash-bundle/3` (v1.4.0) adds the server receipt and Full to that production verifier — pins in both directions, capped claimed time, non-delivery as its own attestation, a lab chain with a real UTXO set — whose ceiling is a passing test: a pinned server key signing "delivered" for mail the lab never delivered passes every check, because a receipt is the attestation of whoever held the key, never delivery observed, reading or operator independence. No issuance bundle has been run against a live chain (frozen headers and a locally mined regtest chain; ARCHITECTURE.md §7); the only live anchor observed is an unsigned OpenTimestamps test leaf checked at height 980581, one calendar of four, and nothing here has adoption, measured real-world mail diversity or independent review — v1.4.0's adversarial code audit, which closed six real holes, is internal and says so. FE4 still binds no `Reply-To`, unknown part header, preamble/epilogue or remote content, and it judges no name honest: homoglyphs and a double extension signed as written verify exactly.
- *Fabrication:* A party who fabricates a message purporting to be from the other party cannot produce the other party's signature. They can anchor the fabrication Lite, and they can anchor the other party's real `H` too — anyone holding a hash can — so a Lite anchor is never evidence about who, and presenting one as authorship is the misreading the derived-mode verdict exists to prevent (ARCHITECTURE.md §8.1). The unsigned headers help the presenter no further: `X-Forensic-Mode: full` written over a Lite payload elevates nothing, because the mode is derived from the artifacts checked, not declared by whoever handled the message last.

**What it does not defend:** A party who *willingly* signs a false statement. See §5.

### A5. Compromised author device

An attacker who has compromised the author's phone, laptop, or hardware key (by theft, malware, or coercion of the author).

**Capabilities:** Can sign messages that verify under the author's key, indistinguishably, for as long as they hold it — and can also make an honest client sign what the author did not see, which needs no key extraction at all.

**What the design defends:** Very little, directly — this is the residual risk of any signature system. Mitigations:
- Hardware keys with PIN / biometrics raise the cost of use after theft.
- Revocation: once the compromise is reported, new signatures are distrusted; old signatures remain valid *as of their anchor time* if the anchor predates the revocation (see ARCHITECTURE.md §9, question 4).
- The attack scales worse than a server compromise, but it does scale: mass malware, a compromised client update, or provider-served web-client code can reach many authors at once. "One device at a time" is the hardware-key case, not the general one.

This is a deliberate trade-off: the design moves the attack from "compromise one server, forge for millions" to "compromise one device at a time, forge for one person." That is a qualitative improvement, not a perfect defense.

### A6. Attacker against the timechain

An adversary who attempts to rewrite the public timechain's history to backdate a message.

**Capabilities:** Depends on the chain. For Bitcoin: would require out-working the honest network for the depth rewritten — shallow reorganizations are routine and cheap, deep ones enormously costly and visible. Any dollar figure for this is a dated estimate resting on hardware, energy and rental assumptions, so this document does not quote one.

**Assessment:** Out of scope for any realistic adversary except a nation-state willing to spend billions and be detected doing so. Multi-chain anchoring raises the cost only if the verifier *requires* both anchors; a verdict that accepts any one of them is as weak as the weakest chain (ARCHITECTURE.md §5.5). The design treats the timechain as the trust anchor precisely because attacking it is orders of magnitude more expensive and more visible than attacking a provider.

---

## 2. What each pillar defends — summary matrix

| Threat | Pillar A (signature) | Pillar B (hash) | Pillar C (receipt) | Pillar D (anchor) |
|--------|---------------------|-----------------|--------------------|--------------------|
| Insider fabricates a message | ✓ Blocks every signed mode | — | ✓ Receipt missing | No anchor for a signed message; a Lite anchor is always available and names no one |
| Insider alters a message | ✓ Signature fails | ✓ Hash fails | ✓ Receipt hash fails | ✓ Anchor binds original hash |
| Insider inserts into a past batch | — | — | — | Costly at depth; shallow reorgs are normal |
| Anyone claims an old date for a hash anchored today | — | — | — | ✗ Basic form passes it; issuance window is the answer |
| Planner anchors a fabrication on schedule | Needs the keys | — | Needs a receipt key | ✗ No timestamp stops a planner |
| Presenter renames an attachment / relabels its type | — | ✗ FE3 and `cronohash-bundle/1` · ✓ FE4, `verify-signed`, `cronohash-bundle/2` and `/3` bind name, type, tree | — | — |
| Anyone anchors somebody else's `H`, or a fabrication, in Lite | — (no key in the mode) | ✓ The committed form is fixed | — | ✓ A time bound or window for that form; ✗ nothing about who |
| Key obtained later signs an old Lite anchor | ✓ The signature-bound payload is not in that tree | — | — | ✓ The Lite anchor dates no signature |
| Presenter rewrites `X-Forensic-Mode` / the unsigned headers | — | — | — | ✓ Mode derived from checked artifacts; a declaration elevates nothing |
| Salt-holder dictionary-attacks a short body | — | ✗ One SHA-256 per candidate against `H` (round 14); the salt stops only whoever lacks it | — | — |
| Insider deletes a message | — | — | Partial (recipient copy survives) | Partial (anchor + receipt survive) |
| Sender denies a real message | Partial — key possession, custody still disputed | ✓ Covered fields | Partial — attestation | ✓ Bound / window |
| Recipient alters a received message | ✓ Signature fails | ✓ Hash fails | — | ✓ Anchor binds original |
| Provider coerced to fabricate | ✓ No author key, if custody held | — | Partial — it may hold the recipient's server receipt key | Partial — a root, naming nobody |
| Author device compromised | ✗ | — | — | — (time proof survives) |
| Timechain rewritten at depth | — | — | — | ✗ Assumed prohibitively costly, never proved infeasible |

---

## 3. Attacks the design does NOT prevent

Stated explicitly, so that no one over-claims:

1. **False content, willingly signed.** A person can sign a lie. The system shows a key holder signed it inside a bound, not *who* that was and not *whether it is true*.
2. **Coerced signing.** A person threatened into signing produces a valid signature. Legal systems address coercion through duress, not cryptography.
3. **Deletion.** A message can be deleted from a mailbox. The root survives and the other party's copy may; if nobody kept the bundle, the content is unrecoverable and the root does not even show a message existed.
4. **Endpoint compromise.** See A5.
5. **Metadata inference from anchoring volume.** If a single organization's hashes are anchored in a separate, identifiable batch, an observer can infer the *volume* of that organization's forensic mail. Mitigation: mix batches across organizations (see ARCHITECTURE.md §9).
6. **A Lite anchor being read as authorship.** The cryptography separates the modes — distinct leaf payloads, no trade up or down (ARCHITECTURE.md §5.1, §8.1) — but it cannot stop a presenter, a headline or a court from treating "anchored in Bitcoin" as "he wrote it". Anyone holding `H` can anchor it, holding `H` is not holding the message, and the only defense is a verdict that names the derived mode and its ceiling every time.
7. **Dictionary recovery by a salt-holder.** The salt travels in the headers and the bundle, so whoever has it tests candidate bodies at one SHA-256 each (round 14). Short, predictable bodies are recoverable by salt-holders in every mode; the bundle is confidential, and under encryption the forensic headers belong inside the envelope or nowhere (ARCHITECTURE.md §3.2).
8. **A future break of the signature algorithm.** A cryptographically relevant quantum computer would break Ed25519/ECDSA. Mitigation: post-quantum second signature (ARCHITECTURE.md §6) and the fact that the *time* proof is hash-based and survives.

---

## 4. Key compromise and revocation — proposed rules

1. Keys MUST be revocable, with revocation published in a public, timestamped revocation list.
2. A signature is evaluated **as of its anchor time**, not as of verification time. If the anchor predates the revocation, and the revocation does not state that the key was compromised *before* the anchor, the signature is cryptographically valid and was anchored before the report. That is not evidence the key was uncompromised when it signed — compromise is usually discovered late, and the reported date is itself a claim — so a verifier should report the sequence, not bless it.
3. If a revocation states a compromise date *before* the anchor, the verifier MUST flag the message as "signature validity uncertain — key reported compromised before anchor" and MUST NOT report it as cleanly verified.
4. Key loss (as opposed to compromise) does not invalidate past signatures: loss prevents *future* signing, not verification of the past.

These rules need legal review: they encode a judgment about how courts should weigh a later revocation against a contemporaneous anchor. That judgment belongs in the standard and in evidentiary guidance, not in code alone.

Rules 2–3 rest on the signature-bound leaf payload (ARCHITECTURE.md §5.1): in the signed modes the anchored payload is `SHA-256(H || sig)`, so the anchor proves the signature bytes existed no later than the anchor time. Under a raw-`H` payload these rules would be unsound — a key obtained later could sign any old anchored hash — which is why a raw `H` is a leaf payload in no mode. Forensic-Lite is not an exception to that and none of these rules applies to it: it anchors `SHA-256("FE-LITE-1" || 0x00 || H)`, there is no key to compromise, revoke or date, and a key obtained later signing that `H` produces a signature-bound payload that is not in the anchored tree, so revocation reasoning can never be borrowed to lend a Lite anchor a signer (ARCHITECTURE.md §8.1). See `docs/research/2026-12-09-round-03-signing-mechanism.md`.

---

## 5. Coercion and the "willing author" problem

The hardest case is not a hacker. It is a state or an organization that compels a person to sign, or that signs *in the person's name* after seizing their device.

No cryptographic design solves this. What the design *does* do is:

- Admit that coercion is *invisible* here: a signature produced under coercion is indistinguishable from a willing one — which is why legal systems must retain duress doctrines and require corroboration for high-stakes claims, rather than treating a verified signature as conclusive proof of willing authorship.
- Make *server-side* coercion (compel the provider, not the person) ineffective, by removing the provider's ability to sign as the author.
- Leave anchored roots that a holder of the bundles can later check in bulk. Mass fabrication by a party holding the keys leaves roots that look exactly like honest ones.

The proposal's claim is deliberately narrow: **it removes the server as a single point of forgery. It does not remove the human as a point of failure.** Anyone who claims otherwise is overselling it.

---

## 6. Assumptions

1. SHA-256 is collision-resistant and preimage-resistant for the relevant time horizon.
2. At least one public timechain used for anchoring remains append-only and publicly verifiable.
3. Authors can keep a hardware key (or equivalent) under their exclusive control, at least for high-value mail, and sign with a client the provider does not serve. This is the assumption most likely to fail in practice, and the protocol cannot detect its failure. Lite assumes no key at all and therefore proves nothing about who; it is not a weaker signature, it is the absence of one. Where S/MIME or PGP wrap the message for transport, they are an outer envelope the verifier removes before canonicalization (ARCHITECTURE.md §3.2) — the envelope's own signature, labels and custody are that system's assumptions, not this one's, and the proof of concept implements neither.
4. Verifiers have access to a copy of, or a trusted view of, the timechain and to the author's public key / certificate chain.
5. The legal system is willing to treat a verification bundle as evidence — a matter for LEGAL.md, not for this file.

Some failures are loud (a missing anchor, a hash mismatch) and some are silent by nature: a stolen key, a dishonest receipt key holder, a compromised signing client and a planned fabrication all produce bundles that verify cleanly. Any document promising graceful degradation across the board is selling something; the verifier's job is to state what it checked and what it cannot see.
