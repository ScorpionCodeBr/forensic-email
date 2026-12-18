# Legacy Email and the 2010 Problem

**Round 1 — 2026-12-09.** Research note expanding the whitepaper.
**Question:** What guarantees that an email said to be from 2010 could not have been fabricated by the server operator at someone's behest?

## Short answer

**Nothing guarantees it. That is the point.**

Given only the artifacts a mail server produces — the message, its headers, a DKIM signature, and the server's own logs — a genuine email from 2010 and a fabricated email *inserted later and backdated to 2010* are, in the general case, observationally indistinguishable. The architecture provides no independent witness that can tell them apart. This is not a flaw in one provider's implementation. It is a property of the architecture itself.

This document states that claim precisely, shows the mechanisms, and draws the consequences: for legacy mail, for the law, and for what the forensic standard must (and must not) claim.

---

## 1. The historical setting: what existed in 2010

To judge a 2010 email fairly, we must judge it by what existed then — and by what has survived since.

- **DKIM existed, in its first form.** RFC 4871, the original DKIM specification, was published in May 2007, merging the earlier DomainKeys and Identified Internet Mail proposals. It was superseded by RFC 6376 in September 2011.
- **A major provider's mail service had supported signing since its launch.** A major provider states it has supported email-signing standards such as DomainKeys and DKIM to validate outbound mail since that mail service launched in 2004, and that in 2011 it made DKIM signing available to all a major provider's business customers.
- **DKIM for a major provider's business administrators was launched in 2011**; 2048-bit DKIM keys for a major provider's business offering followed in May 2016.
- **S/MIME and PGP existed, but were rare.** End-to-end author signing was available in principle and almost never used for ordinary institutional mail. The overwhelming majority of mail in 2010 was signed, if at all, only by the *server* (DKIM), not by the *author*.
- **No public timechain anchoring existed for mail.** OpenTimestamps was created in 2016; Bitcoin itself only began in 2009. In 2010 there was no deployed, standard way to anchor a mail hash in a public ledger.

So an ordinary 2010 email carries at most a *server* signature — the rare message signed then with S/MIME or PGP and timestamped by an independent authority is a different and much stronger artifact, and this document's claim is about the ordinary case, not about every message ever sent. Ordinary mail carries under a key the provider controlled, a `Date:` header the sender chose, and `Received:` headers the servers wrote. In the worst case it carries none of those verifiably today.

## 2. Five ways an operator could fabricate a 2010 email

Assume the adversary is the operator itself (an insider, a compromised infrastructure, or a provider acting at someone's behest), with administrative access to the mail store, the logs, and the signing keys. Each of these is feasible with that access; none requires breaking cryptography.

### 2.1 Re-sign with a retained private key

DKIM's private key lives on the signing infrastructure. If the operator retains the private key for a selector that was live in 2010 — or a backup, a decommissioned server image, or a key that was never rotated — it can sign *any* message today, with a `Date:` header of 2010 and a DKIM `t=` timestamp of 2010, and the signature will verify against the public key published for that selector, for as long as that public key remains in DNS.

Rotation does not save the past: rotation replaces the key going forward; it does not erase copies of the old private key. And a private key that was exfiltrated has, in the protocol, no expiry: "If someone exfiltrated your private key in 2021 … they can sign mail as you today, and it passes DKIM and DMARC. Nothing in the protocol expires a key. Rotation is the only revocation mechanism you have." The same holds for a key exfiltrated in 2010.

### 2.2 Insert directly into the mail store

The operator does not need SMTP at all. It can write a message directly into the sender's Sent folder and the recipient's Inbox, with forged `Received:` headers describing a plausible 2010 route, and a `Message-ID` in the provider's 2010 format. The mail store is the operator's database; writing to it is an ordinary administrative operation. No external party observes the write.

### 2.3 Use administrative "send as" / API sending

Admin tooling, delegated sending, and API sending all let a privileged account send as another user. The resulting message is, from the outside, an ordinary message from that user. The distinction between "the user sent it" and "an admin sent it as the user" exists, if at all, only in logs the operator also controls.

### 2.4 Backdate freely: no header is a trusted clock

- The `Date:` header is chosen by the sender. Nothing in SMTP verifies it against a trusted clock.
- The DKIM `t=` timestamp is chosen by the signer. A signer who holds the key can set it to any time.
- `Received:` timestamps are written by each hop — hops the operator controls, in the intra-provider case.
- A server log timestamp is written by the server. A server that is fabricating the message can fabricate the log entry to match.

There is no header in a 2010 email that is anchored to an independent clock. Every timestamp in the message is some party's assertion about time — in the intra-provider case, the same operator's.

### 2.5 Delete the contradiction

If a genuine message contradicts the fabricated one — or if the recipient holds a copy that differs — the operator can delete the genuine message from both mailboxes and prune the logs. Deletion is the easiest operation of all, and it leaves no cryptographic trace, because there was no anchor outside the provider to preserve the original.

---

## 3. The verification asymmetry: pass proves nothing, fail proves nothing

This is the core of the 2010 problem, and it cuts both ways:

| Verification outcome today | What it actually establishes |
|---|---|
| **DKIM verifies** | A holder of the private key signed this content at some point. It does *not* establish *when* it was signed, *who* held the key then, or that the human author wrote it. A signature made yesterday with a retained 2010 key verifies exactly like one made in 2010. |
| **DKIM fails / key not found** | The public key for that selector is no longer published. It does *not* establish forgery. Rotating a selector and removing the old DNS record breaks validation of genuine archived mail: "If you delete or stop publishing the DNS record for the old selector, any archived email signed with it can no longer be validated … its integrity is unverifiable, even if it was valid at the time of sending." A genuine 2010 message can fail today for entirely innocent reasons. |
| **Logs agree with the message** | The operator's records are internally consistent. They are not independent evidence: the same party that produced the message produced the records. |
| **No logs survive** | Nothing. Absence of logs is consistent with both innocent retention limits and deliberate deletion. |

**Therefore:** DKIM verification is neither necessary — independent copies, contemporaneous filings or a real author signature can carry a message DKIM no longer checks — nor sufficient (a message that passes DKIM may still be fabricated). And its failure is not proof of forgery. The test has false positives in one direction and false negatives in the other — and no way, from the artifacts alone, to tell which case you are in.

## 4. The temporal asymmetry principle (Round 1 thesis addition)

> **A proof of authenticity must be created at the time of sending. It cannot be created retroactively.**

This is the principle the 2010 problem forces us to state explicitly, and it is now part of the thesis:

1. **Existence is not retroactively provable.** To prove in 2026 that a message existed in 2010, you need evidence that was created in (or before) 2010 and preserved independently since. A signature, a hash, or a log created in 2026 can only prove that *something* existed in 2026.
2. **Any later "proof" is a new claim.** A provider that in 2026 attests "this message is from 2010" is making a 2026 claim about 2010. That claim needs its own evidence. It cannot borrow the authority of the date it asserts.
3. **The only cure is contemporaneous, independent witnessing.** At sending time, the message (or its hash) must be witnessed by a party that is *not* the sender's provider and *not* under the same control — another provider, an independent archive, a public timechain. That is exactly what Pillars C (receipt by the recipient) and D (public anchoring) do, and why they must happen *at the time*, not later.

**Corollary — the archive freeze:** we cannot retroactively prove that a 2010 message is genuine. But we *can*, starting now, freeze the current state of an archive so that it cannot be altered *in the future* without detection: hash every archived message today, build a Merkle tree, and anchor the root publicly. That proves the archive's state as of the freeze date. It does not prove the archive was genuine before the freeze — and any honest archive must say so — but it stops the bleeding: from the freeze onward, altering a frozen message is detectable by anyone holding the manifest and the proof, and a message added later is absent from that manifest. Neither helps a reader who was never given the manifest, and the freeze says nothing about messages already missing.

## 5. What *can* corroborate a legacy email (and what it cannot do)

No single item below proves a 2010 email genuine. Each raises the cost of fabrication, because the forger must now fabricate *that* too, consistently, across independent systems. Corroboration is cumulative and probabilistic, not cryptographic.

| Corroboration | Why it helps | Why it is not proof |
|---|---|---|
| Independent copy in a *different* provider's mailbox | The forger must compromise two providers, not one | The copy may itself have been forwarded (and thus created later) from the fabricated original |
| Contemporaneous reply or quotation | A reply written in 2010 that quotes the message shows it existed then | The reply may be fabricated too, or may quote a different message |
| Attachment also held elsewhere | The attachment's hash can be checked against an independent copy | The attachment proves the *file* existed, not the email |
| External archive / court filing / publication at the time | A filing in 2011 that attaches the email is a contemporaneous, independent record | The filing itself could contain a fabricated attachment; it only moves the question one step back |
| Backup with an independent hash / WORM storage | A backup taken in 2010 and never modified is strong evidence | Few organizations have such backups with verifiable integrity; the backup system may itself be under the operator's control |
| Consistency across many messages | A fabricated message that contradicts the thread, the style, or the facts is suspicious | A careful forger fabricates a *consistent* message; consistency is weak evidence |

**Rule for courts (proposed):** legacy email — mail with no contemporaneous independent witness — should be treated as a *lower evidentiary tier* than forensic email, and should require corroboration before it alone grounds a decisive finding. See §6.

## 6. Proposed evidentiary tiers (Round 1 addition to the thesis)

| Tier | Definition | Evidentiary treatment (proposed) |
|------|-----------|----------------------------------|
| **Tier 0 — Legacy** | No author signature, no independent receipt, no public anchor. Includes essentially all mail before forensic mode, and all ordinary mail today. | Admissible under existing rules, but *not sufficient on its own* for a decisive finding in a criminal case without corroboration. The proponent must produce corroboration (see §5) or explain its absence. |
| **Tier 1 — Forensic-Lite** | Salted hash + public anchor, as its own domain-separated leaf payload `SHA-256("FE-LITE-1" || 0x00 || H)` — never the raw `H`, and no signature, no receipt. | **Existence only:** that leaf, and so the covered content it commits to, existed no later than that block's inclusion. Any earlier claimed date passes a one-sided test; authorship and delivery are not addressed at all. A signature made later gains nothing from this anchor — it was never in the anchored leaf — so Tier 1 cannot be upgraded into Tier 2 after the fact. A salt-holder can still dictionary-attack a short body. As implemented (v1.3.0, `cronohash-lite/1`, `production_verifier.py verify-lite`), Lite requires the freshness commitment, so the production verdict is the two-sided window `[F, A]` for the committed form, with no author key; one-sided Lite (anchor only) is analyzed as a bound and is deliberately not a production path. |
| **Tier 2 — Forensic-Standard** | Local author signature + salted hash + public anchor of the **signature-bound** leaf payload `SHA-256(H || sig)` (raw-`H` leaves are prohibited in signed modes; this is a different leaf from Tier 1's, not Tier 1 plus a signature). | Key possession at signing + covered-field integrity + a public time bound, or a two-sided window in the §8 issuance form — a window, never an instant. Personal authorship remains a rebuttable inference, and delivery is not addressed. |
| **Tier 3 — Forensic-Full** | Tier 2 + signed delivery receipt. | Key possession at signing + covered-field integrity + a signed receipt attestation + a public bound or window. Personal authorship remains a rebuttable inference, delivery an attestation, and attachment names unbound in FE3 (`cronohash-bundle/1`, which must be read with that limit). FE4 binds names, types and the MIME tree: since v1.2.0 the strict verifier checks the CLI's FE4 bundle and its anchor receipt against its own headers, one-sided in time, and `cronohash-bundle/2` carries FE4 through the two-sided §8 window `[F, A]` in the production verifier — a regtest laboratory, never anchored live. Since v1.4.0 the receipt and Full do exist in the production verifier, in a regtest laboratory and nowhere live: `cronohash-bundle/3` is `/2` plus exactly three mandatory fields (a server — Level 1 — receipt under the unchanged `FE-RECEIPT-3`, its Merkle proof and its anchor), `/1`, `/2` and Lite still reject a presented receipt as an unknown field, the receipt composition was decoupled from the FE3 form without changing a signed byte, and the lab chain carries a real UTXO set, so the receipt anchor spends the issuance anchor's change instead of re-spending its coin (scripts and signatures still unmodeled). The server key and the recipient are pinned out of band, the expectation enforced in both directions — a `/3` without the pins is a configuration error with no verdict, and any receipt pin beside `/1` or `/2` rejects it — the claimed time mandatory and capped (7 days generic, 24 hours server, the smaller governing, never bundle- or CLI-widened), and non-delivery verifies as its own attestation, with no reason code in `FE-RECEIPT-3`: named, not filled with unsigned prose. The ceiling is a passing test: the lab delivers no mail, a pinned server key signs "delivered" anyway and every check passes, so a Full verdict credits the signed attestation of whoever held that key, delay and backdating room stated — never delivery observed, never reading, never identity, never operator independence. No client (Level 2) receipt in production yet; a genuine anchored one refuses. This tier as a whole therefore remains a proposal, not a deployed artifact. The recommended tier for official acts. |

The tiers are deliberately asymmetric: they raise the bar for the party that *can* fabricate (the state, the provider, the large organization) without raising it for the ordinary citizen who merely received a message. And they are *not* retroactive: Tier 0 mail does not become inadmissible. It becomes what it always was — a claim that needs support — stated honestly instead of disguised as proof.

## 7. New obligations proposed in Round 1

These are additions to the thesis, for debate:

1. **Provider transparency duty — historical key log.** Providers SHOULD publish a public, append-only log of DKIM selector rotations: selector, key fingerprint, date the key became live, date it was retired, and date its DNS record was removed. This does not prove any individual message, but it lets a verifier know *which* key was live in 2010 and whether the key that "verifies" a message today was even live then. A signature under a key that was not live at the claimed date is a detectable inconsistency — strong evidence against the claim, and still something a court weighs rather than a machine deciding forgery.
2. **Archive freeze protocol.** Archives, courts, and organizations holding legacy mail SHOULD freeze their archives now (hash + Merkle + public anchor, per §4), and SHOULD disclose the freeze date and the limits of what the freeze proves.
3. **No retroactive forensic claims.** No provider, archive, or party SHOULD claim that a legacy message has been "forensically verified" on the basis of a DKIM check or a log review conducted years later. The honest statement is: "DKIM verifies against the currently published key" or "the logs are internally consistent" — neither of which is a proof of authenticity.
4. **Research agenda.** (a) ~~Survey reported cases in Brazil, the US, and the EU in which email authenticity was disputed, and record how courts resolved them.~~ **Done — Round 2 (2026-12-09): see LEGAL.md §6.** The survey's finding is the operator-adversary gap: courts test the artifact against the system, not the system against its operator. (b) Determine, for the largest providers, the actual retention policy for retired DKIM private keys and the feasibility of obtaining a historical selector log. (c) Test, empirically, whether a sample of archived messages from 2010–2015 still verifies today, and why the failures fail.

## 8. What this round does not claim

- It does not claim that any 2010 email *was* fabricated. It claims that fabrication was *possible* and *undetectable from the artifacts alone* — and that this possibility is itself the legal problem.
- It does not claim that legacy email is worthless. Most legacy email is genuine, and corroboration will usually be available. It claims that genuineness must be *shown*, not *assumed from the server's say-so*.
- It does not claim the forensic standard fixes the past. It improves what can be shown about mail sent after adoption, for those who adopt it, and it gives the past an honest label (Tier 0) and a freeze protocol, instead of a false certificate.

---

## References (Round 1)

- RFC 4871 (May 2007), original DKIM specification; obsoleted by RFC 6376 (September 2011).
- Provider documentation (2011): DKIM signing available to all business customers; the provider's mail service has supported DomainKeys/DKIM since 2004.
- Provider updates (11 May 2016): 2048-bit DKIM keys for business customers; DKIM for administrators launched in 2011.
- DKIM selector rotation and archived validation: removing an old selector's DNS record makes archived mail unverifiable even if it was valid when sent.
- Exfiltrated DKIM private keys have no protocol expiry; rotation is the only revocation.
- Major providers recommend rotating DKIM keys annually.

*See [WHITEPAPER.md](WHITEPAPER.md) §2 and [LEGAL.md](LEGAL.md) §5 for the tier proposal in context.*
