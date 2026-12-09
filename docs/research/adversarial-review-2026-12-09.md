# Adversarial Review — Forensic Email (2026-12-09)

**Reviewer role:** independent adversarial reviewer. Method: read every file in the repository, verified the legal citations against primary and secondary sources by web search where possible, ran the proof of concept, and attempted to break each core claim. No claim below is taken from the proposal's own assertions; each is checked against the protocol as specified.

**Scope reviewed:** `README.md`, `WHITEPAPER.md`, `MANIFESTO.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `LEGAL.md`, `IMPLEMENTATION.md`, `LEGACY_EMAIL.md`, `HASH_TIME_BINDING.md` (and PT-BR twins, spot-checked for structure), `CONTRIBUTING.md`, `proof-of-concept/merkle_demo.py`, `proof-of-concept/test_merkle_demo.py`, `docs/research/2026-12-09-round-01-legacy-2010.md`, `docs/research/2026-12-09-round-02-case-law.md`.

---

## Verdict

The proposal's diagnosis is real and its honest-limitations sections are its best feature — but its central claim is not established by the protocol as specified. The bundle does **not** prove "this person signed this exact content at this time", because the timechain anchor binds the *hash*, not the *signature*: a key obtained later can sign any old anchored hash and produce a fully verifying bundle with an arbitrary backdated send date. That single defect, combined with the opt-in paradox (the adversary simply does not opt in, and Tier 0 mail stays admissible), means the design as written does not solve the Leviathan scenario it is built around. The flaws are fixable, but the fixes are structural — anchor the signature, correct the legal mappings, and confront the incentive problem — not editorial.

---

## Critical findings

### C1. The anchor does not time-bind the author signature — the central claim fails as specified

**Files:** `ARCHITECTURE.md` §3.3, §5.1–§5.2, §5.6; `THREAT_MODEL.md` §4; `WHITEPAPER.md` §3.5.

The Merkle leaves are message hashes `H` and receipt hashes (`ARCHITECTURE.md` §5.1). The author signature is *over* `H` but is not itself part of any leaf. The anchor therefore proves that `H` existed no later than the anchor time `A`. It proves nothing about *when the signature over `H` was created*. A private key is not destroyed by certificate expiry or by revocation: anyone who obtains the key later — by theft, by endpoint compromise, by coercion, or by lawful seizure — can sign an old anchored hash at any later date and produce a bundle that verifies, with any claimed send date `S ≤ A`.

Three parts of the proposal are built on the false premise that anchor time equals signature time:

- `ARCHITECTURE.md` §3.3: "the anchor proves the signature existed before expiry." False. It proves the *hash* existed before expiry.
- `THREAT_MODEL.md` §4, rules 2–3: a signature is evaluated "as of its anchor time" and treated as valid if the anchor predates the revocation. The anchor cannot establish when the signature was made, so the rule is unsound.
- `WHITEPAPER.md` §3.5: "this person signed this exact content, and this exact content existed no later than this public time." Each clause is true separately; the sentence as a whole implies the signing happened at the anchored time. It does not establish that.

**Fix:** include the signature (or `SHA-256(signature)`) in the anchored leaf — e.g. anchor `H' = H(H || sig)` — or anchor the full bundle hash. Until then, every statement of the form "signed at time T" must be downgraded to "signed at some unknown time; the content existed by T".

### C2. The `S ≤ A` test cannot distinguish genuine old mail from a planned fabrication

**Files:** `WHITEPAPER.md` §3.5; `ARCHITECTURE.md` §5.7; `THREAT_MODEL.md` §A3b.

The consistency test refutes only claims with `S > A`. *Any* past date passes. A fabrication allegedly from 2010, hashed and anchored in 2026 with `S = 2010`, is "consistent". The design's answer in `THREAT_MODEL.md` §A3b is that the Leviathan would have to fabricate *before* deciding to incriminate — but that assumes the adversary acts suddenly. A state planning an incrimination months ahead can pre-anchor the fabrication, and with C1 it does not even need to obtain the key in advance: anchor the hash now, obtain the key later, sign, backdate. The scenario's own step 2 ("fabricate to fit") is fully compatible with pre-anchoring.

Relatedly, `WHITEPAPER.md` §3.3 claims fabrication would require compromising "the author, the recipient, *and* the public timechain". That is false: anchoring is permissionless. Anyone can put a hash in a public chain; the attacker needs the author's key and the recipient's cooperation, not the chain. The timechain is not a gatekeeper and compromising it is not part of the attack.

### C3. The salt does not do what the proposal claims, and "privacy at 100%" is false

**Files:** `WHITEPAPER.md` Abstract, §3.2; `README.md` §"The four pillars", §2; `ARCHITECTURE.md` §2.4.

The proposal states the salt "prevents dictionary and brute-force attacks against short, predictable messages" (`README.md`) and that "a 256-bit salt makes precomputation infeasible and brute force meaningless" (`WHITEPAPER.md` §3.2). That is wrong as stated. A public salt prevents *precomputation* (rainbow tables). It does **not** prevent a targeted dictionary attack by anyone who holds the salt: hashing the candidate "Yes." with the known salt takes microseconds. And the salt is *not* secret by design — it travels in the `X-Forensic-Salt` header and in every verification bundle, i.e. it is visible to every mail server on the path and to anyone the bundle is shown to. The honest statement is: the salt protects the hash against observers who lack the salt (e.g. a reader of the public log alone); it protects nothing against a salt-holder. Short messages are exactly the high-value ones ("Approved.", "Yes.", "Proceed.").

Consequences:

- `WHITEPAPER.md` Abstract, "preserve the privacy of content at 100%", is false. Volume metadata leaks through batch sizes (`WHITEPAPER.md` §7.6 admits this, contradicting the abstract), and short-message content is recoverable by any salt-holder.
- `LEGAL.md` §4.3 claims anchoring a hash is "not, by itself, processing of personal data in a way that identifies a person". That is a contested and likely wrong claim under GDPR: a hash of personal data is pseudonymous data, still personal data where re-identification is reasonably possible (Recital 26; the salt-holder re-identification path above), and an immutable public anchor conflicts with the right to erasure (Art. 17). The GDPR analysis needs a lawyer, not a paragraph.

### C4. FIDO2 / passkeys cannot sign a message hash — Pillar A's user-friendly mechanism does not exist

**Files:** `WHITEPAPER.md` §3.1; `ARCHITECTURE.md` §3.2; `README.md` §1; `IMPLEMENTATION.md` §5.

WebAuthn defines exactly two ceremonies, registration and authentication. An assertion signature covers `authenticatorData || SHA-256(clientDataJSON)`; the only attacker/RP-controlled input is the `challenge`, which the relying party supplies — there is no standard operation that signs arbitrary document bytes, and no standard way to obtain a vanilla ES256/EdDSA signature over a message hash from a passkey (W3C WebAuthn issue #1608; FIDO Alliance discussions). Two further problems:

- **Synced passkeys are copyable.** The "key never leaves the device" claim holds only for device-bound authenticators. The passkeys most users actually have (synced through a credential manager) are distributed between devices through a sync fabric; NIST SP 800-63B-4 bars syncable authenticators from AAL3. The proposal's flagship usability path is the one that breaks its flagship security claim.
- The remaining real mechanism is S/MIME (or PGP) with a user certificate — a technology with 25 years of near-zero consumer adoption, identity-proofing cost (qualified certificates), and notorious usability failure. The proposal never confronts why S/MIME would succeed now when it has failed for a generation.

**Fix:** remove FIDO2/passkeys as a signing mechanism, or specify the actual construction (e.g. FIDO key authorising a signature produced elsewhere by a PKI key — in which case the signature does not come from the hardware key at all, and the claim must be restated).

### C5. A signed receipt does not prove transmission

**Files:** `WHITEPAPER.md` §3.3; `ARCHITECTURE.md` §4.2; `THREAT_MODEL.md` §2 matrix.

A Level 1 receipt is a *claim by the recipient's server* that it received `H`. Nothing in the protocol ties the receipt to an actual SMTP delivery: a recipient server that learns `H` — from the public transparency log, from the anchor batch, or from the operator — can sign a receipt for a message it never received. The receipt proves the recipient *says* it received the hash, not that transmission occurred. The proposal concedes this for the intra-tenant case (`ARCHITECTURE.md` §4.2) but treats the same receipt as proof of transmission everywhere else, including in the summary matrix ("Provider coerced to fabricate — Receipt: ✓ No valid receipt"). A coerced or cooperating recipient produces a valid receipt. Level 2 (client) receipts have the same problem one step down: a seized or cooperating device signs them.

The "signed non-delivery" requirement is unenforceable for the same reason: a non-cooperating recipient simply stays silent. The "defined window" for non-delivery is never defined, and a gap "is itself informative" is not evidence — in court, the absence of a receipt proves nothing about what happened.

---

## Major findings

### M1. The send-time window is hours, not "tens of minutes"

**Files:** `WHITEPAPER.md` §3.5; `ARCHITECTURE.md` §5.7; `IMPLEMENTATION.md` §4.

- Bitcoin block timestamps are miner-chosen: a block is valid if its timestamp is greater than the median of the previous 11 blocks and less than network time + 2 hours. The anchor time `A` is therefore accurate only to hours, and the median-time-past lags real time by roughly an hour. (Verified by search: Bitcoin Core `validation.cpp`, `MAX_FUTURE_BLOCK_TIME` = 7,200 s.)
- "Verifiers SHOULD require at least 1 confirmation" is weak: one confirmation is reversible by reorg. Six confirmations add ~1 hour. Reorg handling is unspecified anywhere.
- The anchor period `T` is "configurable per anchorer, MUST be published" — with no upper bound. An anchorer can set `T` = 24 h and the window becomes a day. There is no SLA on anchor delay, and fee-market congestion can delay an anchor transaction by hours or days.
- Realistic window: 10-minute batch + confirmation delay + block-time slop = **1–3 hours**, not "tens of minutes". The verifier MUST report the window (`ARCHITECTURE.md` §5.7) — good — but the headline numbers in the whitepaper and README understate it.

### M2. The design trusts the anchorer while claiming it does not

**Files:** `IMPLEMENTATION.md` §1.5, §3, §7; `ARCHITECTURE.md` §5.1, §5.3.

The anchorer decides which hashes enter a batch and when. Omission is undetectable by design: a hash that is never included simply has no proof, and there is no protocol for a sender to prove omission, to detect it, or to switch anchorers mid-period. The independent anchor service — the recommended default — is a single organisation, i.e. the same single point of trust the design rejects for RFC 3161 timestamp authorities. OpenTimestamps calendar servers, the reference implementation's aggregation layer, are likewise trusted for liveness and are never discussed. `IMPLEMENTATION.md` §7 ("Do not trust the anchorer. If a design requires trusting the anchorer, it has reintroduced the problem") states a requirement the design itself violates for inclusion, promptness, and censorship-resistance. The "public trace" deterrent in `THREAT_MODEL.md` §A3 is also empty: a coerced anchor leaves a 32-byte hash in a batch of thousands, indistinguishable from every other hash unless you already know which one to look for.

### M3. The legal mappings are wrong in three places

**File:** `LEGAL.md` §3.2, §4.1, §6.5–§6.6.

1. **FRE 902(13)/(14): "the bundle *is* the certification" (§6.5).** Wrong. Both rules require a written certification *by a qualified person*, with advance notice and an opportunity to challenge. A protocol cannot certify. The bundle is at most the *subject matter* of a certification, and the certifier would still be a person — usually the custodian's employee, i.e. the exact party the proposal distrusts. The claim in §6.6 that Tier 2/3 mail "should be admissible under the existing rules in all three surveyed jurisdictions without new legislation" is asserted, not established.
2. **eIDAS: the anchor is not a qualified timestamp.** A qualified timestamp under art. 42 must be issued by a qualified trust service provider (QTSP). A block time is not a qualified timestamp, and a raw blockchain anchor does not confer the art. 43(2) presumption. The §6.5 table ("Qualified signature + qualified timestamp + public anchor") smuggles the anchor into a presumption it does not enjoy. Either a QTSP must be in the loop (reintroducing the trusted third party) or the presumption claim must be dropped.
3. **FRE 901(b)(9):** the bundle does not "fit naturally". Rule 901(b)(9) requires *evidence describing a process or system and showing that it produces an accurate result* — i.e. testimony or certification *about* the system. The bundle alone describes no process.

### M4. The two "new thesis claims" are largely restatements of existing law

**File:** `LEGAL.md` §6.4, §6.6.

- **Operator-adversary gap.** Courts do not ignore the operator: authentication under FRE 901(b)(9) requires a foundation that the system produces an accurate result, which the opponent may attack by showing the system was compromised; chain-of-custody challenges, custodian-bias cross-examination, and discovery into the provider's systems are the existing mechanisms. In Brazil, `CPC` art. 429(I) — omitted from `LEGAL.md` §6.2, which cites only 429(II) — puts the burden of proving *falsity* on the party alleging it, which is precisely the burden problem the proposal complains about; and a *perícia* may examine the provider's systems and logs, not only the artifact. The gap is real as a *default assumption* (courts presume systems work until challenged), not as a structural hole in the law. The proposal presents it as the latter.
- **Contemporaneous vs retrospective certification.** Evidence law has handled this for a century: the business-records exception (FRE 803(6)) requires records made "at or near the time" of the event, and FRE 902(13) certifications are subject to notice and challenge precisely because they are retrospective. The distinction is sound and worth stating — it is not novel, and calling it a "new thesis claim" invites a credibility hit from any evidence lawyer who reads it.

### M5. The opt-in paradox: the design constrains only the honest

**Files:** `LEGAL.md` §5, §8 Q2; `IMPLEMENTATION.md` §1.1; `LEGACY_EMAIL.md` §6.

Forensic mode is opt-in, and Tier 0 mail remains admissible. A Leviathan that wants to fabricate will simply use Tier 0 mail — the proposal's own tier system guarantees the adversary a lawful, admissible channel for exactly the forgery the proposal exists to stop. The legal reform only bites with a mandate (state must use forensic mode / must produce a bundle), which the proposal raises as an open question (`LEGAL.md` §8 Q2) rather than committing to. Relatedly, the proposal asks the state to adopt a system that constrains the state — a political paradox never addressed. Providers face the same adverse incentive: the feature costs money, creates liability, and helps users prove provider wrongdoing. The "first provider differentiates on trust" claim (`WHITEPAPER.md` §5) is asserted without evidence; the S/MIME precedent points the other way.

### M6. Cost numbers are inconsistent and the anchor business model does not exist

**Files:** `MANIFESTO.md`; `IMPLEMENTATION.md` §4; `WHITEPAPER.md` §6.

- Manifesto: "The cost is a few dollars a day." Implementation §4: US$0.50–2.00 per anchor × 144 anchors/day = **US$70–300/day per anchorer** (~US$25k–110k/year) — 25–100× the manifesto's figure, before fee spikes. During congestion, fees of US$10–30 per transaction are routine, which would put anchoring at US$1,400–4,300/day. Fee volatility is unaddressed.
- "Cost per message tends to zero as the batch grows" assumes one anchorer. Decentralisation (many anchorers, the design's own preference) multiplies the cost by the number of anchorers. The tension is never resolved.
- The independent anchor service "needs funding; needs governance" (`IMPLEMENTATION.md` §3) — admitted, unsolved, and it is the component the whole time proof depends on.

### M7. Citation errors and unverified citations

**File:** `LEGAL.md` §6. Verified by web search, 2026-12-09.

- **Wrong date — LAG Köln 4 Sa 315/21.** `LEGAL.md` §6.3 and §6.5 give "21 February 2022". The judgment is dated **11 January 2022** (LAG Köln, 4. Kammer; ECLI:DE:LAGK:2022:0111.4SA315.21.00). Substance is correctly summarised (sender bears the full burden of proving receipt under §130 BGB; sending alone creates no prima-facie proof). Fix the date.
- **Imprecise — Fox v. Leland.** The case is real (7:12-CV-354-FL, E.D.N.C. Mar. 10, 2015). But the court admitted the read receipt as a *party-opponent admission* under FRE 801(d)(2)(A) & (D), authenticated under 901(b)(1) & (4) — and the decisive fact was that the defendant himself *acknowledged* receipt of the underlying email. The receipt's force came from the defendant's admission, not from the receipt mechanism. `LEGAL.md` §6.1's gloss ("admissible, not proof of service") is imprecise, and the remark about a receipt "which the recipient can refuse to send" does not describe Fox (the receipt there was automatic).
- **Unverified — Spanish cases.** Provincial Court of Madrid Sec. 28, 23/12/2024 (No. 18026/2024); Pontevedra 131/2024; Zaragoza 1107/2025; Supreme Court Auto 2501/2013. No source was found in the time available; the Madrid citation format is unusual. Either cite them properly or remove them — an unverifiable string of case numbers in a legal survey is worse than none.
- **Unverified detail — REsp 2.183.860/DF thesis.** The leading case is real (2nd Section, j. 08/05/2025, rel. Min. Antonio Carlos Ferreira; thesis fixed 11/11/2026). `LEGAL.md` §6.2 attributes the thesis-fixing session to "rel. Min. João Otávio de Noronha" and lists three further REsp numbers (2.185.076/AL, 2.162.311/AL, 2.190.406/AL) that were not independently verified. The relator attribution needs a cite.
- **Verified and accurate:** Lorraine v. Markel, 241 F.R.D. 534 (D. Md. 2007) and the five hurdles; FRE 902(13)–(14) (effective 1 Dec 2017); CPC arts. 428(I), 429(II); REsp 1.381.603/MS (4th Panel, j. 06/10/2016, rel. Min. Luis Felipe Salomão); AgRg no HC 1.014.212/ES (6th Panel, j. 10/02/2026, Informativo 878); STJ Informativo 896 (3rd Section, j. 10/06/2026, rel. Min. Sebastião Reis Júnior) — including the correct framing as an exception, not a rule; Jurisprudência em Teses ed. 281 (2026), theses 3–4; LEC art. 326 (including the qualified-trust-service presumption and its trusted-list timing condition, which the repo omits); eIDAS art. 43; Wong Sun, 371 U.S. 471 (1963); Brazil Penal Code arts. 297/298/299/304/347; 18 U.S.C. §§ 1343, 1519, 1001. The case-law survey is, on the whole, genuinely researched — which makes the errors above stand out more, not less.

### M8. Canonicalization is underspecified where it matters most

**Files:** `ARCHITECTURE.md` §2, §9.1; `proof-of-concept/merkle_demo.py`.

- HTML bodies: the canonical form is an open question (§9.1) — raw HTML, normalized DOM, or plain-text rendering, undecided. Most real mail is HTML. The hash of a message whose canonical form is undecided is not a standard.
- "Before any provider-added footer, disclaimer, or tracking pixel is appended" (§2.1): a verifier cannot distinguish a provider-added footer from author content. Any provider that appends a footer breaks verification of legitimate mail — a false negative that, in court, is as damaging as a false positive.
- Encoding normalisation to UTF-8 is lossy for messages that cannot be converted; the fallback ("hash in original byte form, with the encoding recorded") creates two hash paths for the same logical message.
- Header coverage: duplicate headers, RFC 2047 encoded-words, internationalised headers, nested `message/rfc822` parts, and already-signed S/MIME parts are unaddressed.
- The hash input (`"FE1" || 0x00 || body || 0x00 || headers || 0x00 || att_hashes || 0x00 || salt`) uses separators without length prefixes. With variable-length fields this is an ambiguity risk a second-preimage attacker can probe; length-prefixing is the standard fix.
- There are no test vectors and no second implementation (`CONTRIBUTING.md` asks for one against vectors that do not exist). The PoC's canonicalization differs from the spec (sorted headers vs the spec's fixed-order list; no transfer-decoding), so the PoC does not even demonstrate the specified canonicalization.

### M9. The bundle is the single point of failure

**Files:** `THREAT_MODEL.md` §A1, §3.3; `ARCHITECTURE.md` §1, §7.

Delete the message and its bundle from both mailboxes and the anchor is useless: a 32-byte root with no leaf, no salt, and no proof verifies nothing. "The absence of the message from the archive becomes itself suspicious" (`WHITEPAPER.md` §7.3) is not evidence — suspicion is not proof, and in a criminal case the state will simply produce the Tier 0 copy instead. The design's availability story depends entirely on the recipient being independent and preserving their copy — which fails in exactly the intra-tenant case the proposal calls the worst one. Separately, verification as specified needs "a trusted block explorer" (`ARCHITECTURE.md` §7 step 5) — a trusted third party, again — plus the author's certificate chain, i.e. CA trust.

### M10. The prior-art gap: eIDAS qualified registered delivery already exists

**File:** `LEGAL.md` §4, §6.3.

A qualified electronic registered delivery service (ERDS) under eIDAS already provides: identified sender, proof of sending and receipt, integrity, and a qualified timestamp — *with* the art. 43(2) legal presumption. The proposal never compares itself with ERDS; it cites art. 43 only to borrow authority. The honest comparison is: ERDS solves pillars A, C, and the timestamp today, inside a supervised trust framework with legal presumptions, at the cost of trusting a QTSP. The proposal's advantage is independence from any single trust service; its cost is the loss of the presumptions. That trade-off is the real argument and it is never made. A reviewer will ask: why build a blockchain-based ERDS without legal presumptions instead of using the ERDS that already has them?

---

## Minor findings

- **m1. "Mathematically infeasible"** (`MANIFESTO.md`; `README.md`: "make forgery mathematically infeasible"). Forgery remains feasible via key theft, coercion, device seizure, and the C1 later-signing attack. The accurate claim is "infeasible without the author's key *and* without a time-bounded signature" — and the second half is not currently true.
- **m2. "No new trusted third party"** (`IMPLEMENTATION.md` §1.5). False: certificate authorities, OCSP responders, the revocation-list publisher, the anchorer, the chain-data source, OpenTimestamps calendar servers. The honest claim is "different, fewer trusted parties".
- **m3. PoC gaps.** `README.md` says the PoC "signs it (Ed25519…)"; it uses HMAC as a stand-in (the demo's own docstring is honest; the README is not). There is no receipt *verification* function — tests only assert a receipt signature is truthy. The `external` flag in the PoC anchor is self-asserted by the anchor record, so the PoC's external-chain check is circular: it trusts the anchor's own claim about itself. No tests cover canonicalization edge cases, reorgs, multi-chain, or LTV. 15 tests pass, but they cover the easy parts.
- **m4. Internal inconsistencies.** (a) `IMPLEMENTATION.md` §3 Model B (each provider anchors its own roots) vs `ARCHITECTURE.md` §5.4 (a provider-operated chain does not satisfy): the repo conflates the *anchorer* (who submits the transaction) with the *chain* (where it lands) and never cleanly separates them. (b) "One anchor can cover the entire world" vs per-anchor costs that multiply with the number of anchorers (see M6). (c) `WHITEPAPER.md` §3.3's chain diagram ("author signs → server transmits → recipient signs → receipt is anchored") omits the anchorer as a party entirely.
- **m5. LTV depends on OCSP**, a trusted third party that can be coerced; and "anchor proves signature existed before expiry" is false (C1).
- **m6. "A few dollars a day"** (Manifesto) vs US$70–300/day (`IMPLEMENTATION.md` §4) — see M6.
- **m7. THREAT_MODEL.md §2 matrix errors.** "Insider backdates a message — Pillar D: ✓ Requires rewriting the chain." False: backdating requires a backdated `Date:` header and either a later-obtained key (C1) or a fresh anchor with an old `S` (C2); rewriting the chain is never required. "Insider fabricates a message — Pillar D: ✓ No valid anchor for a signed message." False: an insider *can* anchor a fabricated hash; anchoring is permissionless and proves existence, not authorship.
- **m8. No second qualifying chain is named.** `ARCHITECTURE.md` §5.4's five criteria are not operationalised — who decides a chain qualifies, and by what measurement? Until a second chain is named and measured against the criteria, multi-chain anchoring is aspirational.
- **m9. "Bitcoin's ledger is the most durable public ledger that exists today"** (`WHITEPAPER.md` §7.5) is asserted, not argued; durability is a claim about the future disguised as a claim about the past.
- **m10. EN/PT-BR drift risk.** Every document exists twice; headings match on spot-check, but there is no process (and `CONTRIBUTING.md` imposes none) requiring a PT-BR update with every EN change. The next round of edits will drift.
- **m11. LEGACY_EMAIL.md references** ("Provider documentation (2011)", "Provider updates (11 May 2016)") are unverifiable as cited — no URLs, no titles. In a document whose thesis is verifiability, the sources should be verifiable.

---

## False or overstated claims (consolidated)

| # | Claim (where) | Status |
|---|---|---|
| 1 | "The anchor proves the signature existed before expiry" (`ARCHITECTURE.md` §3.3) | False — anchor binds the hash, not the signature |
| 2 | "This person signed this exact content, and this exact content existed no later than this public time" (`WHITEPAPER.md` §3.5) | Misleading — signing time is unbounded |
| 3 | Fabrication requires compromising "the author, the recipient, *and* the public timechain" (`WHITEPAPER.md` §3.3) | False — anchoring is permissionless |
| 4 | Salt "prevents dictionary and brute-force attacks" (`README.md`); "brute force meaningless" (`WHITEPAPER.md` §3.2) | False as stated — public salt stops precomputation only |
| 5 | "Preserve the privacy of content at 100%" (`WHITEPAPER.md` Abstract) | False — volume metadata; salt-holder brute-force |
| 6 | "Makes forgery mathematically infeasible" (`MANIFESTO.md`, `README.md`) | False — key theft, coercion, C1 |
| 7 | "No new trusted third party" (`IMPLEMENTATION.md` §1.5) | False — CAs, OCSP, anchorer, chain source, calendars |
| 8 | "The bundle *is* the certification" under FRE 902(13)/(14) (`LEGAL.md` §6.5) | False — certification requires a qualified person |
| 9 | Bundle enjoys eIDAS art. 43(2) presumption (`LEGAL.md` §6.5) | False as specified — anchor is not a qualified timestamp |
| 10 | "The cost is a few dollars a day" (`MANIFESTO.md`) | False — US$70–300/day per anchorer by the proposal's own numbers |
| 11 | "Verifiers SHOULD require at least 1 confirmation" is sufficient (`ARCHITECTURE.md` §5.7) | Weak — 1 confirmation is reversible; window is hours, not tens of minutes |
| 12 | PoC "signs it (Ed25519…)" (`README.md`) | False — HMAC stand-in |
| 13 | LAG Köln 4 Sa 315/21 dated "21 February 2022" (`LEGAL.md` §6.3, §6.5) | Wrong — 11 January 2022 |
| 14 | "Operator-adversary gap" and "contemporaneous vs retrospective certification" are new thesis claims (`LEGAL.md` §6.6) | Overclaimed — restatements of existing evidence-law principles |
| 15 | "Removes blind trust in any single server" (throughout) | Overstated — trust moves to anchorer, CAs, chain source, and the author's device |

---

## Attacks that succeed

1. **Later-key theft + backdated bundle (C1 + C2).** Steal or seize the author's key at any time after anchoring; sign the old anchored hash; set `S` to any date ≤ `A`. The bundle verifies as Tier 3. This is the single most damaging attack: it defeats the Leviathan defence with the adversary's most ordinary tool (key compromise), not an exotic one.
2. **Pre-anchored fabrication.** A planning adversary anchors the fabrication's hash before the accusation, obtains the key later (C1), and produces a verifying bundle. The design's only defence is the assumption that the adversary does not plan ahead.
3. **Anchorer omission / censorship.** A coerced anchorer omits exculpatory hashes from the batch. Undetectable by the verifier; the sender has no proof of omission and no specified recourse.
4. **Bundle deletion.** Delete message + bundle from both mailboxes; the anchor becomes an unidentifiable root. No evidence remains.
5. **Coerced signing / device seizure.** The state arrests the author or seizes the device and signs. Admitted by the proposal as out of scope — but it is the Leviathan's primary tool, so the scenario the proposal is built around is defended only by assuming away the adversary's best move.
6. **False receipt by a cooperating/coerced recipient server.** The recipient signs a receipt for `H` it learned from the public log, for a message never delivered. Level 1 receipts prove a claim, not a transmission.
7. **Short-message recovery by a salt-holder.** Anyone with the salt (headers, bundle) brute-forces "Yes." / "Approved." instantly. Narrow, but it kills the "100% privacy" claim.
8. **Fee-spike / anchor delay.** Congestion delays anchoring by hours or days; the send-time window blows up and the "tens of minutes" claim fails in exactly the high-stakes moments when it matters.

## Attacks that fail (credit where due)

1. **Altering a message after anchoring without detection.** Given the bundle and a correct canonicalization, changing one byte breaks the hash, the signature, and the Merkle proof. The integrity core is sound.
2. **Backdating by rewriting DKIM headers or server logs alone.** If a verifying bundle exists, log/DKIM forgery is irrelevant — the bundle is checked, not the log. (The failure mode is the *absence* of a bundle, not its falsification.)
3. **Rewriting the anchor chain to backdate.** A 51% attack on the reference chain is infeasible at realistic cost and publicly visible. The time proof's foundation is the strongest part of the design.
4. **Forging the author signature without the key.** Ed25519/ECDSA forgery is infeasible. The signature layer is sound *as a signature*; its defect is the missing time binding (C1), not the cryptography.
5. **Brute-forcing a salted hash from the public log alone.** Without the salt, a 256-bit salt does its job. The salt's defect is the claim made for it, and the salt-holder case — not the public-log case.
6. **Fabricating a Tier 3 bundle with neither the author key nor recipient cooperation, after the fact.** This fails — *provided* C1 is fixed and the adversary did not plan ahead. The design's security, correctly stated, is: forgery requires the author's key or the author's cooperation, plus recipient cooperation, plus advance planning. That is a real improvement over today's "one phone call to a provider". It is not "mathematically infeasible", but it is a genuine raising of cost. The proposal should claim exactly that and no more.

---

## What must change before this is credible

1. **Bind the signature to time.** Anchor `H(H || sig)` or include the signature hash in the leaf. Fix `ARCHITECTURE.md` §3.3, `THREAT_MODEL.md` §4, and every "signed at time T" statement. This is non-negotiable; without it the central claim is false.
2. **Restate the salt and privacy claims.** Salt prevents precomputation, not targeted brute-force by a salt-holder. Drop "100% privacy" and "mathematically infeasible". Fix the GDPR analysis with a lawyer.
3. **Fix Pillar A's mechanism.** Remove FIDO2/passkeys as a document-signing mechanism, or specify the real construction and its limits (including synced passkeys). Confront S/MIME adoption honestly.
4. **Fix the legal mappings.** FRE 902 certification requires a person; eIDAS presumptions require a QTSP. Either bring a QTSP into the loop or drop the presumption claims. Correct the LAG Köln date; verify or remove the Spanish case strings and the REsp thesis attribution.
5. **Make the anchorer accountable.** Bound `T` from above; specify confirmation and reorg rules; use block height / median-time-past rather than raw block timestamps; specify how a sender detects and proves omission and what happens then; address OpenTimestamps calendar trust.
6. **Take a position on the mandate.** State explicitly whether the legal reform requires the state to use forensic mode and produce bundles. Without a mandate the design constrains only the honest. Compare against eIDAS qualified ERDS honestly, and cite at least one real incident of operator fabrication — or admit there is none on record and argue from risk, not from an established threat.
7. **Finish the protocol before claiming it.** Canonicalization test vectors, a second implementation, and a real verifier (the `ARCHITECTURE.md` §7 verifier does not exist; the PoC verifies neither receipts nor anchors against a real chain). Fix the PoC/README mismatch (HMAC, not Ed25519) and the circular `external` flag.
8. **Tone down the manifesto.** "Do not trust the server. Verify the mathematics" is a good line; it is only true if the mathematics actually proves what is claimed. Right now, for the signature's time, it does not.

---

## Method note

- Proof of concept: `python3 proof-of-concept/merkle_demo.py` exits 0; all **15 tests pass** (manual harness; `pytest` is not installed in this environment). The tests cover the easy parts (hash, Merkle proofs, anchor simulation); they do not cover receipts verification, canonicalization, reorgs, or LTV.
- Legal citations were spot-checked by web search on 2026-12-09. Most are real and accurately summarised; the exceptions are listed in M7. Spanish case strings and the REsp thesis attribution could not be verified in the time available and are flagged, not asserted false.
- No company names are used in this review. No personal data is included.

---

## Resumo em português

A ideia central é real e as seções de limitações são o melhor do projeto — mas a afirmação central não se sustenta como o protocolo está escrito: a âncora vincula o *hash*, não a *assinatura*, então uma chave obtida depois pode assinar qualquer hash antigo e gerar um pacote que verifica com qualquer data retroativa. Isso, somado ao fato de o modo ser opcional (o adversário simplesmente não adere, e o e-mail comum continua admissível), faz com que o desenho, hoje, não resolva o cenário do Leviatã que ele foi criado para combater. Outras falhas graves: o sal não impede ataque de dicionário de quem tem o sal; passkeys/FIDO2 não assinam documentos arbitrários; o recibo prova uma alegação do destinatário, não a transmissão; a janela de tempo real é de horas, não de dezenas de minutos; e os enquadramentos jurídicos da FRE 902 e do eIDAS estão errados (a certificação exige uma pessoa; a âncora não é um carimbo qualificado). As citações jurídicas são, em geral, reais e bem pesquisadas — com a data do LAG Köln errada (11 de janeiro de 2022, não 21 de fevereiro). O projeto é consertável, mas os consertos são estruturais: ancorar a assinatura, corrigir o direito, enfrentar o problema de incentivos.
