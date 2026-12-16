# Legal Analysis — Forensic Email and Criminal Law

> **Disclaimer:** This is a policy and doctrinal analysis for public debate, not legal advice. It is written by a non-lawyer research proposal and must be reviewed by qualified lawyers in each jurisdiction before it is relied upon in any proceeding. Statutes and case law cited are those in force as of the draft date; verify them before citing.

---

## 1. Why this touches the criminal law of every nation

Email forgery is not a "technology issue." It maps directly onto criminal offences that exist in essentially every legal system:

| Conduct | Typical offence (examples) |
|---------|---------------------------|
| Fabricating an email and attributing it to another person | Forgery of a document / falsidade documental; forgery of a private document |
| Altering a real email to change its meaning | Falsification / falsidade ideológica (false statement in a document) |
| Backdating an email to create a false alibi or a false timeline | Forgery; fraud; obstruction |
| Using a forged email in a proceeding | Use of a false document; procedural fraud; perjury (if submitted under oath) |
| Deleting an email to hide evidence | Destruction / suppression of evidence; spoliation; obstruction of justice |
| A provider employee fabricating mail for a client | Forgery + conspiracy / participation; abuse of office (if a public official) |
| A state actor fabricating mail to incriminate a person | Forgery + abuse of authority; in extreme cases, persecution as a crime against humanity (where part of a systematic attack) |

The proposal does not create new crimes. It makes *existing* crimes harder to commit undetected and easier to prove — and, symmetrically, makes false accusations based on a forged email harder to sustain.

---

## 2. Brazil

### 2.1 Substantive criminal law

- **Falsidade ideológica (Penal Code, art. 299):** inserting a false statement, or altering the truth, in a public or private document. A fabricated email attributed to a public official, or an altered email submitted as a record, falls squarely within this offence when the other elements are met.
- **Falsificação de documento particular (art. 298) / público (art. 297):** forging or altering a document. An email treated as a document — which, in practice, it is — is within the protected legal interest (public faith in documents, *fé pública*).
- **Fraude processual (art. 347):** innovating artificiously, in a pending proceeding, the state of a place, thing, or person, with the intent to mislead a judge or expert. Submitting a forged or altered email as evidence is a paradigmatic example.
- **Uso de documento falso (art. 304):** using a false document as if it were genuine.
- **Estelionato (art. 171) and related frauds:** where a forged email is the means of obtaining an illicit advantage.
- **Obstrução / destruição de prova:** destroying or suppressing an email that is evidence, and related offences against the administration of justice.
- **Crimes by public officials:** where the forger is a public official, or acts at the behest of one, the conduct may also constitute abuse of authority (Law 13,869/2019), prevaricação (art. 319), or condescendência criminosa (art. 320), depending on the facts.

### 2.2 Procedure and chain of custody

- **Constitution, art. 5, LVI:** evidence obtained by illicit means is inadmissible, as is evidence derived from it.
- **Code of Criminal Procedure, art. 157:** the same rule, with the "fruit of the poisonous tree" extension to derived evidence.
- **Chain of custody (CPP, art. 158-A to 158-F, Law 13,964/2019 — "Pacote Anticrime"):** the law now requires a documented chain of custody for vestiges (*vestígios*), from collection to disposal. Digital evidence is within that regime. A forensic email verification bundle — signature, hash, receipt, Merkle proof, anchor — is, in substance, a *chain of custody that verifies itself*. It records, at each step, who handled the evidence and when, in a form that cannot be rewritten without detection.
- **Electronic signatures (Law 14,063/2020; ICP-Brasil):** Brazil already has a tiered regime for electronic signatures, including qualified signatures with ICP-Brasil certificates. A forensic email signed with an ICP-Brasil certificate would carry the highest evidentiary weight already recognized by Brazilian law. The proposal aligns with, rather than replaces, that regime.

### 2.3 The Brazilian asymmetry

Brazil is a useful case study because the asymmetry is acute: the state is both a heavy user of email for official acts and a party in criminal proceedings that rely on email as evidence. A system in which the state (or a provider under state pressure) can fabricate the email that grounds a prosecution, and the accused cannot independently verify it, is a system in which the constitutional guarantee of art. 5, LVI is, in practice, unenforceable for email. Forensic email makes that guarantee *operational*: the accused can demand the bundle, and the bundle either verifies or it does not.

---

## 3. United States

### 3.1 Substantive criminal law

- **Forgery / fraud (state law, e.g., Cal. Penal Code § 470 et seq.; N.Y. Penal Law § 170.00 et seq.):** forging a writing with intent to defraud.
- **Wire fraud (18 U.S.C. § 1343):** using interstate wire communications to execute a scheme to defraud — a forged email is a classic predicate.
- **Obstruction (18 U.S.C. § 1519 — Sarbanes-Oxley):** knowingly altering, destroying, or falsifying records with intent to impede a federal investigation or the administration of justice. Email is explicitly within the statute's concern.
- **False statements (18 U.S.C. § 1001):** making a false statement to the federal government, including by submitting a forged document.
- **Spoliation:** not itself a federal crime in all contexts, but a basis for adverse-inference sanctions, dismissal, and, in some states, criminal liability.

### 3.2 Evidence

- **Federal Rule of Evidence 901:** the proponent of an item must produce evidence sufficient to support a finding that the item is what the proponent claims it is. For email, that is typically done by testimony ("I received it"), by a distinctive characteristic, or by a process or system that produces an accurate result (Rule 901(b)(9)). A verification bundle fits Rule 901(b)(9) naturally: it is evidence that a *process* — the signing, hashing, receipt, and anchoring — produces an accurate result, and it does so without relying on the testimony of the provider.
- **Rule 902(13)–(14):** certified records generated by an electronic process or system, and certified data copied from an electronic device, are self-authenticating when accompanied by a certification. A standardized verification bundle, with a certification from the anchorer, could be developed to fit this framework.
- **Fruit of the poisonous tree (*Wong Sun*, 371 U.S. 471 (1963)):** evidence derived from an illegal search or seizure — or from a fabricated original — is inadmissible. The doctrine is only as strong as the ability to *detect* the poison. Forensic email makes detection possible.

### 3.3 The American asymmetry

The United States has the world's most developed e-discovery regime and the world's largest email providers. The same provider may be the custodian of the evidence, the recipient of the subpoena, and a party with its own interests in the outcome. Forensic email does not remove the subpoena; it removes the need to *trust* the subpoena's target to have preserved the evidence faithfully.

---

## 4. European Union

### 4.1 eIDAS and qualified signatures

Regulation (EU) 910/2014 (eIDAS) creates a tiered regime for electronic signatures, seals, and timestamps. A **qualified electronic signature** has the equivalent legal effect of a handwritten signature (art. 25(2)). A **qualified electronic timestamp** (art. 42) binds data to a particular time, with a presumption of accuracy.

Forensic email, signed with a qualified certificate and anchored in a public timechain, would combine the two strongest eIDAS instruments — a qualified signature and a qualified timestamp — and add a third element eIDAS does not provide: a *public, independently verifiable* time anchor that does not depend on a single trust service provider.

The proposal is compatible with eIDAS 2.0 (Regulation (EU) 2024/1183) and with the European Digital Identity Wallet: the author's signing key could be held in the wallet, and the signature could be a qualified signature under the new framework.

### 4.2 Criminal law (member-state level)

Forgery, fraud, and obstruction exist in every member state's criminal code (e.g., Germany StGB §§ 267, 263, 258; France Code pénal art. 441-1, 313-1, 434-4; Italy Codice penale art. 482, 640, 377). The proposal's relevance is the same as in Brazil and the US: it makes the *actus reus* harder to commit and easier to prove.

### 4.3 GDPR and privacy

**Corrected (round 14): the earlier claim here — that anchoring a hash is not, by itself, processing of personal data — is withdrawn as stated.** Under the GDPR (Regulation (EU) 2016/679), "pseudonymisation" (art. 4(5)) is processing such that data can no longer be attributed to a person *without additional information*, and Recital 26 states that personal data which have undergone pseudonymisation and could be attributed to a natural person by the use of additional information "should be considered to be information on an identifiable natural person", identifiability being judged by all means reasonably likely to be used. A salted hash fits that frame uncomfortably well: the salt plus covered headers are the additional information, they travel with the message, and a salt-holder can dictionary-attack a short body (round 14) — so for salt-holders the anchored hash should be treated as pseudonymous personal data, not anonymous data. Whether it is personal data *for a given holder* (e.g. an anchor reader with no salt and no reasonable means of attribution) is a fact-specific question this repository does not decide; nor does it resolve the tension between an immutable public anchor and the right to erasure (art. 17) where erasure applies. This section is a downgrade to an open question for qualified counsel, not legal advice. However:

- The *salt* and the *message* together, if disclosed, reveal the content. The verification bundle must therefore be treated as confidential by default and disclosed only by the holder, by court order, or by consent.
- The anchorer's log of *which* hashes were submitted *when* could be metadata. Aggregation across organizations (see ARCHITECTURE.md) is the mitigation.
- A data-protection impact assessment (DPIA) should be part of any deployment in the EU.

---

## 5. Evidentiary standards — what a court should require

The proposal suggests, for debate, the following evidentiary rule — to be adopted by courts, bar associations, or legislation, not imposed by this repository:

1. **When the state (or any party) relies on an email as evidence in a criminal case, it should produce the verification bundle** if the email was sent in forensic mode.
2. **If the bundle verifies, the email is authenticated** (subject to the usual rules about relevance, hearsay, and the truth of its contents — authentication is not proof of truth).
3. **If the bundle does not verify, or no bundle is produced for a forensic-mode message, the email should not be admitted on the basis of a server log alone** — the proponent must provide independent corroboration.
4. **For non-forensic email, the existing rules continue to apply.** The proposal does not retroactively invalidate ordinary email. It creates a *higher* standard that parties can opt into, and that the state should be held to when it chooses to rely on email as evidence.

This is deliberately asymmetric: it raises the bar for the party with the power to fabricate (the state, the provider, the large corporation) without raising it for the ordinary citizen who simply received an email.

---

## 6. Case-law survey: what courts actually do when email authenticity is disputed (Round 2)

Round 1 asked what guarantees a legacy email was not fabricated by the server operator, and answered: nothing, from the artifacts alone. Round 2 asks the follow-up question: **when authenticity is actually disputed in court, what do judges require — and does any of it close the operator gap?** The survey covers Brazil, the United States, and the EU. The short answer: courts have built careful tests for whether an artifact is what it claims to be, but none of those tests asks whether the *operator of the system that produced the artifact* could have fabricated it. That gap is the subject of §6.4.

### 6.1 United States — Lorraine and the five hurdles; certification replaces the witness, not the foundation

- **Lorraine v. Markel American Insurance Co., 241 F.R.D. 534 (D. Md. 2007).** Both parties attached copies of emails to summary-judgment motions, without authenticating them. Magistrate Judge Paul W. Grimm refused to consider the emails at all — even though neither party had challenged the other's emails. The opinion sets out five hurdles every item of electronically stored information must clear: (1) relevance (Rule 401); (2) authenticity (Rule 901(a)); (3) hearsay (Rules 801–807); (4) the original-writing rule (Rules 1001–1008); and (5) unfair prejudice (Rule 403). Failing any one keeps the evidence out. Hash values and metadata are treated as authentication tools under Rule 901(b)(4) (distinctive characteristics). The court called the failure to authenticate a largely "self-inflicted injury": Rule 901(a) requires only a minimal showing — "evidence sufficient to support a finding that the matter in question is what the proponent claims it is" — and still both sides failed it. Two points matter for this proposal. First, the judge enforced authentication *sua sponte*: the system does not wait for the adversary to object. Second, everything in the opinion assumes the artifact was produced by a system that behaves as claimed; nothing in it addresses a system whose operator is the forger.
- **Federal Rules of Evidence 902(13)–(14), effective 1 December 2017.** These rules let a party authenticate electronic evidence by written certification instead of a live foundation witness. Rule 902(13) covers a record generated by an electronic process or system that produces an accurate result, certified by a qualified person. Rule 902(14) covers data copied from an electronic device, storage medium, or file, authenticated by a process of digital identification — ordinarily a hash value: identical hashes reliably attest that the copy is an exact duplicate. The certification replaces the foundation witness, not the foundation: if the certification states less than a witness would have to, authenticity is not established. And the certification may post-date the collection, processing, and production of the evidence by months or even years. That last fact is the opening for the operator-adversary: a retrospective certification by the custodian's own employee is, in substance, the custodian vouching for itself — the "server as its own witness" problem in procedural dress. A forensic-email verification bundle is different in kind, not in degree: its signature, hash, receipt, and anchor are created *at sending time* and cannot be manufactured later. It is a contemporaneous certification, not a retrospective one.
- **Read receipts: admitted as an admission, not as proof of service.** In *Fox v. Leland Volunteer Fire/Rescue Department* (7:12-CV-354-FL, E.D.N.C. Mar. 10, 2015), the court admitted an automatic read receipt as a party-opponent admission under FRE 801(d)(2)(A) and (D), authenticated under FRE 901(b)(1) and (4) — and the decisive fact was that the defendant himself acknowledged receipt of the underlying email. The receipt's force came from the defendant's admission, not from the receipt mechanism. A receipt generated by the recipient's own client, which the recipient can refuse to send, is a supporting clue, not proof of delivery — and in *Fox* the receipt was automatic, so the "refuse to send" point does not describe that case. This is why Pillar C requires a *signed* delivery receipt produced by the recipient's system as part of the protocol, not a courtesy reply.

### 6.2 Brazil — the burden is on the proponent; 2026 moves toward pericia, and pericia still examines the artifact after the fact

- **Civil procedure: impugned authenticity shifts the burden.** Under the Code of Civil Procedure (CPC), art. 428(I), a document loses its faith (*fé*) when its authenticity is impugned, and art. 429(II) places the burden of proving authenticity on the party that produced it. Art. 429(I) — omitted from the first draft of this survey — puts the burden of proving *falsity* on the party that alleges it, which is the burden problem the proposal complains about: the party alleging operator fabrication must prove it. The same logic governs electronic documents: when impugned, they require electronic authentication or, failing that, expert examination (*perícia*) — and a *perícia* may examine the provider's systems and logs, not only the artifact. The practical consequence is the one this proposal relies on: whoever wants the court to believe an email must *show* it, not merely assert it.
- **Email as monitory proof — REsp 1.381.603/MS (STJ, 4th Panel, j. 06/10/2016, rel. Min. Luis Felipe Salomão).** The court held that email can support a monitory action (*ação monitória*) where the judge is convinced of the verisimilitude of the allegations and the suitability of the statements, with the defendant free to impugn them by the proper procedural route; the validity of the electronic correspondence is assessed case by case, together with the other evidence. Email is admissible, but its weight is discretionary and contextual — exactly the treatment Round 1 proposed for Tier 0 (legacy) mail.
- **The 2026 turn: integrity doubts require expert examination.** In AgRg no HC 1.014.212/ES (STJ, 6th Panel, j. 10/02/2026, rel. Min. Carlos Pires Brandão; Informativo de Jurisprudência nº 878), the court held that reasonable doubt about the integrity and authenticity of prints of WhatsApp conversations — obtained by direct police access to seized devices, without hash certification of integrity — required an expert examination capable of ensuring reliability and adversarial testing. The same year, the STJ's *Jurisprudência em Teses*, edition 281 (2026), stated expressly that the integrity and auditability of digital evidence require preservation of the chain of custody and the possibility of independent technical examination, and that hash algorithms can help demonstrate the *mesmidade* (sameness) of the evidence. This is the closest any surveyed court has come to the forensic-email demand — and it still stops short: a *perícia* examines the artifact *after the fact*. It can detect inconsistency; it cannot prove that the operator did not fabricate the artifact, because the artifact is the only thing it has to examine.
- **The exception that proves the rule — Informativo 896 (STJ, 3rd Section, rel. Min. Sebastião Reis Júnior).** In a fraud case (*estelionato*) with no expert examination, the court accepted materiality on the basis of a set of emails, bank statements, and witness testimony that was robust, coherent, and convergent — holding that the expert examination would have been merely redundant. The exception has high requirements (robustness, coherence, convergence) and is not a general dispensation. Note what carried the day: *convergence across independent sources* — bank records and testimony, not the emails alone. That is the corroboration logic of LEGACY_EMAIL.md §5, stated by a court.
- **Notification by email — REsp 2.183.860/DF and the thesis of 11/11/2026.** The STJ's 2nd Section admitted electronic extrajudicial notification to prove the debtor's default (*mora*), provided the message was sent to the address stated in the contract and its receipt was proven — in the leading case, by registered email authenticated by a notary office (*ata notarial*). The leading case was decided 08/05/2025, rel. Min. Antonio Carlos Ferreira. On 11/11/2026 the 2nd Section fixed the thesis in three further cases (REsps 2.185.076/AL, 2.162.311/AL, 2.190.406/AL, rel. Min. João Otávio de Noronha): electronic notification proves *mora* when sent to the address indicated by the debtor, with effective sending shown by a verifiable technical record that the destination system accepted the message — proof of personal knowledge or reading is dispensed with. What the court required, in substance, was proof of *acceptance by the destination system* — a server-side record. A notarial record (*ata notarial*) records what the notary saw on a screen; it does not verify what the server did. The forensic-email delivery receipt (Pillar C) is the technical answer to exactly this requirement: proof of acceptance generated by the protocol, not by a screenshot. Note: the 11/11/2026 thesis is reported here from secondary legal press; the published acórdão should be checked before this paragraph is cited in a filing.
- **Chain of custody is not a slogan.** The STJ's criminal panels apply CPP arts. 158-A–158-F to digital evidence collected by the state, and in 2026 reiterated that generic allegations of a broken chain of custody do not suffice — the defence must individualize concrete inconsistencies, gaps, or divergences (5th Panel, October 2026). But a chain of custody written by the custodian is, again, the custodian's testimony about itself. The verification bundle is a chain of custody that verifies itself: each step is a cryptographic fact, not a log entry.

### 6.3 European Union — eIDAS gives presumptions to trust services; the presumption assumes the provider behaved correctly

- **Regulation (EU) 910/2014 (eIDAS), art. 43.** Data sent and received using an electronic registered delivery service (ERDS) shall not be denied legal effect or admissibility as evidence solely because it is electronic or does not meet the requirements for qualified services (art. 43(1)). Data sent and received using a *qualified* ERDS enjoys a presumption of the integrity of the data, of sending by the identified sender, of receipt by the identified addressee, and of the accuracy of the date and time indicated by the service (art. 43(2)). Article 25 gives the same non-discrimination rule to electronic signatures, seals, and timestamps. A forensic-email bundle as specified in this proposal does **not** sit inside the qualified framework: its anchor is a public-chain timestamp, not a qualified timestamp under art. 42, so no art. 43(2) presumption attaches to the anchor. The presumption would require a qualified ERDS — including a QTSP-issued qualified timestamp — in the loop, which reintroduces the trusted third party this design tries to avoid. What the anchor adds, and eIDAS does not provide, is an independent witness that is not a trust service provider — a different property from a legal presumption, and the two must not be conflated.
- **Spain: the burden rule and the presumption.** Under art. 326 of the Spanish Civil Procedure Act (LEC), if the opposing party disputes the authenticity of a private document, the proponent must prove it; but if a qualified trust service was used, it is presumed that the document meets the contested feature and that the trust service was provided correctly. Spanish courts have accepted certified email as reliable communication, in narrow holdings: Provincial Court of Madrid, Section 28, 23/12/2024 (No. 18026/2024), which recognised certified email as valid proof of the prior communication required by Ley 1/2025 (MASC); Provincial Court of Pontevedra, 131/2024, and Provincial Court of Zaragoza, 1107/2025, both reported as accepting certified email with proof of content and receipt as *comunicación fehaciente*; and the Supreme Court, Auto 2501/2013 (21 March 2013, Sala 1ª, ponente Xavier O'Callaghan Muñoz), which validated a procurador's email notification to a client where the notification was certified by a certification service provider. Verification note: the three provincial decisions are cited here from a secondary summary (a certified-email provider's blog); no ECLI/CENDOJ reference was found in this round, and the Madrid holding is reported by the same provider whose platform it validated — re-check all three against the official record before citing them in a filing. The pattern is the same as in Brazil and the US: admissibility is settled; weight turns on the quality of the technical evidence.
- **Germany: the sender must prove receipt.** The Cologne Higher Labour Court (LAG Köln, 11 January 2022, 4 Sa 315/21; ECLI:DE:LAGK:2022:0111.4SA315.21.00) held that the sender of an email must prove it actually reached the recipient. Under §130 BGB the sender bears the full burden of proving receipt; sending alone creates no prima-facie proof of receipt, and the absence of a non-delivery notice gives no relief. An ordinary email does not prove that it arrived, what it said, or when — the moment the other party denies it. The signed delivery receipt (Pillar C) exists precisely to answer that holding. (Correction, Round 4: the first draft of this survey gave the date as 21 February 2022; the judgment is dated 11 January 2022.)

### 6.4 The operator-adversary gap: what no surveyed court asks

Across all three jurisdictions, the pattern is consistent:

1. **Courts test the artifact, not the operator.** Lorraine's five hurdles, FRE 902(13)/(14) certification, CPC arts. 428/429, eIDAS art. 43 — each asks whether the item is what the proponent claims it is, assuming the system that produced it behaves as claimed. None asks whether the system's operator could have fabricated the item. The adversary model of the courts is a *party* who alters an artifact; the adversary model of this proposal is the *operator* who creates it. Those are different threats, and the existing tests do not distinguish them.
2. **Certifications and presumptions trust the certifier.** A FRE 902(13)/(14) certification is signed by a qualified person who usually works for the custodian. An eIDAS art. 43(2) presumption assumes the trust service "has been provided correctly". A notarial record (*ata notarial*) records what the notary saw. Each of these is valuable — and each of them collapses into the operator's word if the operator is the adversary. The Leviathan scenario (THREAT_MODEL.md, A3b) is precisely a case where the presumption would be invoked by the party that fabricated the evidence.
3. **Retrospective examination cannot substitute for contemporaneous witnessing.** Brazil's 2026 turn toward *perícia* when integrity is doubted is the right direction, but a *perícia* examines the artifact after the fact. It can find inconsistency; it cannot prove non-fabrication. Only evidence created at sending time, witnessed independently, closes the gap — which is why the temporal asymmetry principle (LEGACY_EMAIL.md §4) is a principle of evidence law, not only of cryptography.
4. **Convergence is the courts' own answer, and it points the same way.** Where courts have accepted digital evidence without a full technical examination — the STJ's Informativo 896 exception, the REsp 1.381.603/MS case-by-case assessment — what carried the day was convergence across independent sources. Forensic email industrializes convergence: the author signature, the recipient's signed receipt, and the public anchor are three independent sources, created at the same moment, that must agree.

**Qualification (Round 4): the gap above is a gap in the *default assumption*, not an absence of legal tools.** Courts can and do attack the system behind the artifact: authentication under FRE 901(b)(9) requires a foundation that the system produces an accurate result, which the opponent may attack by showing the system was compromised; chain-of-custody challenges, custodian-bias cross-examination, and discovery into the provider's systems are the existing mechanisms; in Brazil, CPC art. 429(I) puts the burden of proving falsity on the party alleging it, and a *perícia* may examine the provider's systems and logs, not only the artifact. The proposal's claim is therefore narrower than its first draft stated: the law has tools against an operator-adversary, but they are reactive — they require the challenger to prove the system failed — while the bundle would make the proof contemporaneous.

### 6.5 How a verification bundle maps onto each jurisdiction's test

| Jurisdiction | What the court requires | What the bundle supplies |
|---|---|---|
| US (Lorraine) | Five hurdles: relevance, authenticity (901), hearsay, original writing, prejudice | Key possession at signing + integrity + time from the signature, hash, and anchor (personal authorship still needs custody evidence); the hash supplies Rule 902(14) digital identification. Rule 901(b)(9) still needs evidence *describing the process or system* and showing it produces an accurate result — the bundle alone describes no process, so a witness or certification about the system is still required. Hearsay and original-writing rules are unaffected — authentication is not proof of truth. |
| US (FRE 902(13)/(14)) | Certification by a qualified person, with notice | The bundle is the *subject matter* of a certification, not the certification itself: FRE 902(13)/(14) require a written certification *by a qualified person*, with advance notice and an opportunity to challenge. A protocol cannot certify. The bundle's advantage is that the facts to be certified were created at sending time rather than months later — but the certifier is still a person, usually the custodian's employee. |
| Brazil (CPC 428/429) | Proponent proves authenticity when impugned; electronic authentication or *perícia* | The bundle is the proponent's proof: signature + salted hash + receipt + Merkle proof + anchor. A *perícia* then verifies mathematics, not the operator's word. |
| Brazil (CPP 158-A–F) | Documented chain of custody for digital evidence | A chain of custody that verifies itself: each step is a cryptographic fact. |
| Brazil (REsp 2.183.860/DF) | Proof of acceptance by the destination system | Signed delivery receipt (Pillar C), generated by the protocol. |
| EU (eIDAS art. 43) | Qualified ERDS presumption: integrity, sending, receipt, time | A qualified signature (if the signer holds one) plus a public anchor as an independent witness beyond any single trust service provider. No art. 43(2) presumption attaches to the anchor: it is not a qualified timestamp under art. 42, and the presumption requires a qualified ERDS/QTSP in the loop. |
| EU (Spain LEC 326; Germany LAG Köln 4 Sa 315/21) | Proponent proves authenticity when disputed; sender proves receipt | Same bundle, same answer: authenticity from the signature and anchor, receipt from Pillar C. |

### 6.6 What this survey changes in the thesis

- **Refinement — the operator-adversary gap (not a new claim).** Existing authentication law tests the artifact against the system; it does not test the system against its operator *by default*. Any evidentiary reform that merely certifies the provider's process leaves the 2010 problem intact. The reform must require evidence the operator cannot manufacture alone — an author signature the operator does not hold, and an anchor the operator does not control. But the gap is real as a default assumption (courts presume systems work until challenged), not as a structural hole in the law: FRE 901(b)(9) foundations, chain-of-custody challenges, custodian cross-examination, discovery into the provider's systems, and *perícia* are existing tools against an operator-adversary (see §6.4, Qualification).
- **Refinement — contemporaneous certification (a sound distinction, not a novel one).** A certification created at sending time (the bundle) and a certification created months later (FRE 902(13)/(14), *ata notarial*) are different in kind. The law should treat them differently: the former as self-authenticating evidence, the latter as testimony about the artifact. The distinction is not new, however: evidence law has handled it for a century — FRE 803(6) requires records made "at or near the time" of the event, and FRE 902(13) certifications are subject to notice and challenge precisely because they are retrospective.
- **Refinement of the tier proposal (LEGACY_EMAIL.md §6).** Tier 0 (legacy) mail should be assessed the way courts already assess it — case by case, with corroboration — but the corroboration standard should be explicit: convergence across independent sources (Informativo 896), not a single server log. Tier 2 and Tier 3 mail *may* be admissible under the existing rules in the three surveyed jurisdictions, subject to the foundation requirements in §6.5 — but that claim is asserted, not established, by this survey: FRE 902 still needs a qualified person, eIDAS art. 43(2) still needs a QTSP, and each jurisdiction's foundation requirements apply. It needs a lawyer's opinion, not a research round.
- **Open question for lawyers (added to §8 below):** should the operator-adversary gap be closed by legislation, or can courts close it by interpreting existing rules — for example, by holding that a certification signed by the custodian's own employee does not satisfy FRE 902(13) when the custodian is an interested party?

---

## 7. What this proposal does not do in law

- It does not create a new crime, a new cause of action, or a new privilege.
- It does not make a verified email *conclusive* proof of anything except authorship, integrity, delivery, and time. The content may still be false, mistaken, or taken out of context.
- It does not replace the judge. A verification bundle is evidence; the judge decides what it proves, in the context of all the evidence.
- It does not solve the problem of a person who is coerced into signing. That is a matter for duress doctrines and corroboration, in every jurisdiction.

---

## 8. Questions for lawyers

1. In your jurisdiction, would a verification bundle be admissible under the existing authentication rules, or would legislation be needed?
2. Should the state be *required* to use forensic email for official communications above a sensitivity threshold, or should it be voluntary?
3. What should the legal consequence be when a forensic-mode message is produced *without* a verification bundle — an adverse inference, exclusion, or merely a matter of weight?
4. How should the revocation rules in THREAT_MODEL.md §4 be expressed as a rule of evidence?
5. Does anchoring a hash in a public chain create any data-protection or state-secrecy issue in your jurisdiction, even though no content is published?
6. Should the operator-adversary gap be closed by legislation, or can courts close it by interpretation — for example, by holding that a certification signed by the custodian's own employee does not satisfy FRE 902(13) when the custodian is an interested party?
7. In your jurisdiction, is there a reported case in which a court actually confronted the possibility that the *operator* fabricated the email — as opposed to a party altering it? If so, how did the court resolve it?

Open an issue with your jurisdiction in the title. The legal analysis needs lawyers more than it needs engineers.
