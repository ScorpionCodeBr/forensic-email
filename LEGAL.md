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

Anchoring a hash is not, by itself, processing of personal data in a way that identifies a person — a salted hash of a message reveals no content and, without the message, identifies no one. However:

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

## 6. What this proposal does not do in law

- It does not create a new crime, a new cause of action, or a new privilege.
- It does not make a verified email *conclusive* proof of anything except authorship, integrity, delivery, and time. The content may still be false, mistaken, or taken out of context.
- It does not replace the judge. A verification bundle is evidence; the judge decides what it proves, in the context of all the evidence.
- It does not solve the problem of a person who is coerced into signing. That is a matter for duress doctrines and corroboration, in every jurisdiction.

---

## 7. Questions for lawyers

1. In your jurisdiction, would a verification bundle be admissible under the existing authentication rules, or would legislation be needed?
2. Should the state be *required* to use forensic email for official communications above a sensitivity threshold, or should it be voluntary?
3. What should the legal consequence be when a forensic-mode message is produced *without* a verification bundle — an adverse inference, exclusion, or merely a matter of weight?
4. How should the revocation rules in THREAT_MODEL.md §4 be expressed as a rule of evidence?
5. Does anchoring a hash in a public chain create any data-protection or state-secrecy issue in your jurisdiction, even though no content is published?

Open an issue with your jurisdiction in the title. The legal analysis needs lawyers more than it needs engineers.
