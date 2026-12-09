# Research Round 4 — 2026-12-09 — Legal Citation and Mapping Corrections (M7 + M3)

**Questions:**
1. Is the LAG Köln citation date in LEGAL.md §6.3 wrong, as the adversarial review (M7) claims — 11 January 2022, not 21 February 2022?
2. Can the Spanish case strings and the REsp thesis attribution in LEGAL.md §6 be verified, or must they be removed or flagged?
3. Are the legal mappings in LEGAL.md §6.5–§6.6 correct — FRE 902(13)/(14) ("the bundle *is* the certification"), FRE 901(b)(9), eIDAS art. 43(2) presumption, and the "new thesis claims"?

**Note on scope:** the task brief for this round described the repo at HEAD `cce1737` with 15 tests and asked for the C1 structural fix (anchor the signature). That work was already done and pushed before this round started: Round 3 (commit `9816b42`, 2026-12-09 18:27 -03) bound the signature to time (`SHA-256(H || sig)` leaves, 18 tests) and settled the signing mechanism (C4, S/MIME). `origin/main` was already at `9816b42` when this round began. This round is therefore the *next* milestone in Round 3's "Still open" list: the M7 legal fixes, plus the M3 mapping corrections that live in the same LEGAL.md §6.

## What was verified (checked 2026-12-09)

### 1. LAG Köln 4 Sa 315/21 — the review was right; the date was wrong

- Official source: Landesarbeitsgericht Köln, Urteil vom **11.01.2022**, 4 Sa 315/21, 4. Kammer; **ECLI:DE:LAGK:2022:0111.4SA315.21.00** (nrwe.justiz.nrw.de, the North Rhine-Westphalia justice portal). Corroborated by Haufe, anwalt.de, and IT-Recht Kanzlei summaries, all dated 11.01.2022.
- Substance as summarised in LEGAL.md was correct: under §130 BGB the sender bears the full burden of proving receipt; sending alone creates no prima-facie proof (*Anscheinsbeweis*) of receipt, and the absence of a non-delivery notice gives no relief.
- Fix applied in LEGAL.md §6.3 (date + ECLI + a correction note) and in this round's predecessor log (`2026-12-09-round-02-case-law.md`).

### 2. Spanish cases — confirmed in substance, weakly sourced

- **SAP Madrid, Sec. 28, 23/12/2024 (No. 18026/2024):** confirmed — recognised certified email as valid proof of the prior communication required by Ley 1/2025 (MASC). Source found is a certified-email provider's blog; the same provider's platform is the one the decision validated, so the source is interested. No ECLI/CENDOJ reference found.
- **SAP Pontevedra, 131/2024** and **SAP Zaragoza, 1107/2025:** both appear only in the same provider blog (reported as accepting certified email with proof of content and receipt as *comunicación fehaciente*, and as accepting certified electronic communication to demonstrate the pre-process mediation attempt). No independent source, no ECLI/CENDOJ, no section or exact date found.
- **Supreme Court, Auto 2501/2013 (21 March 2013):** confirmed — Sala 1ª, ponente Xavier O'Callaghan Muñoz; validated a procurador's email notification to a client where the notification was certified by a certification service provider (secondary legal commentary). The holding is narrow: a certified notification by a procurador in a *jura de cuentas*, not email in general.
- Decision: keep all four, but rewrite the sentence to state each holding precisely and add an explicit verification note — the three provincial decisions are cited from a secondary summary with no official reference found, and must be re-checked against the official record before being cited in a filing. Per the review's rule ("cite them properly or remove them"), a flagged citation with its provenance stated is better than an unverifiable string of numbers presented as settled.

### 3. REsp thesis attribution — confirmed, with a relator distinction the first draft blurred

- Leading case **REsp 2.183.860/DF**, 2nd Section, j. **08/05/2025**, rel. Min. **Antonio Carlos Ferreira** — confirmed (a law-firm client alert; STJ Informativo 851).
- Thesis session **11/11/2026**, REsps **2.185.076/AL, 2.162.311/AL, 2.190.406/AL**, rel. Min. **João Otávio de Noronha** — confirmed by multiple secondary sources in the legal press. The thesis: electronic extrajudicial notification proves *mora* when sent to the address indicated by the debtor, with effective sending shown by a verifiable technical record that the destination system accepted the message; proof of personal knowledge or reading is dispensed with.
- The review's flag was "needs a cite", not "wrong": the attribution in LEGAL.md was correct. Fix applied: the two relators and two dates are now distinguished explicitly, and the paragraph notes the thesis is reported from secondary legal press pending the published acórdão.

### 4. Fox v. Leland gloss — the review was right; the first draft was imprecise

- *Fox v. Leland Volunteer Fire/Rescue Department*, **7:12-CV-354-FL, E.D.N.C. Mar. 10, 2015**: the read receipt was admitted as a **party-opponent admission** under FRE 801(d)(2)(A) & (D), authenticated under 901(b)(1) & (4) — and the decisive fact was that the defendant himself acknowledged receipt of the underlying email. The receipt's force came from the admission, not the mechanism. The receipt in Fox was automatic, so the "which the recipient can refuse to send" remark does not describe that case. Fixed in LEGAL.md §6.1 and in the Round 2 log.

### 5. The M3 mapping corrections (LEGAL.md §6.5–§6.6)

- **FRE 902(13)/(14):** "the bundle *is* the certification" is false. Both rules require a written certification **by a qualified person**, with advance notice and an opportunity to challenge. A protocol cannot certify. The bundle is at most the *subject matter* of a certification; the certifier is still a person, usually the custodian's employee. The bundle's real advantage — the facts to be certified were created at sending time — is kept, and the claim is restated around it.
- **FRE 901(b)(9):** the bundle does not "fit naturally". The rule requires *evidence describing a process or system and showing that it produces an accurate result* — i.e. testimony or certification *about* the system. The bundle alone describes no process. The Lorraine row now says so.
- **eIDAS art. 43(2):** the anchor is not a qualified timestamp under art. 42, so no art. 43(2) presumption attaches to it. The presumption requires a qualified ERDS — including a QTSP-issued qualified timestamp — in the loop, which reintroduces the trusted third party the design tries to avoid. The anchor adds an independent witness, not a presumption; §6.3 and §6.5 now say so explicitly.
- **"New thesis claims" (M4):** both are downgraded to refinements. The operator-adversary gap is a gap in the *default assumption*, not a structural hole in the law — FRE 901(b)(9) foundations, chain-of-custody challenges, custodian cross-examination, discovery into provider systems, and *perícia* are existing tools against an operator-adversary (CPC art. 429(I), omitted from the first draft, puts the burden of proving falsity on the party alleging it). The contemporaneous-vs-retrospective distinction is sound but not novel: FRE 803(6) requires records made "at or near the time", and FRE 902(13) certifications are subject to notice and challenge precisely because they are retrospective.
- **"Admissible without new legislation":** softened to "may be admissible, subject to the foundation requirements in §6.5" — asserted, not established, by this survey. It needs a lawyer's opinion, not a research round.

## Files changed

- `LEGAL.md` — §6.1 (Fox gloss), §6.2 (CPC 429(I); REsp relator/date distinction + secondary-source note), §6.3 (Spain holdings + verification note; Germany date + ECLI + correction note; eIDAS presumption correction), §6.4 (Qualification paragraph on existing tools against an operator-adversary), §6.5 (Lorraine, FRE 902, eIDAS rows corrected), §6.6 ("new thesis claim" → refinements; admissibility claim softened)
- `docs/research/2026-12-09-round-02-case-law.md` — same factual corrections applied to the research record (LAG Köln date, Fox gloss, CPC 429(I), REsp relators, Spain verification note, thesis-addition language)
- This log: `docs/research/2026-12-09-round-04-legal-citations.md`

## Status

Local only, tests 18/18 passing (no code changed in this round; stdlib runner; `pytest` is not installed in this environment). Batch pending upload.

## Still open (not this round)

- C3 salt and privacy claims ("100% privacy", GDPR analysis in LEGAL.md §4.3 — needs a lawyer, not a paragraph).
- C2 / M5 opt-in paradox and Tier 0 — needs a position on mandate, not more research.
- C5 signed receipt does not prove transmission.
- M2 anchorer accountability (bounded `T`, omission detection, reorg rules, block height / median-time-past).
- M6 cost numbers (manifesto vs implementation).
- M8 canonicalization test vectors and a second implementation.
- M9 bundle as single point of failure; M10 honest comparison with eIDAS qualified ERDS.
- Manifesto tone (m1 "mathematically infeasible", m2 "no new trusted third party", m6 cost).
- The three Spanish provincial decisions still need an official-record check (ECLI/CENDOJ) before being cited in a filing; the 11/11/2026 STJ thesis still needs the published acórdão.

## Resumo em português

A revisão adversarial apontou três erros de mapeamento jurídico e um erro de data — todos confirmados e corrigidos nesta rodada. A data do LAG Köln 4 Sa 315/21 é **11 de janeiro de 2022** (confirmado no portal oficial da justiça da Renânia do Norte-Vestfália, com ECLI), não 21 de fevereiro. Os casos espanhóis foram verificados: Madrid 18026/2024 e o Auto 2501/2013 do Supremo estão confirmados em substância, mas Pontevedra 131/2024 e Zaragoza 1107/2025 só aparecem no blog de um provedor de e-mail certificado — foram mantidos com os fundamentos precisos e uma nota explícita de verificação pendente contra o registro oficial. A atribuição da tese do STJ foi confirmada: caso-líder REsp 2.183.860/DF julgado em 08/05/2025, rel. Min. Antonio Carlos Ferreira; tese fixada em 11/11/2026 nos REsps 2.185.076/AL, 2.162.311/AL e 2.190.406/AL, rel. Min. João Otávio de Noronha. Os mapeamentos errados foram corrigidos: o pacote NÃO é a certificação da FRE 902 (a certificação exige uma pessoa qualificada); a âncora NÃO é carimbo qualificado e não goza da presunção do art. 43(2) do eIDAS; e as duas "novas teses" foram rebaixadas a refinamentos de princípios já existentes. Nenhum nome pessoal e nenhum nome de empresa foi usado nos arquivos.
