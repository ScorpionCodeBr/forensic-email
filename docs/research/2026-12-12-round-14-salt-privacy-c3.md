# Research Round 14 — 2026-12-12 — C3 Measured: the Salt Stops Precomputation, Not a Salt-Holder

**Scope note:** this round closes the pre-existing open item carried
since round 5 — adversarial-review **C3** (salt / privacy claims,
"privacy at 100%", GDPR analysis in `LEGAL.md` §4.3). M2 was already
closed in round 5; M5 (mandate / opt-in paradox) is not decided here.
All work local; nothing pushed.

## Questions

1. What exactly does the fresh 256-bit salt protect, against whom?
2. Can a salt-holder recover a short body, at what measured cost?
3. What must the documents stop claiming, including on GDPR?

## Method

New PoC function `dictionary_recovery(target, candidates, headers,
salt, ...)` models the attack directly: try each candidate body
against `H`, return `(body, attempts)`. Four new tests pin the four
cases; one throughput measurement was run once for this log (timing
is not asserted in tests, attempt counts are).

## Findings

| attacker | knows | result (measured) |
|---|---|---|
| Salt-holder + covered headers | salt (header/bundle), headers (clear) | **recovers** "Approved." from a 2,000-candidate dictionary in **375 attempts** |
| Anchor/log observer | `H` only, no salt (or a guessed salt) | recovers **nothing**; all 2,000 candidates fail |
| Salt-holder, wrong headers | salt, but `date` guessed 60 s off | recovers **nothing**; all 2,000 fail |
| Equality observer | two hashes | fresh salts: identical bodies unlinkable; **reused salt + same headers: identical `H`, equality leaks** |

Throughput, unoptimised Python demo on this machine: 200,001
candidates in 7.885 s (~25,365 candidates/s), recovering "Approved."
placed last. That is a floor, not a ceiling — an optimised attacker
hashes far faster. The point is structural, not the constant: a
known salt adds **zero** work per candidate. One SHA-256 each.

So the honest statement, now in the documents: the salt prevents
*precomputation* and dictionary attacks by observers who lack it,
and gives unlinkability of identical messages. It does not prevent
dictionary recovery by anyone holding the salt and the covered
headers — and both travel with the message (`X-Forensic-Salt` header,
clear covered headers, every verification bundle). Short, predictable
bodies ("Approved.", "Yes.") are exactly the high-value ones and
must be treated as recoverable by salt-holders; the bundle is
confidential. "Privacy preserved at 100%" was false and is removed
(EN + PT-BR), also because anchored-set volume can leak metadata
(risks section, item 6) — a limit the documents already admitted
elsewhere, contradicting the abstract.

A test was renamed to stop asserting the false claim:
`test_salt_prevents_dictionary_attack` →
`test_fresh_salt_makes_identical_messages_unlinkable`.

## GDPR (§4.3 downgraded, primary source checked)

The earlier claim — anchoring a hash is not, by itself, processing
of personal data identifying a person — is **withdrawn as stated**.
Checked against the primary text: GDPR art. 4(5) defines
pseudonymisation as processing such that data can no longer be
attributed to a person without additional information, and
Recital 26 states that personal data which have undergone
pseudonymisation and could be attributed to a natural person by the
use of additional information "should be considered to be
information on an identifiable natural person", identifiability
judged by all means reasonably likely to be used. Salt + covered
headers are precisely such additional information, and the measured
dictionary recovery is a reasonably-likely means for short bodies.
For salt-holders the anchored hash should be treated as pseudonymous
personal data, not anonymous. Whether it is personal data for a
holder with no salt and no reasonable attribution means, and how an
immutable anchor interacts with the right to erasure (art. 17) where
it applies, are left as open questions for qualified counsel — this
repository does not decide them and this is not legal advice.

## What this round does NOT do

- No protocol/spec change adopted. Options exist (withhold the salt
  from wire headers and disclose only in the bundle; a secret
  commitment instead of a public salt; padding/minimum-entropy
  guidance for short bodies) but each changes who can verify what,
  when — a design decision for the user, prepared here only as the
  measured problem statement. Note the trade-off honestly: servers
  on the path already see the body unless the mail is end-to-end
  encrypted, so withholding the salt mainly protects against later
  bundle/log readers, not against the path.
- M5 (mandate) untouched. Thesis intact: nothing here changes what
  the bundle proves about authorship/time; it narrows a privacy
  claim that was overstated.

## Files changed

- `proof-of-concept/merkle_demo.py` — NEW `dictionary_recovery`;
  module docstring corrected.
- `proof-of-concept/test_merkle_demo.py` — 4 new round-14 tests,
  1 renamed test. Count 80 → 84.
- `README.md` / `README.pt-BR.md`, `WHITEPAPER.md` /
  `WHITEPAPER.pt-BR.md`, `HASH_TIME_BINDING.md` /
  `HASH_TIME_BINDING.pt-BR.md`, `MANIFESTO.md` /
  `MANIFESTO.pt-BR.md`, `proof-of-concept/README.md` — "100%"
  removed, salt claim corrected EN + PT-BR, test count 84.
- `LEGAL.md` §4.3 — GDPR claim withdrawn/downgraded with primary
  citations (art. 4(5), Recital 26, art. 17 as open tension).
- This log.

## Status

Local only, tests **84/84 passing** with the stdlib runner.
**C3 is closed as a claims problem**: the attack is measured in the
PoC, the false claims are removed in both languages, and the GDPR
paragraph is downgraded to an open question with checked citations.
What remains is a user design decision (salt disclosure model),
not a measurement gap. No push without the user's approval.

## Still open (not this round)

- Salt disclosure model decision (above); live Signet issuance;
  combined low+high skews; `K_A` at other gaps/`S` placements.
- Pre-existing: C2/M5 opt-in paradox and Tier 0, C5 receipt vs
  transmission, M8 canonicalization vectors + second implementation,
  M9 bundle single point of failure, M10 full eIDAS comparison,
  Spanish decisions official-record check, STJ thesis acórdão.

## Sources

- Regulation (EU) 2016/679 (GDPR), art. 4(5) and art. 17 — primary
  text: https://www.legislation.gov.uk/cy/eur/2016/679/body/2016-05-04/data.htm?timeline=false
- GDPR Recital 26, as quoted in CJEU judgment C-683/21 (5 Dec 2023),
  EUR-Lex: https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX:62021CJ0683
- Adversarial review C3: `docs/research/adversarial-review-2026-12-09.md`
- Measurements: `dictionary_recovery` tests + one timed run above,
  reproducible via `python3 proof-of-concept/run_tests.py`.

## Resumo em português

Esta rodada fechou o item C3, aberto desde a rodada 5. Medido no
PoC (`dictionary_recovery`, 4 testes novos, 80 → **84/84**): quem
detém o sal e conhece os cabeçalhos cobertos — ambos viajam com a
mensagem — recupera "Approved." de um dicionário de 2.000 candidatos
em **375 tentativas**, a um SHA-256 por candidato (200.001 candidatos
em 7,885 s na demo Python não otimizada, ~25 mil/s; atacante
otimizado é muito mais rápido). O sal conhecido acrescenta trabalho
zero. Quem observa só a âncora/log, sem o sal, não recupera nada do
mesmo dicionário; sal conhecido com cabeçalho errado também não;
sal novo torna mensagens idênticas não vinculáveis, sal reutilizado
vaza a igualdade. Ou seja: o sal impede pré-computação e protege
contra quem não o detém — não impede o ataque de dicionário de quem
o detém. As alegações falsas saíram dos documentos em inglês e
português ("privacidade em 100%", "impede ataques de dicionário",
"força bruta sem sentido"), e um teste que afirmava a alegação falsa
foi renomeado. No GDPR, a afirmação anterior do §4.3 foi retirada:
pelo art. 4(5) e pelo Recital 26 (conferidos na fonte primária),
hash com sal cujos dados adicionais (sal + cabeçalhos) permitem
atribuição é dado pseudonimizado, não anonimizado — para detentores
do sal, deve ser tratado como dado pessoal; a tensão com o direito
ao apagamento (art. 17) fica como questão aberta para advogado
qualificado, sem decisão deste repositório. Nenhuma mudança de
protocolo foi adotada: o modelo de divulgação do sal (reter do
cabeçalho, compromisso secreto, orientação de entropia mínima) é
decisão sua, agora com o problema medido. M5 não foi tocado.
