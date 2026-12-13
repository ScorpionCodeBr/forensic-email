# Research Round 22 — 2026-12-13 — Proof-of-Work, and the Easy-Bits Trap

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 20 checked the relied-on headers as one
internally consistent chain and stated the honest limit in the spec:
a fabricated but self-consistent list passes, because nothing
checked work. This round checks the work.

## The trap: hash ≤ own target proves nothing

The naive PoW check — decode the header's nBits, verify
`hash ≤ target` — is worthless on its own. The fabricator chooses
nBits too: set it to the easiest encoding, `0x207fffff` (target
≈ 2^255), and each invented header mines itself in a couple of
hashes (9 in the demo run). A verifier that reads the target from
the thing it is verifying repeats the round-18 mistake in a new
field: the bundle carries claims, never values.

Fix, following the round-18 pattern (`published_g_max`): the target
must also sit at or below a **ceiling the verifier configures** for
the chain it means to check (`pow_max_target` in
`verify_issuance_window` / `verify_issued_message`,
`verify_header_pow` underneath). The ceiling is per-chain
configuration, not a universal constant — measured on the frozen
vectors: mainnet headers carry bits `0x1701f0a3`, Signet headers
`0x1d14828b`, and the Signet target sits **above** the mainnet pow
limit (`0x1d00ffff`). So all 40 mainnet headers pass under the
mainnet pow-limit ceiling, all 40 Signet headers pass under a
Signet ceiling, and a mainnet ceiling correctly rejects the Signet
headers. A ceiling is the verifier's statement of which chain it
means to check.

## What the check requires

- Every relied-on header (`h_F − 10` through `h_A + K_A`) carries
  its raw 80-byte header (`header_bytes`); stated fields alone
  cannot be PoW-checked.
- The parsed fields (hash, prev_hash, merkle_root, time) must equal
  the header dict's — the dict may not state different values than
  the bytes that were worked on. (The window arithmetic reads the
  dict; the work was done on the bytes; they must be the same
  header.)
- nBits must decode under the consensus compact rules
  (`compact_target`: negative and overflow encodings invalid, zero
  target invalid), sit at or below the ceiling, and the block hash
  must meet it.
- Without a configured ceiling, PoW is reported unchecked
  (`header_pow_checked: False`), never silently assumed — the
  simulated chain has no work to check, and demanding PoW of it
  rejects. A production verifier must set the ceiling.

## Honest limits, unchanged in kind

PoW under a ceiling proves the headers cost work at roughly the
chain's difficulty. It does not prove most-work or chain identity
(a minority fork at the same difficulty passes), does not check
the difficulty-retarget schedule (a list could claim a stale,
easier-but-under-ceiling target across a retarget boundary), and
does not check Signet's block-signing rule. Those remain the
verifier's own header source and checkpoint (§8.4). What changed:
inventing the relied-on headers wholesale is no longer free — it
costs real work per header at the configured difficulty.

## What changed

- `proof-of-concept/merkle_demo.py`: `compact_target`,
  `parse_block_header`, `verify_header_pow`,
  `BITCOIN_POW_LIMIT_BITS`; `pow_max_target` wired into
  `verify_issuance_window` / `verify_issued_message` with
  `header_pow_checked` in the result; demo gains the easy-bits
  fabrication (mined in 9 hashes, rejected by the ceiling).
- Tests: 4 new (compact decoding incl. invalid encodings;
  easy-bits fabrication meets its own target but not the ceiling,
  lying dict fields, missing 80 bytes, issuance wiring; mainnet
  vectors under the mainnet ceiling; Signet vectors only under a
  Signet ceiling). 108 → **112 tests, all passing**; demo clean.
  The vector loaders now carry `header_bytes` from the frozen
  `header_hex`.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: §7
  round-22 sentence and test count, §8.4/§8.5 PoW wording.
  `proof-of-concept/README.md`: round-22 sentence, test count.
- No external sources: the check runs on the frozen real vectors
  already in the repo and on a fabrication built in the test.

## What remains open

Real author signature (HMAC stand-in), production
anchor-transaction parsing (OP_RETURN), most-work/chain identity
and retarget validation from the verifier's own source, live
Signet issuance (environment-blocked: no synced node, no faucet
coins), short skews under the width cap, cap constants for
non-Bitcoin block intervals.

## Resumo em português

A rodada 20 checou os cabeçalhos utilizados como uma única cadeia
internamente consistente e declarou o limite honesto: uma lista
fabricada e autoconsistente passava, porque nada checava trabalho.
Esta rodada checa o trabalho — com a armadilha declarada: checar só
`hash ≤ alvo do próprio nBits` não prova nada, porque quem fabrica
também escolhe o nBits; com a codificação mais fácil
(`0x207fffff`, alvo ≈ 2^255) cada cabeçalho inventado se minera em
um punhado de hashes (9 na demonstração). A correção segue o padrão
da rodada 18: o alvo precisa ficar também no teto que o verificador
configura para a cadeia (`pow_max_target`), porque o pacote carrega
alegações, nunca valores. O teto é por cadeia, medido nos vetores
congelados: os cabeçalhos da rede principal têm bits `0x1701f0a3`,
os da Signet `0x1d14828b`, e o alvo da Signet fica acima do limite
de prova de trabalho da rede principal (`0x1d00ffff`) — todos os 40
cabeçalhos da rede principal passam sob o teto dela, todos os 40 da
Signet sob um teto da Signet, e um teto da rede principal rejeita
corretamente os da Signet. Cada cabeçalho utilizado precisa carregar
seus 80 bytes, os campos declarados precisam coincidir com esses
bytes, e sem teto configurado a prova de trabalho é relatada como
não checada, nunca presumida. Limites honestos: prova de trabalho
sob um teto não prova maior trabalho nem identidade da cadeia (um
fork minoritário na mesma dificuldade passa), não checa o
cronograma de reajuste nem a regra de assinatura de bloco da
Signet. Testes 108 → **112/112**, demo limpo.
