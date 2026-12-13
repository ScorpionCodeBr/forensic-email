# Research Round 19 — 2026-12-12 — Anchor Inclusion: The Last Trusted Field Was the Anchor Itself

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 18 closed three bundle-trust holes and
named what remained: the anchor record itself (root, height,
external flag), because the simulated anchor had no transaction
inclusion proof. This round modelled that proof — and found the
remaining hole was worse than "one layer down": it was a complete
forgery of the issuance form, reproduced before fixing. All work
local; nothing pushed.

## The hole (reproduced before fixing)

`verify_issued_message` checked leaf → root against the root stated
in the bundle and read `h_A` from the bundle. Nothing showed the
root sits in that block. The spec already said "check `R` is in the
stated block" (§3 step 5); the PoC never did.

Attack, run against the pre-round-19 code: chain tip at height
900199 ("today"); fabricate content now committing to `B_F` from
height 900040; invent a Merkle root and an anchor record claiming
height 900046, never mined anywhere. Result: `ok=True`, window
exactly the old honest window, width 7200 s. Unbounded backdating —
the "from 2010" fabrication §8 exists to kill — with no miner
cooperation, no skew, no cost. Every defence from rounds 10–18
(width cap, `G_max` enforcement, recomputed `F`) was satisfied,
because all of them take `h_A` as given.

## The fix: SPV inclusion, modelled faithfully

- Simulated headers now commit to a transaction Merkle root, as a
  real 80-byte Bitcoin header does (bytes 36..68):
  `hash = SHA-256(prev || height || time || merkle_root)`.
- The anchor is a transaction carrying `R` (`anchor_transaction`,
  a tagged stand-in for an OP_RETURN output; production parses the
  real transaction). `embed_anchor` mines it into the simulated
  block — sets the header's Merkle root from a tx tree containing
  it (Bitcoin pairing: double-SHA-256, odd node duplicated) and
  re-chains header hashes from there — and returns the record with
  the inclusion proof attached (tx, txid, index, Merkle branch).
- `verify_issued_message` requires the proof by default
  (`verify_anchor_inclusion`): tx must commit to the stated root,
  txid must match, branch must lead to the header's Merkle root at
  `h_A`, stated block time must equal the header's. Result reports
  `anchor_checked_against_chain`. The stated anchor block time is
  also checked in `verify_issuance_window` (it was another bundle
  assertion), and an anchor height outside the supplied headers
  rejects.
- `require_anchor_inclusion=False` exists only for measurements
  whose anchor is fictional by construction (frozen real-header
  windows: real timestamps, but no anchor tx was mined into those
  blocks). It is explicit at every call site and documented as
  never for a real bundle — with it, `h_A` and the root are bundle
  assertions again.

## Second finding: gap 0 is not issuable

§8.3 allowed `0 ≤ h_A − h_F ≤ G_max`. With inclusion modelled, a
same-block anchor is impossible honestly: the anchor transaction
inside block `h_F` is part of that block's tx Merkle root, and
`B_F` commits to that root — the content would commit to the hash
of a block containing its own anchor, a fixed point. Embedding at
`h_F` in the PoC invalidates the freshness record, pinned in a
test. §8.3 now reads `1 ≤ h_A − h_F ≤ G_max` (EN + PT-BR); the
earliest anchor is the next block. Historical gap-0 width figures
(rounds 16–17 cap pricing, Signet geometry) remain valid as
arithmetic lower bounds, not configurations.

## What remains asserted

Narrower, and mostly verifier configuration rather than bundle
claims: which chain the supplied headers belong to (the `external`
flag and chain name are only as good as the verifier's knowledge of
its own header source, §4); the headers themselves (production
validates proof-of-work and the header chain; the simulation does
not); and the simulated anchor transaction is a stand-in where
production must parse a real tx and check its OP_RETURN output.
Still open from before: live Signet issuance (environment-blocked),
short skews under the width cap, cap constants for non-Bitcoin
block intervals.

## What changed

- `proof-of-concept/merkle_demo.py`: header hash commits to
  `merkle_root`; anchor inclusion section (`anchor_transaction`,
  `tx_id`, `tx_merkle_root`, `tx_merkle_branch`, `verify_tx_branch`,
  `embed_anchor`, `verify_anchor_inclusion`); inclusion required by
  default in `verify_issued_message`; anchor block-time/height
  checked against headers in `verify_issuance_window`; demo gains
  the invented-anchor attack.
- `proof-of-concept/test_merkle_demo.py`: honest bundles now embed
  the anchor; 5 new round-19 tests (invented anchor, embedded
  anchor + tamperings, anchor-time lie, same-block impossibility,
  checked-flag reporting). Real/Signet vector tests pass
  `require_anchor_inclusion=False` explicitly, with the reason
  stated, and their header dicts now carry the real `merkle_root`.
  96 → **101 tests, all passing**; demo clean, invented anchor
  rejected.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: §3 step 5
  inclusion wording, §7 round-19 sentence, §8.3 gap lower bound
  0 → 1 with the fixed-point reason, §8.4 anchor-record bullet,
  §8.5 bundle-trust bullet rewritten to the new residual, test
  count 101.
- `proof-of-concept/README.md`: round-19 sentence, test count.
- This log. No external sources: the finding is a reproduction
  against the PoC itself, pinned as tests; the inclusion model is
  Bitcoin's SPV construction (whitepaper §8), already cited in §7.

## Resumo em português

A rodada 18 fechou três buracos de confiança no pacote e nomeou o
que restava: o próprio registro da âncora (raiz, altura, marca de
externa), porque a âncora simulada não tinha prova de inclusão de
transação. Esta rodada modelou essa prova — e o buraco restante era
pior que "uma camada abaixo": era uma falsificação completa da
forma de emissão, reproduzida antes da correção. Fabricar conteúdo
hoje comprometendo-se com um `B_F` antigo, inventar uma raiz e uma
altura de âncora `h_F + 6` nunca minerada em lugar nenhum, e o
pacote verificava como emitido na janela antiga — retrodatação sem
limite, sem cooperação de minerador, satisfazendo todas as defesas
das rodadas 10–18, porque todas tomam `h_A` como dado. A
especificação já dizia "checar que `R` está no bloco declarado"
(§3, passo 5); o PoC nunca fez isso.

Correção, no modelo SPV do Bitcoin: os cabeçalhos simulados agora
comprometem-se com uma raiz de Merkle de transações como os
cabeçalhos reais de 80 bytes; a âncora é uma transação carregando
`R` (`embed_anchor`), com ramo de Merkle até a raiz do cabeçalho em
`h_A` (pareamento double-SHA-256, nó ímpar duplicado); e
`verify_issued_message` exige essa prova por padrão
(`verify_anchor_inclusion`), relatando
`anchor_checked_against_chain`. O horário declarado do bloco da
âncora também passou a ser checado contra o cabeçalho. O
desligamento `require_anchor_inclusion=False` existe só para as
medições com âncora fictícia por construção (janelas reais
congeladas), explícito em cada uso e nunca para pacote real.

Segundo achado: o intervalo 0 não é emitível. O §8.3 permitia
`0 ≤ h_A − h_F ≤ G_max`, mas uma âncora no mesmo bloco é impossível
honestamente — a transação âncora dentro do bloco `h_F` faz parte
da raiz de Merkle daquele bloco, e `B_F` compromete-se com essa
raiz: o conteúdo teria de comprometer-se com o hash de um bloco
contendo a própria âncora. O §8.3 agora diz
`1 ≤ h_A − h_F ≤ G_max` (EN e PT-BR), fixado em teste. O que
continua afirmado é mais estreito e, em sua maioria, configuração
do verificador: a qual cadeia pertencem os cabeçalhos fornecidos,
os próprios cabeçalhos (produção valida prova de trabalho; a
simulação não) e a transação âncora simulada como substituto de uma
transação real com OP_RETURN. Testes 96 → **101/101**, demo limpo
com o ataque da âncora inventada rejeitado, tudo local, sem push.
