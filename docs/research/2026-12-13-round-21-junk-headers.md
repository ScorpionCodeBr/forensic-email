# Research Round 21 — 2026-12-13 — Junk Headers in the List, and Malformed Bundles

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 20 checked the relied-on headers as one
chain, scoped to `h_F − 10` through `h_A + K_A`. This round asked
what the scoping itself left open — and found that the scope filter
and the median computation disagreed about what a header list is.
Both holes below were reproduced against the pre-round-21 code
before fixing.

## Hole 1: out-of-scope junk shifted the median window

`verify_header_chain` selected the scoped headers by height and
silently ignored every other entry in the supplied list.
`median_time_past`, meanwhile, read the 11 list entries ending at
the *position* of the requested height. Insert six junk entries
(height 0, low times) just before `h_F`: the scoped check filters
them out (height 0 is below `h_F − 10`), the freshness median
window now contains the junk, and `F` reads 4200 s low. A claim at
the depressed `F`, with the bundle's freshness time set to match,
verified `ok=True` — window 11400 s, under the 14400 s width cap.
Backdating by up to the cap minus the honest width, no miner
cooperation, no real header touched: the round-18 `F`-lie, reopened
through list position instead of a stated field.

Fix, in two layers so either alone stops it:

- `median_time_past` is addressed by **height**: the median of
  heights `h−10..h`, each present exactly once with an integer
  time, wherever the entries sit in the list. Junk entries and
  list order cannot move it. (The BIP 113 check in
  `verify_header_chain` and `chain_time_valid` likewise read
  predecessors by height, not position.)
- `verify_header_chain` no longer filters silently: every entry
  in the supplied list must be a header with an integer height,
  heights must strictly ascend through the whole list (an
  out-of-scope header may sit before or after the relied-on
  range, never inside it), and the relied-on range must actually
  be covered from `h_F − 10` — a list starting later previously
  reached the median computation and crashed it.

Honest limit unchanged: this is still internal consistency, not
proof-of-work or chain identity (§8.4).

## Hole 2: malformed bundles crashed the verifier

The bundle is untrusted input, but the verifier treated its types
as given: `g_max: "999"`, a string or missing height, a string
claimed time each raised `TypeError`/`KeyError` instead of
rejecting — a verifier with no defined verdict for exactly the
bundles an attacker controls. Worse, some malformed values passed
by coercion: `external: "false"` is truthy, and the inclusion
branch coerced `is_left` with `bool(...)`, so `bool("false")` is
`True` and a string decided a Merkle branch direction; a short
anchor root raised inside `anchor_transaction`.

Fix: heights, times and the bundle `G_max` must be integers (not
bool/float/str — Python equality coerces all three), `external`
must be the boolean `True`, branch steps must carry a real bool,
roots/txids must be 32 bytes, and every malformed case returns
`ok=False` with a stated reason. Verifier *configuration*
(`k_a`, `published_g_max`) still raises on nonsense: that is the
verifier's own error, not the bundle's, and silently rejecting
every bundle for a misconfigured verifier would hide it.

## What changed

- `proof-of-concept/merkle_demo.py`: height-addressed
  `median_time_past`; whole-list strict-ascending check and
  coverage requirement in `verify_header_chain`; bundle-field
  validation in `verify_issuance_window`; strict types in
  `verify_anchor_inclusion`, `verify_tx_branch`, `verify_proof`,
  `verify_anchored_message`; demo gains the junk-header attack
  and the malformed-bundle rejection.
- Tests: 2 new in `test_merkle_demo.py` (junk insertion cannot
  move `F` and rejects; malformed fields reject instead of
  crashing or coercing). 106 → **108 tests, all passing**; demo
  clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: §7
  round-21 sentence and test count, §8.4 no-silent-filtering
  requirement. `proof-of-concept/README.md`: round-21 sentence,
  test count.
- No external sources: both holes are reproductions against the
  PoC itself, pinned as tests.

## What remains open

Unchanged from round 20: real author signature (HMAC stand-in),
production anchor-transaction parsing (OP_RETURN), proof-of-work /
chain-identity validation from the verifier's own source, live
Signet issuance (environment-blocked: no synced node, no faucet
coins), short skews under the width cap, cap constants for
non-Bitcoin block intervals.

## Resumo em português

A rodada 20 checou os cabeçalhos utilizados como uma única cadeia,
limitada ao intervalo `h_F − 10` até `h_A + K_A`. Esta rodada
perguntou o que o próprio limite de escopo deixava aberto — e o
filtro de escopo e o cálculo da mediana discordavam sobre o que é
uma lista de cabeçalhos. Primeiro buraco: a checagem selecionava
os cabeçalhos do escopo por altura e ignorava silenciosamente o
resto da lista, enquanto a mediana lia as 11 entradas da lista
terminando na *posição* da altura pedida. Seis entradas-lixo
(altura 0, tempos baixos) inseridas logo antes de `h_F` eram
filtradas para fora do escopo e ao mesmo tempo entravam na janela
da mediana, deprimindo `F` em 4200 s: uma alegação retrodatada
verificava abaixo do teto de largura, sem tocar em nenhum
cabeçalho real. Correção em duas camadas: a mediana passa a ser
endereçada por altura (`h−10..h`, cada um presente exatamente uma
vez) e a checagem da cadeia não filtra mais nada em silêncio —
cada entrada precisa ser um cabeçalho, as alturas ascendem
estritamente por toda a lista e o intervalo utilizado precisa
estar coberto desde `h_F − 10`. Segundo buraco: campos malformados
do pacote (`g_max` como texto, altura faltando, tempo alegado como
texto) derrubavam o verificador com exceção em vez de rejeitar, e
alguns passavam por coerção (`external: "false"` é truthy;
`bool("false")` decidia a direção de um ramo de Merkle). Agora
alturas, tempos e `G_max` precisam ser inteiros, `external`
precisa ser o booleano `True`, e todo caso malformado rejeita com
motivo declarado; a configuração do próprio verificador continua
levantando erro, porque esse erro é dele, não do pacote. Testes
106 → **108/108**, demo limpo com os dois ataques rejeitados.
