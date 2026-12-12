# Research Round 18 — 2026-12-12 — Bundle-Trusted Fields: Three Holes in the Verifier

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 10–17 hardened §8 against miner
behaviour (low skew, high skew, combined skew, width cap). This
round turned the same adversarial eye on the verifier's own inputs
and found it trusted three bundle assertions it could check. Each
hole alone backdated a claim with **no miner cooperation at all** —
cheaper than every skew measured so far. All three are fixed and
pinned in tests. All work local; nothing pushed.

## The holes (reproduced before fixing)

Reference geometry: simulated chain, `h_F`/`h_A` gap 6, honest
window 7200 s, cap 14400 s.

1. **F taken from the bundle.** `verify_issuance_window` checked
   `B_F` against the supplied headers but read
   `f_time = freshness["time"]`. Real hash, real height, `time`
   stated 7200 s early: verified, width exactly at the cap. The
   gain is bounded only by `W_max − honest width`.
2. **`G_max` taken from the bundle.** Committing today to a block
   hash 26 blocks back and stating `g_max = 10^9` verified. With a
   years-old `B_F` this is unbounded backdating — the exact 2010
   attack §8 exists to kill — and the round-17 width cap cannot
   catch it, because `W_max = 10800 + 600·gap` grows with the gap
   at roughly the honest width's own rate.
3. **No headers, still `ok`.** A fully invented freshness record
   (zero hash, plausible times) verified with
   `freshness_checked_against_chain=False`. The flags said
   unchecked; `ok` said pass, and `ok` is what a binary downstream
   reads — the same argument round 16 made for the width cap.

## The fixes

- `F` is recomputed as the median-time-past at `h_F` from the
  supplied headers; a bundle stating a different freshness time
  (or raw block time) is rejected with the discrepancy named, not
  silently corrected. Even a 1-second lie, either direction,
  rejects.
- The enforced `G_max` is `min(bundle, published_g_max)`, where
  `published_g_max` (default the reference 6) is the chain's
  published value supplied to the verifier independently of the
  bundle. A bundle may publish stricter, never wider. The round-17
  gap-12 cap test now passes `published_g_max=12` explicitly —
  that is the semantics: a wider gap is legitimate only when the
  verifier knows the chain publishes it.
- Without headers the issuance claim does not verify. The claimed
  window is still reported (raw anchor time as its upper end,
  cap unchecked) for inspection; only the basic timestamp
  `S ≤ A_raw` may hold. Three pre-existing tests that asserted
  the old `ok`-without-headers behaviour were updated to the new
  rule.

General rule now stated in §8.4/§8.5: every quantity in `[F, A]`
and every protocol parameter comes from the chain or from the
verifier's own published configuration — **the bundle carries
claims, never values**.

## What remains bundle-asserted

The anchor record itself (root, `block_height`, `external`,
chain name): the simulated anchor has no transaction inclusion
proof, so the PoC cannot check that the root actually sits in the
claimed block. A production verifier must obtain the anchor
height from the chain transaction carrying the root — the same
rule one layer down. Modelling an anchor inclusion proof (txid +
Merkle branch to the header's Merkle root) is the natural next
§8 step and would close this last trusted field. Also still open:
live Signet issuance (environment-blocked), short skews under the
width cap, cap constants for non-Bitcoin block intervals.

## What changed

- `proof-of-concept/merkle_demo.py`: `published_g_max` parameter
  on `verify_issuance_window` / `verify_issued_message`; `F` and
  raw block time checked against headers; no-headers rejection.
- `proof-of-concept/test_merkle_demo.py`: 3 new round-18 tests
  (F-lie, `G_max` widening, forged-without-headers), 3 existing
  tests updated to the new semantics. 93 → 96 tests, all passing;
  demo clean; the three attacks re-run and rejected, honest
  bundle still verifies.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: §7
  round-18 sentence, §8.3 `G_max` enforcement, §8.4 freshness
  bullet, §8.5 new bullet, test count 96.
- `proof-of-concept/README.md`: round-18 sentence, test count
  90 → 96 (it was stale).
- This log. No external sources: the findings are reproductions
  against the PoC itself, pinned as tests.

## Resumo em português

As rodadas 10–17 endureceram o §8 contra comportamento de
mineradores (distorção baixa, alta, combinada, teto de largura).
Esta rodada voltou o mesmo olhar adversarial para as entradas do
próprio verificador e achou três campos do pacote em que ele
confiava podendo checar — cada um, sozinho, retrodatava uma
alegação **sem nenhuma cooperação de minerador**, mais barato que
todas as distorções medidas até aqui. (1) `F` vinha do tempo
declarado no pacote: hash e altura reais, tempo declarado 7200 s
antes, e a alegação verificava com largura exatamente no teto.
(2) `G_max` vinha do pacote: comprometer-se hoje com o hash de um
bloco antigo e inflar o `G_max` retrodatava sem limite — o ataque
"de 2010" que o §8 existe para matar — e o teto de largura da
rodada 17 não pega, porque `W_max` cresce com o intervalo. (3) Sem
cabeçalhos, um registro de frescor totalmente inventado verificava
como ok, com marcas de não-checado que um leitor binário ignora.
Correções, fixadas em testes: `F` é recalculado dos cabeçalhos e
divergência rejeita; o `G_max` imposto é o menor entre o do pacote
e o valor publicado conhecido independentemente pelo verificador
(`published_g_max`) — pacote pode ser mais estrito, nunca mais
largo; sem cabeçalhos, a alegação de emissão não verifica, só o
carimbo básico pode valer. Regra geral agora escrita no §8.4/§8.5:
o pacote carrega alegações, nunca valores. O que resta afirmado
pelo pacote é o próprio registro da âncora (raiz, altura, externa),
porque a âncora simulada não tem prova de inclusão de transação —
modelar essa prova é o próximo passo natural do §8. Testes
93 → **96/96**, demo limpo, tudo local, sem push.
