# Research Round 13 — 2026-12-11 — The Maximum-Future (High-Stamp) Skew: Bounded, Sharp at 6-of-11, Cannot Backdate

**Scope note (PLANO GARGALOS, 2026-12-09):** this loop works only on the
bottleneck — implementing §8 of CronoHash (bilateral issuance form,
freshness commitment, verifiable issuance window) in the proof-of-concept.
This round closes the open item rounds 10–12 explicitly left: "the
upper-bound half of the timestamp rule (≤ network time + 2 h) is still
not checkable from headers alone: a sustained *high*-stamp skew and its
effect on `F`/`A` are unmeasured." All work local; nothing pushed.

## Questions

1. What does a sustained run of maximum-future stamps do to the
   issuance window `[F, A]`, depending on where it starts?
2. Can it backdate (lower `F` or `A`), widen, translate, or
   false-reject — and which of those, when?
3. How does it end? (The low skew freezes the median for as long as
   it is sustained; is the high skew symmetric?)

## The rule, corrected

A block stamp may run at most 7200 s ahead of the receiving node's
clock (`MAX_FUTURE_BLOCK_TIME` in Bitcoin Core; a stamp further ahead
is rejected as `time-too-new`, and the same node accepts the block
once its clock catches up — it is early, not permanently invalid).
One correction to this repo's earlier wording: since Bitcoin Core
27.0 the comparison is against **unadjusted system time** —
network-adjusted time was removed from consensus code (Core 27.0
release notes). The PoC docstrings that said "network time /
network-adjusted time" now say system time. Either way the bound is
**not checkable from headers alone**: a later verifier sees the
stamps, not the clocks that received them. That is exactly why
rounds 10–12 left it unmeasured, and it shapes the method below.

## Method, and its limits stated plainly

New model in the PoC: `skew_chain_maximum_future(chain, from, through,
offset=7200)` restamps each block at its **original stamp + offset**,
taking the original stamp as a proxy for real production time. That
proxy is an assumption, stated in the docstring, not a fact the
headers prove: a real miner stamping at exactly real + 7200 s is
accepted only by nodes whose clocks are not behind real time, so
7200 s is the supremum of the offset, approached rather than
guaranteed. An offset outside 0..7200 raises — the model must not
silently assume stamps nodes would reject.

`maximum_future_skew_outcomes(chain, h_f, h_a, S, ...)` sweeps the
skew start from `h_f − 5` (earliest start putting 6 high stamps in
the freshness window `h_f − 10 .. h_f`) through `h_a + K_A`,
restamping through `h_a + K_A`, reading the freshness record from the
counterfactual chain (a pre-issuance skew changes `F` itself, unlike
the low-skew sweep), and verifying both the honest claim `S` and the
translated claim `S + 7200`. Sample: simulated regular geometry plus
both frozen real windows, 14 gap-6 positions each, `S` ten minutes
after the freshness block's raw stamp — the same sample as rounds
11–12. Same counterfactual caveat as before: restamping real headers
would change hashes and proof-of-work; only the timestamp rules are
measured. BIP 113 validity is checked through `h_a + K_A` only,
because past the skew's end honest stamps are temporarily invalid
(the tail, finding 4) — whole-chain validity would report the tail,
not the skew.

## Findings

| skew start | `F` shift | `A` shift | window | honest `S` | `S + 7200` |
|---|---|---|---|---|---|
| `h_F − 5` or earlier | +7200 s | +7200 s | translated, width unchanged (3106–7348 s mainnet, 7063–9660 s Signet) | **false-rejected, 28/28** | verifies, 28/28 |
| `h_F − 4` .. `h_A + 1` | 0 | +7200 s (7129–7200 s at start `h_A + 1`, mainnet) | widened by 7200 s (10306–14548 s mainnet, 14263–16860 s Signet) | verifies | verifies |
| `h_A + 2` or later | 0 | ≤ 71 s mainnet, 0 s Signet | essentially unchanged | verifies | rejected |

### 1. Starting before issuance translates the window — and false-rejects the honest issuer

Six high stamps in the freshness window (`h_F − 10 .. h_F`) move its
median to a high stamp. From start `h_F − 5` the whole `[F, A]`
translates by exactly the offset in every measured position, width
unchanged: the window *looks* normal. The honest claim falls before
`F` and is rejected as an issuance in all 28 positions; the
translated claim `S + 7200` verifies in all 28. Content created now
can be presented as issued two hours later, inside an
indistinguishable window — and an honest issuer who happens to issue
during a pre-existing high skew is punished for it, the mirror of
the low skew's false rejection, except the claim that verifies is in
the future rather than the past.

### 2. Starting during issuance widens the window — future-dating

From `h_F − 4` through `h_A + 1` the freshness median stays honest
(at most 5 high stamps in its window) while the `A`-window
(`h_A − 4 .. h_A + 6`) gets its 6: `A` moves by the full offset and
the window widens by 7200 s. A claim up to `A` verifies — 7928–12307 s
after the real issuance on mainnet, 9592–11915 s on Signet, in this
sample. That is an attack on precision: the bilateral window's upper
edge is only as honest as the majority stamping around the anchor.
Note the start can be as late as `h_A + 1` — after the anchor block
itself — because `A` reads stamps through `h_A + K_A`, the same
geometry round 11 found for the low skew.

### 3. The threshold is sharp, and no start backdates

At start `h_A + 2` only 5 of the 11 `A`-window stamps are high, the
median stays an honest stamp, and `A` moves by at most 71 s
(mainnet; the median becomes the largest honest stamp, which
irregular ordering can place slightly later) and 0 s (Signet). A
single maximum-future stamp mirrors the single-low result: on the
anchor block it moves `A` by 34–843 s (mainnet) / 4–1800 s (Signet),
one block interval; on `h_F` or `h_A + K_A` it moves neither
endpoint; `F` never moves from a single stamp. And across every
start and position, `F` and `A` shifts are never negative: **the
high skew cannot backdate.** The 2010 claim still fails. What it
attacks is precision (widening) and, when it predates issuance,
availability for the honest issuer (translation) — not the lower
bound's direction.

### 4. It cannot end abruptly — bounded and self-correcting

Once the median sits in the future, the next honest stamp (real
time) is at or below the previous median and BIP 113 rejects it.
Following miners are forced to stamp just above the median until
real time catches up. In the regular geometry (skew `h_F + 1` ..
`h_A + 6` at +7200 s) the forced excess over real time decays
3601, 3002, 2403, 1804, 1205, 606, 7 s over 7 blocks and honest
stamps resume at the 8th. So the high skew is bounded by the 7200 s
offset and self-correcting within roughly a dozen blocks of ending,
where the low skew's freeze is unbounded for as long as a majority
sustains it (rounds 10–11). The asymmetry is structural: the future
bound caps how far ahead the median can sit, and real time always
catches up; nothing caps how far behind it can be held.

What remains true, stated plainly: both skews need only a sustained
majority of block production stamping in one direction, and a
verifier reading headers years later cannot tell a translated or
widened window from an honest one. The window is a majority-honesty
statement about stamps, on both edges.

## Files changed

- `proof-of-concept/merkle_demo.py` — NEW `MAX_FUTURE_BLOCK_TIME`
  constant, `skew_chain_maximum_future` (offset bounded 0..7200,
  proxy assumption in the docstring) and
  `maximum_future_skew_outcomes` (start sweep `h_F − 5` ..
  `h_A + K_A`, honest and translated claims, freshness read from
  the counterfactual chain); "network(-adjusted) time" corrected to
  system time in two docstrings (Core 27.0).
- `proof-of-concept/test_merkle_demo.py` — NEW round-13 section, 5
  tests: simulated thresholds (translate / widen / no-op), real-
  window sweep with pinned ranges, single-high-stamp ranges, the
  forced-stamp tail, offset bounds and non-mutation. Test count
  75 → 80.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §7:
  round-13 summary, 80 tests; §8.5: NEW high-stamp bullet
  (translation, widening, sharp threshold, no backdating, tail,
  system-time correction).
- `proof-of-concept/README.md` — round-13 summary; test count
  75 → 80.
- This log: `docs/research/2026-12-11-round-13-maximum-future-skew.md`

## Status

Local only, tests **80/80 passing** with the stdlib runner, demo runs
clean. **Bottleneck status (PLANO GARGALOS §7): both halves of the
timestamp rule are now measured in the PoC — the BIP 113 lower bound
(rounds 10–12, unbounded freeze) and the future bound (this round,
bounded translation/widening) — with the header-uncheckability of
the upper bound stated as a modelling assumption rather than hidden.**
The batch is upload-ready (list above; no push without the user's
approval). No decision from the user is needed: no parameter or spec
claim changed, only a residual measured and a wording corrected.

## What this round does NOT change (thesis intact)

- The core answer is unchanged: nothing in the artifacts alone
  guarantees a legacy email was not fabricated. This round measures
  one residual of the issuance form; it does not touch the
  legacy-email claim.
- The high skew cannot backdate, so the issuance form's attack on
  the 2010 claim stands exactly as before. What weakens is window
  precision under a stamping majority — stated as a residual, not
  papered over.
- §8 still does not help if the issuer does not use the issuance
  form, and still does not stop an issuer who follows the protocol
  and lies in the content. Both limits remain stated in §8.5.

## Still open (not this round)

- **Live Signet issuance** — still the open lab step (round 11:
  node at block 0; not re-checked this round).
- **`K_A` at other gaps and `S` placements** — measured only at
  gap 6, `S` = raw stamp + 600 s (round 12). The high-skew
  thresholds here are likewise pinned at gap 6 / `K_A` = 6; whether
  a larger `K_A` dilutes or extends the widening start range
  (start as late as `h_A + K_A − 5` by the 6-of-11 rule) is
  derivable but unmeasured.
- **Combined skews** — a low skew around `F` and a high skew around
  `A` in the same issuance would widen both edges at once; not
  modelled.
- Pre-existing open items from rounds 5–12 (C3 salt/privacy, C2/M5
  opt-in paradox and Tier 0, C5 receipt vs transmission, M8
  canonicalization test vectors and a second implementation, M9
  bundle as single point of failure, M10 full eIDAS comparison, the
  three Spanish decisions needing an official-record check, the
  11/11/2026 STJ thesis needing the published acórdão).

## Sources

- Bitcoin Core 27.0 release notes — network-adjusted time removed
  from consensus code, replaced with unadjusted system time:
  https://bitcoincore.org/en/releases/27.0/
- Block timestamp rules — median-of-previous-11 lower bound,
  `MAX_FUTURE_BLOCK_TIME` = 7200 s upper bound, `time-too-new`
  semantics: https://www.learnbitcoin.com/glossary/block-timestamp-rules
- BIP 113 — Median time-past as endpoint for lock-time calculations:
  https://bitcoin.org/bip/113/
- `proof-of-concept/test-vectors/real-headers-2026-12-10.json`
  (mainnet 979535..979574) and `test-vectors/signet-headers-2026-12-11.json`
  (Signet 334609..334648) — frozen real headers; all measurements
  this round are offline recomputations over these files via the
  new tests.

## Resumo em português

Esta rodada fechou o item aberto das rodadas 10–12: a metade superior
da regra de carimbo (no máximo 7200 s à frente do relógio do nó
receptor, `MAX_FUTURE_BLOCK_TIME`) não é checável só pelos cabeçalhos,
e a distorção alta sustentada estava sem medir. Correção de quebra:
desde o Bitcoin Core 27.0 a comparação é contra o **horário do
sistema sem ajuste**, não contra o antigo horário ajustado pela rede
— as palavras do repositório foram corrigidas. Medido na geometria
simulada e nas duas janelas reais congeladas (14 posições de
intervalo 6 em cada, `S` dez minutos depois do carimbo de frescor,
carimbo original como aproximação declarada do tempo real), os
limiares são nítidos em 6 de 11: (1) **começando em `h_F − 5` ou
antes**, toda a janela `[F, A]` se **translada** em exatamente
7200 s, largura inalterada e aparência normal — o `S` honesto é
rejeitado falsamente nas 28 posições e a alegação `S + 7200`
verifica, ou seja, um conteúdo criado agora pode ser apresentado
como emitido duas horas depois; (2) **começando de `h_F − 4` até
`h_A + 1`** (depois do próprio bloco da âncora, porque `A` lê
carimbos até `h_A + K_A`), `F` fica intacto e a janela **alarga**
7200 s — datação futura de até ~3,4 h depois da emissão real na
amostra; (3) **começando em `h_A + 2` ou depois**, só 5 de 11
carimbos são altos e `A` move no máximo 71 s (rede principal) / 0 s
(Signet); um carimbo alto único na âncora move `A` em até 843 s /
1800 s, um intervalo de bloco. **Nenhum começo abaixa `F` ou `A`: a
distorção alta não retrodata**, e a alegação de 2010 continua
falhando — ela ataca a precisão e, quando antecede a emissão, o
emissor honesto. E ela não termina de repente: com a mediana no
futuro, o próximo carimbo honesto viola o BIP 113, então 7 blocos
são forçados a carimbar logo acima da mediana (excesso de 3601 s
para 7 s) até o tempo real alcançá-la — **limitada e autocorretiva**,
onde o congelamento da distorção baixa é ilimitado enquanto
sustentado. **80/80 testes passando.** A tese central não muda: nada
nos artefatos sozinhos garante que um e-mail antigo não foi
fabricado.
