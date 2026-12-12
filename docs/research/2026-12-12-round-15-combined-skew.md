# Research Round 15 — 2026-12-12 — Combined Skew: Low Before Issuance Depresses F

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec
(bilateral issuance, freshness commitment, verifiable window) in the
proof-of-concept. This round closes the "combined low+high skews"
item carried as open since rounds 10–13. All work local; nothing
pushed.

## The gap in the earlier rounds

Rounds 10–11 ran the minimum-legal low skew only *after* `h_F`,
where it false-rejects an honest bundle by pushing `A` below `S`.
Round 13 ran the maximum-future high skew, which widens the window
upward by at most the bounded 7200 s. Nobody had run a low skew
that runs *before* issuance and ends at `h_F`. That depresses `F`
itself: the earliest claim that verifies sits earlier than the real
issuance. It is backdating room, not false rejection — and unlike
the high skew it is bounded by no consensus rule, because the
median freezes (~1 s per block) while real time advances a full
block interval per block.

## Method

New PoC function `combined_skew_outcomes(chain, h_f, h_a, S,
low_lengths=(0, 1, 6, 11, 20, 30), ...)`: for each low-run length
(blocks ending at `h_f` stamped minimum-legal), build two
counterfactuals — low-only, and low followed by a maximum-future
run from `h_f + 1` through `h_a + K_A` — and report the `F`/`A`
shifts, both widths, whether the honest claim still verifies,
whether a claim exactly at the depressed `F` verifies (and one
second before it does not), and BIP 113 validity through the
window. The freshness record is read from each counterfactual,
because the issuer commits to the `B_F` that actually exists. Same
caveats as rounds 11/13: timestamp counterfactual (restamping real
headers would change hashes and proof-of-work); the high half uses
the original stamp as the real-time proxy, since the future bound
is not checkable from headers alone.

## Findings

Regular geometry (honest window 7200 s, `S` ten minutes after the
freshness stamp):

| low blocks ending at `h_F` | `F` depression | width, low only | width, combined |
|---|---|---|---|
| 0 | 0 s | 7200 s | 14400 s |
| 1 | 599 s | 7799 s | 14999 s |
| 6 | 3594 s | 10794 s | 17994 s |
| 11 | 6594 s | 13794 s | 20994 s |
| 20 | 11992 s | 19192 s | 26392 s |
| 30 | 17990 s | 25190 s | 32390 s |

- The low half never moves `A` (its 11-stamp window is all
  post-`h_F` stamps); the high half moves `A` the full 7200 s.
  Combined width = honest width + `F` depression + 7200 s.
- The honest claim verifies in every row, a claim exactly at the
  depressed `F` verifies, and one second before it fails: the
  depressed bound is the binding one. The attack is silent from
  the bundle alone — visible only as an anomalously wide reported
  window.
- The low-to-high transition is BIP 113-valid through the window
  in every row (the rule bounds stamps only from below), so one
  sustained majority can run both halves in sequence. And once a
  low run has depressed `F`, any issuer reading that `B_F`
  inherits the early bound without colluding with anyone — the
  majority need not know the issuer exists.
- Frozen real windows (`S` ten minutes after the freshness stamp;
  positions limited by the 40-block windows — an 11-block low run
  ending at `h_F` needs 21 predecessors in-window, leaving only 4
  positions): an 11-block low run depresses `F` by 6061–7076 s on
  mainnet and 7485–8059 s on Signet, giving combined widths of
  17002–17853 s and 22773–24096 s. A 6-block run: depression
  1913–5290 s (mainnet, 9 positions) / 2856–5041 s (Signet),
  combined widths 14932–16043 s / 17883–20261 s. Even a single
  minimum-legal stamp on `h_F` depresses `F` by 26–1646 s
  (mainnet) / 26–1799 s (Signet) across 14 positions, because it
  can occupy the median position — the mirror of round 13's
  single-high-stamp result, except this one moves an endpoint.

## What this does and does not change

- Thesis intact, and the core legacy answer unchanged: the content
  still cannot predate block `h_F` in real time (`B_F` was
  unpredictable before that block existed), so a claim "from 2010"
  still fails. What the combined skew buys, under a sustained
  majority of block production, is hours of false precision inside
  a window wider than it should be — downward room unbounded as
  the low run lengthens, upward room bounded by 7200 s.
- `G_max` caps the anchor gap in blocks, not seconds, so nothing
  in §8 as written rejects the widened window. The verifier must
  report the width, not just the endpoints (§8.5 now says so).
- Prepared, not adopted: a published maximum window width in
  seconds would bound the combined gain, at a false-rejection cost
  on slow or bursty chains — honest Signet widths already reach
  9660 s in the round-13 sample, and honest mainnet widths reach
  7348 s — so the cap would have to sit well above the reference
  7200 s or be chain-specific. Measuring that trade-off (honest
  width distribution vs. cap) and deciding is a protocol decision
  for the user; this round only measures the attack it would bound.

## Files changed

- `proof-of-concept/merkle_demo.py` — NEW `combined_skew_outcomes`.
- `proof-of-concept/test_merkle_demo.py` — 3 new round-15 tests
  (regular geometry exact values; both frozen real windows;
  non-mutation + bad-length error). Count 84 → 87.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §7
  round-15 sentence, new §8.5 combined-skew bullet EN + PT-BR,
  test count 87.
- `proof-of-concept/README.md` — test count 87.
- This log.

## Status

Local only, tests **87/87 passing** with the stdlib runner. The
combined-skew open item is closed as a measurement; what remains
is the user's protocol decision (maximum window width in seconds,
or report-width-only), plus the pre-existing open items: salt
disclosure model (round 14), live Signet issuance (blocked:
sandbox egress + faucet), `K_A` at other gaps/`S` placements, and
the older C2/M5, C5, M8, M9, M10 items. No push without the
user's approval.

## Sources

- BIP 113 (median-time-past) and Bitcoin Core `MAX_FUTURE_BLOCK_TIME`
  — as already cited and measured in rounds 10 and 13
  (`docs/research/2026-12-11-round-10-minimum-legal-skew.md`,
  `2026-12-11-round-13-maximum-future-skew.md`); no new external
  claim is introduced this round.
- Measurements: `combined_skew_outcomes` tests, reproducible via
  `python3 proof-of-concept/run_tests.py`.

## Resumo em português

Esta rodada fechou o item "distorções baixa+alta combinadas",
aberto desde as rodadas 10–13, dentro do foco do plano de
gargalos (§8 do CronoHash no PoC). O buraco: as rodadas 10–11
rodaram a distorção baixa no mínimo legal só *depois* do bloco de
frescor `h_F`, onde ela rejeita falsamente um pacote honesto; uma
sequência baixa que termina em `h_F` deprime o próprio limite
inferior `F` — espaço de retrodatação que cresce ~599 s por bloco
baixo na geometria regular e não tem limite de consenso, porque a
mediana congela enquanto o tempo real avança. Medido no PoC
(`combined_skew_outcomes`, 3 testes novos, 84 → **87/87**): 30
blocos baixos deprimem `F` em 17990 s; combinada com a sequência
alta no futuro máximo depois de `h_F` (transição que o BIP 113
permite, pois ele limita carimbos só por baixo), a janela vai a
32390 s contra 7200 s honestos, a alegação honesta continua
verificando e uma alegação exatamente no `F` deprimido verifica —
o ataque é silencioso no pacote, visível só como largura anômala.
Nas janelas reais congeladas, 11 blocos baixos deprimem `F` em
6061–7076 s (rede principal) e 7485–8059 s (Signet), com janelas
combinadas de 17002–17853 s e 22773–24096 s; até um único carimbo
no mínimo legal em `h_F` deprime `F` em até ~1800 s. Uma vez que
`F` está deprimido, qualquer emissor que leia aquele `B_F` herda
o limite antecipado sem conluio. O que não muda: o conteúdo
continua não podendo anteceder o bloco `h_F` em tempo real, então
"de 2010" continua falhando. Preparado e não adotado: uma largura
máxima publicada da janela em segundos limitaria o ganho
combinado, mas custaria rejeições falsas em cadeias lentas ou
irregulares (larguras honestas da Signet já chegam a 9660 s na
amostra) — medir esse compromisso e decidir é decisão sua. Tudo
local, sem push.
