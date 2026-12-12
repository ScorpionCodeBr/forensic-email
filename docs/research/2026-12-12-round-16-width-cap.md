# Research Round 16 — 2026-12-12 — Maximum Window Width in Seconds, Priced

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec
(bilateral issuance, freshness commitment, verifiable window) in the
proof-of-concept. This round prices the remedy round 15 prepared but
did not adopt: a published maximum window width `W_max` in seconds.
No cap is adopted here; that remains a protocol decision for the
user. All work local; nothing pushed.

## The question

Round 15 showed the combined skew (low run ending at `h_F`, high run
after it) widens `[F, A]` at both ends, silently, and that `G_max`
caps blocks, not seconds — so nothing in §8 rejects the widened
window. A cap on `A - F` in seconds would bound it. The open cost
was false rejection: honest widths already reach 9660 s on Signet in
the frozen sample, so a cap near the 7200 s reference would punish
honest issuers. How much cap buys how much detection, at what honest
cost?

## Method

Two new PoC functions:

- `window_width_cap_tradeoff(chain, caps, gap=6, ...)`: honest
  widths at every freshness position the chain supports (18 per
  frozen window), and combined-skew widths for low runs of 0
  (high-only), 1, 6 and 11 blocks at the positions with room for
  the run (18/17/12/7). Per cap: honest rejected, attacked
  detected. Positions overlap heavily, so these counts are a
  sample, not a rate.
- `honest_window_width_simulation(...)`: 20,000-trial Monte Carlo
  of the honest width tail under a stated model — exponential
  block intervals (Poisson production, mean 600 s), honest stamps
  equal to production time, constant difficulty, no stamp choice.
  Deterministic seed. This is what prices false rejection; the
  frozen windows are far too small and correlated to do it.

## Findings

Frozen windows, gap 6 (honest rejected /18; detected per low run):

| cap | mainnet honest | mainnet det. 0/1/6/11 | Signet honest | Signet det. 0/1/6/11 |
|---|---|---|---|---|
| 7200 | 2 | 18/17/12/7 | 16 | 18/17/12/7 |
| 9000 | 0 | 18/17/12/7 | 4 | 18/17/12/7 |
| 10800 | 0 | 15/17/12/7 | 0 | 18/17/12/7 |
| 14400 | 0 | 2/3/9/7 | 0 | 16/17/12/7 |
| 18000 | 0 | 0/0/0/0 | 0 | 0/0/11/7 |

Monte Carlo honest tail, gap 6: mean ~7172 s (the reference),
p50 ~6953 s, p90 ~9926 s, p95 ~10890 s, p99 ~12874 s.
False-rejection rates: 7200 s → ~45%, 9000 s → ~18%, 10800 s →
~5.3%, 12600 s → ~1.3%, 14400 s → ~0.23%, 18000 s → 0 in 20,000
trials.

- **The frozen mainnet window is a trap for calibration.** Its
  median honest width is 4943 s — a fast stretch of blocks. A
  9000 s cap rejects 0/18 there and still false-rejects roughly
  one honest gap-6 issuance in five in the model. Any cap chosen
  from the sample alone would be far too tight.
- **14400 s (twice the reference) is the first cap that is honest-
  viable**: no honest sample rejection on either chain, ~0.23%
  modelled false rejection, every 11-block combined skew detected
  (7/7 each), most 6-block ones (9/12 mainnet, 12/12 Signet). But
  most high-only and 1-block combined skews pass under it on
  mainnet (2/18, 3/17 detected).
- **A cap bounds absolute width, not attacker gain.** A skew tuned
  to sit just under the cap passes with a `cap`-second window
  however narrow the honest window would have been. What the cap
  buys is a worst case (a passing window is at most `W_max` wide),
  converting round 15's unbounded downward widening into a
  bounded one. It adds rejection, not information — the verifier
  already reports the width, and a reader can discount a wide
  window without any cap. The cap matters only where downstream
  treats verification as binary pass/fail.
- **A flat cap penalises slow anchoring twice.** Mean honest width
  grows with the gap (3600 + 600·gap seconds in the model: gap 0
  ~3597 s, gap 6 ~7172 s), so one flat number is loose for fast
  anchors and tight for slow ones. The candidate shape
  `W_max = 10800 + 600·gap` seconds keeps modelled honest false
  rejection under ~0.25% at every gap 0..6 (0.03% at gap 0, 0.23%
  at gap 6) and equals 14400 s at the reference gap. Prepared as
  the shape to decide on, not adopted.
- Chain dependence is real but second-order at 14400 s: Signet's
  honest sample (max 9660 s) and attacked widths both run wider,
  so the same cap detects more there and rejects no honest sample
  window. A cap would still need to be published per chain, like
  `G_max`, because a slower chain's honest tail sits higher.

## What this does and does not change

- Thesis intact; the legacy answer unchanged. Nothing here makes a
  2010 claim verify, and nothing adopted here changes verification
  at all — the PoC measures a rule the spec does not yet contain.
- The decision prepared for the user is now concrete: (a) no cap,
  report-width-only (status quo); (b) flat cap, e.g. 14400 s;
  (c) gap-dependent cap, e.g. 10800 + 600·gap. Options (b)/(c)
  bound a passing window at ~4 h at the reference gap and catch
  long combined skews, at ~0.23% modelled honest false rejection
  and with short skews mostly passing. A false-rejected honest
  bundle would still verify as a basic timestamp (`S ≤ A`), like
  other §8 failures — the issuance claim is what is lost.
- Model caveats: the Monte Carlo assumes honest stamps and
  constant difficulty; real miner stamp choice (blocks stamped
  minutes behind production) widens honest widths further, and
  difficulty/hashrate swings move the tail. The rates are a
  floor for false rejection, not a measurement of any real chain.

## Files changed

- `proof-of-concept/merkle_demo.py` — NEW
  `window_width_cap_tradeoff`, `honest_window_width_simulation`.
- `proof-of-concept/test_merkle_demo.py` — 3 new round-16 tests
  (both frozen windows exact counts; simulation tail and
  gap-dependent candidate; validation + non-mutation).
  Count 87 → 90.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §7
  round-16 sentence, §8.5 combined-skew bullet extended with the
  priced trade-off EN + PT-BR, test count 90.
- `proof-of-concept/README.md` — rounds 14–16 sentences (14/15
  were missing there), test count 90.
- This log.

## Status

Local only, tests **90/90 passing** with the stdlib runner. The
width-cap item is now measured; adopting a cap (and its shape) is
the user's protocol decision. Remaining open: salt disclosure
model (round 14), live Signet issuance (blocked: sandbox egress +
faucet), `K_A` at other gaps/`S` placements, and the older
C2/M5, C5, M8, M9, M10 items. No push without the user's approval.

## Sources

- Measurements: `window_width_cap_tradeoff` and
  `honest_window_width_simulation` tests, reproducible via
  `python3 proof-of-concept/run_tests.py`.
- BIP 113 / `MAX_FUTURE_BLOCK_TIME` background as cited in rounds
  10, 13 and 15; the exponential-interval model is the standard
  Poisson model of proof-of-work block production, stated as an
  assumption in the code, not sourced as a measurement. No new
  external claim is introduced this round.

## Resumo em português

Esta rodada precificou o remédio que a rodada 15 preparou sem
adotar: uma largura máxima publicada da janela `[F, A]` em
segundos, dentro do foco do plano de gargalos (§8 do CronoHash no
PoC). Método: contagem exata nas duas janelas reais congeladas
(`window_width_cap_tradeoff`, 18 posições honestas de intervalo 6
em cada) mais um Monte Carlo da cauda honesta
(`honest_window_width_simulation`, 20.000 tentativas, intervalos
exponenciais e carimbos honestos), porque 18 posições sobrepostas
não sustentam uma taxa de rejeição falsa. Achados: um teto de
7200 s (a largura de referência) rejeita 16 de 18 janelas honestas
da Signet e ~45% das emissões honestas de intervalo 6 na
simulação — inviável. Um teto de 9000 s não rejeita nenhuma da
amostra congelada da rede principal, mas rejeitaria falsamente
~18% das honestas no modelo: aquela janela foi um trecho rápido
(mediana honesta de 4943 s) e calibrar nela é uma armadilha. Um
teto de 14400 s, o dobro da referência, não rejeita nenhuma
honesta da amostra em nenhuma cadeia, rejeita falsamente ~0,23%
na simulação e detecta toda distorção combinada de 11 blocos
(7/7 em cada cadeia) e a maioria das de 6 (9/12 e 12/12) — mas a
maioria das distorções só-altas e de 1 bloco passa abaixo dele na
rede principal. O ponto conceitual: um teto limita a largura
absoluta de uma janela que passa, não o ganho do atacante, pois
uma distorção ajustada para ficar logo abaixo do teto passa de
qualquer forma; ele compra um pior caso limitado, não informação
nova, já que o verificador já relata a largura. E como a largura
honesta média cresce com o intervalo até a âncora
(3600 + 600·intervalo), um teto plano penaliza a ancoragem lenta
duas vezes — a forma candidata preparada é 10800 + 600·intervalo
segundos, com rejeição falsa honesta modelada abaixo de ~0,25%
em todo intervalo de 0 a 6. Decisão sua, não adotada aqui: sem
teto (só relatar a largura), teto plano ou teto dependente do
intervalo. Testes 87 → **90/90**, tudo local, sem push.
