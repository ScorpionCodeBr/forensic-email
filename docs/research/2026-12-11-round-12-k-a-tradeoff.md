# Research Round 12 — 2026-12-11 — Does `K_A` Trade Against the Skew Residual? No: `K_A` = 6 Is the Knee

**Scope note (PLANO GARGALOS, 2026-12-09):** this loop works only on the
bottleneck — implementing §8 of CronoHash (bilateral issuance form,
freshness commitment, verifiable issuance window) in the proof-of-concept.
This round closes the open item round 11 explicitly left: "Does `K_A`
trade against this residual? A smaller `K_A` reads fewer post-anchor
stamps into `A` … a larger `K_A` widens the window … The sweep helper
now makes this measurable per `K_A`; not measured this round." All work
local; nothing pushed.

## Questions

1. Does a smaller confirmation delay `K_A` reduce exposure to a
   later-starting sustained skew (round 11), and at what cost?
2. Does a larger `K_A` protect better, and at what cost?
3. Is the reference `K_A` = 6 defensible as measured, or should it move?
   (Moving it is a spec decision for the user; this round only measures.)

## Method, and its limits stated plainly

The delay is now a parameter: `verify_issuance_window`,
`verify_issued_message` and `minimum_legal_skew_outcomes` take
`k_a` (default the reference 6, negative values raise), and a new
helper `confirmation_delay_tradeoff(chain, h_f, h_a, S, chain_name)`
reports per candidate `K_A` in 0..10, on the same honest issuance:
window width `A − F`, honest margin, what a single minimum-legal
stamp on the anchor block alone does to `A`, and the first
sustained-skew start offset that still verifies.

Sample: both frozen real windows, the 14 gap-6 positions per chain
where every `K_A` in 0..10 is checkable (round 11 used 18 positions
at `K_A` = 6 only), `S` ten minutes after the freshness block's raw
stamp — the realistic placement round 11 identified. Limits: one
gap (`G_max` = 6), one `S` placement, 14 positions per chain, and
the same timestamp counterfactual as rounds 10–11 (restamping real
headers would change hashes and proof-of-work; only the BIP 113
time rule is measured). The single-low-anchor case restamps only
the anchor block, at the lowest stamp its predecessors allow, with
every other stamp honest.

## Findings

| `K_A` | honest rejects /14 (mainnet, Signet) | single-low-anchor rejects /14, max `A` drop | mean window width (mainnet, Signet) | first-verifying skew offset |
|---|---|---|---|---|
| 0 | 10, 10 | 14, 1646 s / 14, 1799 s | 3234 s, 4172 s | none verifies |
| 2 | 2, 1 | 6, 1647 s / 5, 1800 s | 4198 s, 5381 s | mixed, mostly none |
| 3 | 1, 0 | 2, 1647 s / 1, 1800 s | 4671 s, 6026 s | mixed |
| 4 | 0, 0 | 1, 1148 s / 0, 1800 s | 5030 s, 6621 s | Signet distribution final |
| 5 | 0, 0 | 0, 1148 s / 0, 1800 s | 5361 s, 7310 s | mainnet distribution final |
| **6 (reference)** | **0, 0** | **0, 71 s / 0, 0 s** | **5716 s, 8058 s** | unchanged |
| 7 | 0, 0 | 0, 0 s / 0, 0 s | 6005 s, 8807 s | unchanged |
| 10 | 0, 0 | 0, 0 s / 0, 0 s | 6936 s, 10,999 s | unchanged |

Final first-verifying distributions: mainnet {`h_A`+1: 4, +2: 4, +3: 4,
+4: 1, +5: 1}, Signet {+1: 4, +2: 5, +3: 4, +4: 1} — identical for
every `K_A` from 5 (mainnet) / 4 (Signet) through 10.

### 1. Smaller `K_A` does not help — it false-rejects with no attack

The intuition "fewer post-anchor stamps in `A` means less exposure"
fails because a smaller `K_A` also puts `A` itself earlier: the
median-time-past lag is no longer compensated. At `K_A` ≤ 3
(mainnet) / ≤ 2 (Signet) honest issuances fall after `A` and are
rejected with no skew at all — 10 of 14 positions at `K_A` = 0 on
both chains. And the protection round 7 designed the delay for only
fully arrives near the reference: a single minimum-legal anchor
stamp still moves `A` by up to 1148–1800 s at `K_A` = 5 and still
false-rejects at `K_A` = 4 (mainnet) / 3 (Signet). At `K_A` = 6 the
drop is at most 71 s (mainnet) and 0 s (Signet) in this sample;
from `K_A` = 7 it is 0 s on both.

### 2. Larger `K_A` does not help either — the threshold saturates

From `K_A` = 5 / 4 upward the sustained-skew threshold does not move
at all, through `K_A` = 10, while the mean window keeps widening
every step (mainnet 5716 s → 6936 s from 6 to 10; Signet 8058 s →
10,999 s) and verification waits longer. The mechanism: once the
skew covers at least 6 of the 11 stamps in the `A`-window, the
median is a skewed stamp, and the frozen sequence advances ~1 s per
block — so the outcome is decided by the frozen stamp *value* at the
skew's start (round 10's observation), not by how many more skewed
stamps a wider window reads. Reading more of the frozen run into
`A` cannot push the median below where the run started.

### 3. `K_A` = 6 is the knee, and stays

`K_A` = 6 is the first value where, in this sample, honest issuances
verify, a single low anchor stamp is essentially neutralised, and
the skew threshold has already saturated. `K_A` = 5 is close but
leaves the single-low-anchor drop at up to 1800 s (margin eaten,
even though no rejection occurred in these 28 positions); `K_A` ≥ 7
buys a zero drop on mainnet too, at ~300–750 s of extra mean window
width per added block and a longer wait, with no threshold gain.
No change to the reference is proposed: the measurement supports
retaining 6, and any move remains a spec decision for the user.

## Files changed

- `proof-of-concept/merkle_demo.py` — `k_a` parameter on
  `verify_issuance_window`, `verify_issued_message`,
  `minimum_legal_skew_outcomes` (default 6, negative raises —
  including in the verifier, where the header-wait `ValueError`
  handler would otherwise have swallowed it); NEW
  `confirmation_delay_tradeoff` helper with the round-12 result in
  its docstring; `anchor_time` validates its delay.
- `proof-of-concept/test_merkle_demo.py` — NEW round-12 section, 4
  tests: honest rejections at small `K_A`; single-low-anchor drop
  and rejections per `K_A`; threshold saturation and monotone
  window widening; `k_a` default/backward compatibility and
  negative rejection. Test count 71 → 75.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §7:
  round-12 summary, 75 tests; §8.3: `K_A` retuning measured, no
  trade in either direction; §8.5: residual bullet extended —
  retuning `K_A` does not remove it, 6 retained as the measured
  knee.
- `proof-of-concept/README.md` — round-12 summary; test count
  71 → 75.
- This log: `docs/research/2026-12-11-round-12-k-a-tradeoff.md`

## Status

Local only, tests **75/75 passing** with the stdlib runner, demo runs
clean. **Bottleneck status (PLANO GARGALOS §7): the §8 confirmation
delay is now a measured parameter rather than an asserted constant —
the round-11 residual cannot be tuned away with `K_A`, and the
reference value is justified by the sweep instead of by convention
alone.** The batch is upload-ready (list above; no push without the
user's approval). No decision from the user is needed: the reference
`K_A` is unchanged.

## What this round does NOT change (thesis intact)

- The core answer is unchanged: nothing in the artifacts alone
  guarantees a legacy email was not fabricated. This round tunes one
  parameter of the issuance form; it does not touch the legacy-email
  claim.
- The sustained-skew residual stands exactly as round 11 measured
  it. This round shows `K_A` is not a lever against it — a negative
  result, stated as one, not a fix.
- §8 still does not help if the issuer does not use the issuance
  form, and still does not stop an issuer who follows the protocol
  and lies in the content. Both limits remain stated in §8.5.

## Still open (not this round)

- **Live Signet issuance** — still the open lab step (round 11:
  node at block 0; not re-checked this round, `bitcoin-cli` is not
  on this run's PATH).
- **The upper-bound half of the timestamp rule** (≤ network time
  + 2 h) is still not checkable from headers alone (round 10's open
  item): a sustained *high*-stamp skew and its effect on `F`/`A`
  are unmeasured. Note the asymmetry this round makes visible: a
  high-stamp skew would widen `[F, A]` (weaken the window) rather
  than false-reject, so it attacks precision, not the honest issuer.
- **`K_A` at other gaps and `S` placements** — measured only at
  gap 6, `S` = raw stamp + 600 s. Smaller gaps put `S` relatively
  later against `A`; whether the knee stays at 6 there is unmeasured.
- Pre-existing open items from rounds 5–11 (C3 salt/privacy, C2/M5
  opt-in paradox and Tier 0, C5 receipt vs transmission, M8
  canonicalization test vectors and a second implementation, M9
  bundle as single point of failure, M10 full eIDAS comparison, the
  three Spanish decisions needing an official-record check, the
  11/11/2026 STJ thesis needing the published acórdão).

## Sources

- `proof-of-concept/test-vectors/real-headers-2026-12-10.json`
  (mainnet 979535..979574) and `test-vectors/signet-headers-2026-12-11.json`
  (Signet 334609..334648) — frozen real headers; all measurements
  this round are offline recomputations over these files via the
  new tests.
- BIP 113 — Median time-past as endpoint for lock-time calculations:
  https://bitcoin.org/bip/113/ (the time rule the counterfactual
  sequences are checked against; sources as in rounds 10–11).

## Resumo em português

Esta rodada fechou o item aberto da rodada 11: o atraso de
confirmações `K_A` troca contra o residual da distorção sustentada?
Medido nas duas janelas reais congeladas (14 posições de intervalo 6
em cada, `S` dez minutos depois do carimbo de frescor, `K_A` de 0 a
10), a resposta é **não, em nenhuma direção**. (1) **`K_A` menor não
ajuda**: ele lê menos carimbos pós-âncora, mas põe o próprio `A` tão
cedo que emissões honestas são rejeitadas falsamente sem ataque
nenhum (`K_A` ≤ 3 na rede principal, ≤ 2 na Signet; 10 de 14 posições
com `K_A` = 0 nas duas cadeias), e um único carimbo baixo na âncora
ainda move `A` em até ~1800 s com `K_A` = 5. (2) **`K_A` maior também
não ajuda**: o limiar da distorção sustentada é idêntico de `K_A` = 5
(rede principal) / 4 (Signet) até `K_A` = 10, enquanto a janela só
alarga (média de 5716 s para 6936 s na rede principal e de 8058 s
para 10.999 s na Signet, de 6 para 10) — uma vez que a distorção
cobre a mediana, quem decide é o valor congelado do carimbo no começo
dela, não quantos carimbos distorcidos a mais a janela lê. (3)
**`K_A` = 6 é o joelho**: é o primeiro valor em que, na amostra, o
honesto verifica, o carimbo baixo único está essencialmente
neutralizado (queda de no máximo 71 s na rede principal, 0 s na
Signet) e o limiar já saturou — a referência fica, agora justificada
pela medição e não só pela convenção. É um resultado negativo
declarado como tal: o residual da rodada 11 continua de pé, e `K_A`
não é uma alavanca contra ele. **75/75 testes passando.** A tese
central não muda: nada nos artefatos sozinhos garante que um e-mail
antigo não foi fabricado.
