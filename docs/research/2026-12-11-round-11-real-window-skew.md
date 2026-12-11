# Research Round 11 — 2026-12-11 — The Minimum-Legal Freeze on Real Headers: the Threshold Is Geometry, Not Invariant

**Scope note (PLANO GARGALOS, 2026-12-09):** this loop works only on the
bottleneck — implementing §8 of CronoHash (bilateral issuance form,
freshness commitment, verifiable issuance window) in the proof-of-concept.
This round closes the open item round 10 explicitly left: "the same
`skew_chain_minimum_legal` experiment has not been run against the frozen
real header windows." All work local; nothing pushed.

## Questions

1. Does the minimum-legal freeze (round 10, simulated chain) reproduce on
   the frozen real mainnet and Signet header windows?
2. Does round 10's false-rejection threshold — skew starting one block
   before the anchor rejects, starting at the anchor verifies — hold on
   real, irregular timestamps?
3. If not, what actually decides the threshold?

## Method, and its limit stated plainly

New PoC helper `minimum_legal_skew_outcomes(chain, h_f, h_a, S,
chain_name)`: for every skew start from `h_f + 1` through `h_a + K_A`,
copy the chain, restamp from that height through `h_a + K_A` at the
lowest stamp consensus accepts (previous median + 1 s), and verify the
same honest claim `S`. It reports per start: verifies or not, `A − S`,
whether the basic form (`S ≤` raw anchor stamp) survives, and whether
the counterfactual chain is BIP 113-valid. The input chain is not
mutated (tested).

The limit: this is a **timestamp counterfactual**. Restamping real
headers would change their hashes and proof-of-work, so no claim is made
that those exact blocks could have existed with those stamps — only
that the resulting timestamp sequence is one the BIP 113 time rule
accepts. The freshness block is never restamped (starts are after
`h_f`), so `B_F` remains the real block hash and the freshness check
runs against the real value.

## Findings

### 1. The freeze reproduces on both real windows, longer

29 consecutive minimum-legal stamps (mainnet 979546..979574, Signet
334620..334648), each counterfactual chain BIP 113-valid throughout:

| chain | median advance, skewed | median advance, honest | behind honest median |
|---|---|---|---|
| mainnet | **9 s** | 12,388 s | 12,379 s |
| Signet | **9 s** | 20,931 s | 20,922 s |

Round 10's simulated freeze (7 s over 12 blocks) was not an artifact of
regular spacing: on real irregular timestamps the median still advances
~1 s per block once the run is established, for as long as the run
lasts. There is no consensus bound on the accumulated lag.

### 2. The round-10 threshold does not generalize — Signet breaks it

On the pinned gap-6 honest issuances of rounds 8/9 (`S = F + 3600`),
varying the skew start:

| skew starts at | mainnet `A − S` (h_F 979550) | Signet `A − S` (h_F 334624) |
|---|---|---|
| `h_A − 1` | −197 s — rejects | −1229 s — rejects |
| `h_A` | **+315 s — verifies** | **−759 s — rejects** |
| `h_A + 1` | +698 s — verifies | −732 s — rejects |
| `h_A + 2` | +1845 s — verifies | −148 s — rejects |
| `h_A + 3` | +2255 s — verifies | +1651 s — verifies |

Mainnet reproduces the simulated threshold; Signet does not. A skew
starting at the anchor block — or one or two blocks *after* it — still
false-rejects the honest Signet issuance. That last case matters beyond
the threshold: when the skew starts after the anchor block, the anchor
stamp is honest, so the **basic timestamp survives while the issuance
form false-rejects** (Signet start `h_A + 2`: `A − S = −148 s`, basic
form intact). Round 10's measured attack had the basic form failing
together with the issuance form; that is true only when the skew starts
at or before the anchor block. A verifier should report the two
outcomes separately — the spec now says so.

### 3. What decides the threshold: where `S` sits vs the freshness stamp

Sweeping every gap-6 issuance position in both windows (18 per chain)
and recording the first skew start that still verifies:

- **`S` = the freshness block's raw stamp** (the simulated chain's
  convention): first verifying start is the anchor block itself in
  **33 of 36** positions (mainnet: 16× `h_A`, 1× `h_A + 1`, 1×
  `h_A − 1`; Signet: 17× `h_A`, 1× `h_A − 1`). This is round 10's
  threshold, approximately — because the simulated `S` was defined
  exactly this way.
- **`S` = raw stamp + 600 s** (issuance ten minutes after the freshness
  block was stamped — unremarkable for a real sender): the threshold
  moves later in **every** position, to `h_A + 1`..`h_A + 5` (mainnet
  1:5, 2:5, 3:6, 4:1, 5:1; Signet 1:6, 2:7, 3:4, 4:1). A skew that
  starts after the anchor block can false-reject in all 36 positions.
- The pinned `S = F + 3600` sits between these cases and inherits the
  F-lag variability of each chain (mainnet lag at the pinned position
  3909 s, so `S` is 309 s *before* the raw stamp; Signet lag 2835 s, so
  `S` is 765 s *after* it) — which is exactly why the two pinned
  geometries disagree.

The mechanism is already in the spec, but its consequence was not: `A`
is the median of stamps `h_A − 4 .. h_A + 6`, so stamps after the anchor
block are inside the window `A` is computed from. The confirmation
delay that protects against one low anchor stamp (round 7) is also what
lets a later-starting sustained skew reach `A`. The threshold is a
property of the geometry — where `S` sits, how the stamps around it
fall — not a protocol invariant, and the spec's §8.3/§8.5 wording is
corrected to say so.

### 4. Live Signet anchor: blocker unchanged

Re-checked read-only 2026-12-11 (`bitcoin-cli -signet
getblockchaininfo`): still blocks 0, headers 0. The round-9 diagnosis
stands; the live anchor remains the open lab step, blocked by the
environment, not the code.

## Files changed

- `proof-of-concept/merkle_demo.py` — NEW `minimum_legal_skew_outcomes`
  (non-mutating counterfactual measurement per skew start, with the
  timestamp-counterfactual limit documented in its docstring).
- `proof-of-concept/test_merkle_demo.py` — NEW round-11 section, 4
  tests: 29-block freeze on both real windows (9 s vs 12,388/20,931 s);
  pinned-geometry thresholds (mainnet `h_A`, Signet `h_A + 3`, basic
  form surviving a post-anchor skew); full sweep at `S` = raw stamp and
  raw stamp + 600 s (counts pinned); helper does not mutate the chain.
  Test count 67 → 71.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §7: round-11
  summary, 71 tests; §8.3: threshold qualified as simulated-geometry,
  post-anchor skew consequence stated; §8.5: sustained-skew bullet
  extended with the real-window freeze, the Signet threshold break, the
  sweep result, and the basic-vs-issuance split when the skew starts
  after the anchor.
- `proof-of-concept/README.md` — round-11 summary; test count 67 → 71.
- This log: `docs/research/2026-12-11-round-11-real-window-skew.md`

## Status

Local only, tests **71/71 passing** with the stdlib runner, demo runs
clean. **Bottleneck status (PLANO GARGALOS §7): the §8 sustained-skew
residual is now measured on real timestamps from both chains, and one
of its round-10 statements is corrected from apparent invariant to
geometry-dependent.** The batch is upload-ready (list above; no push
without the user's approval). No decision from the user is needed: the
correction follows the measured data and the new helper is additive.

## What this round does NOT change (thesis intact)

- The core answer is unchanged: nothing in the artifacts alone
  guarantees a legacy email was not fabricated. This round sharpens one
  limit of the issuance form; it does not touch the legacy-email claim.
- The residual still needs a sustained majority stamping at the legal
  minimum. Nothing here makes the attack cheaper — it makes its
  *starting condition* more precise: the skew need not already be
  running when the anchor lands, provided `S` sits minutes after the
  freshness stamp, which is the normal case for a real sender.
- §8 still does not help if the issuer does not use the issuance form,
  and still does not stop an issuer who follows the protocol and lies
  in the content. Both limits remain stated in §8.5.

## Still open (not this round)

- **Live Signet issuance** — blocked on the environment (node at block
  0, re-checked today), not the code.
- **Does `K_A` trade against this residual?** A smaller `K_A` reads
  fewer post-anchor stamps into `A` (less exposure to a later-starting
  skew) but reopens the single-low-anchor-stamp corner round 7 closed;
  a larger `K_A` widens the window and reads more post-anchor stamps.
  The sweep helper now makes this measurable per `K_A`; not measured
  this round, and any change to the reference `K_A = 6` is a spec
  decision, not a measurement.
- The upper-bound half of the timestamp rule (≤ network time + 2 h) is
  still not checkable from headers alone (round 10's open item): a
  sustained *high*-stamp skew and its effect on `F`/`A` are unmeasured.
- Pre-existing open items from rounds 5–10 (C3 salt/privacy, C2/M5
  opt-in paradox and Tier 0, C5 receipt vs transmission, M8
  canonicalization test vectors and a second implementation, M9 bundle
  as single point of failure, M10 full eIDAS comparison, the three
  Spanish decisions needing an official-record check, the 11/11/2026
  STJ thesis needing the published acórdão).

## Sources

- `proof-of-concept/test-vectors/real-headers-2026-12-10.json` (mainnet
  979535..979574) and `test-vectors/signet-headers-2026-12-11.json`
  (Signet 334609..334648) — frozen real headers; all measurements this
  round are offline recomputations over these files via the new tests.
- BIP 113 — Median time-past as endpoint for lock-time calculations:
  https://bitcoin.org/bip/113/ (the time rule the counterfactual
  sequences are checked against; sources as in round 10).
- Local node state, checked read-only 2026-12-11 via
  `bitcoin-cli -signet getblockchaininfo`: blocks 0, headers 0.

## Resumo em português

Esta rodada fechou o item aberto da rodada 10: rodar o experimento do
carimbo no mínimo legal sobre as janelas reais congeladas de cabeçalhos
(rede principal e Signet). Três achados. (1) **O congelamento se
reproduz nas duas cadeias reais**: 29 carimbos no mínimo legal avançam
a mediana só 9 s, contra avanços honestos de 12.388 s (rede principal)
e 20.931 s (Signet) — não era artefato do espaçamento regular da
simulação. (2) **O limiar da rodada 10 não generaliza**: na geometria
fixada da Signet, uma distorção começando no bloco da âncora — ou um ou
dois blocos *depois* dele — ainda rejeita falsamente a emissão honesta;
só começando em `h_A + 3` ela verifica. E quando a distorção começa
depois da âncora, o carimbo básico sobrevive enquanto a forma de
emissão rejeita — o verificador deve relatar os dois resultados
separadamente. (3) **Quem decide o limiar é onde `S` fica em relação ao
carimbo bruto do bloco de frescor**: varrendo todas as 36 posições de
intervalo 6 das duas janelas, com `S` nesse carimbo o limiar é o bloco
da âncora em 33 de 36 posições (a rodada 10, aproximadamente); com `S`
dez minutos depois dele — o caso normal de um emissor real — o limiar
se move para `h_A + 1`..`h_A + 5` em todas as posições, porque `A` lê
carimbos até `h_A + K_A`. O limiar é geometria, não invariante do
protocolo, e a spec foi corrigida para dizer isso. É um contrafactual
de carimbos: recarimbar cabeçalhos reais mudaria hashes e prova de
trabalho, então o que se mede é só o que a regra de tempo do BIP 113
permite. A âncora ao vivo na Signet continua bloqueada pelo ambiente
(nó ainda no bloco 0, verificado hoje). **71/71 testes passando.** A
tese central não muda: nada nos artefatos sozinhos garante que um
e-mail antigo não foi fabricado.
