# Research Round 10 — 2026-12-11 — The Sustained-Skew Residual, Measured Inside the Consensus Rules

**Scope note (PLANO GARGALOS, 2026-12-09):** this loop works only on the
bottleneck — implementing §8 of CronoHash (bilateral issuance form,
freshness commitment, verifiable issuance window) in the proof-of-concept.
Rounds 6–9 implemented §8, closed its confirmation-delayed-`A` corner, and
verified the time math on real Bitcoin mainnet and Signet headers. The
open item this round takes is the one §8.5 left as an assertion: the
sustained low-stamp skew — the case in which a network-wide run of
low-stamped blocks pushes the confirmation-delayed `A` below an honest
claim `S` and false-rejects the bundle. All work local; nothing pushed.

## Questions

1. Is round 7's demonstration of that residual actually possible — or
   did its flat −7200 s shift build a chain Bitcoin would reject?
2. What is the worst a sustained low-stamp run can do *inside* the
   consensus rules, and how much of it is needed to false-reject an
   honest bundle?
3. What exactly is the threshold — a count of skewed blocks, or the
   value the median freezes at?

## What was checked (2026-12-11)

### 1. The consensus rules, with sources

A Bitcoin block's timestamp must satisfy two rules (BIP 113, activated
July 2016 at block 419,328; Bitcoin Core's `GetMedianTimePast`):

- **Lower bound:** the timestamp must be *strictly greater* than the
  median of the timestamps of the previous 11 blocks. A block that
  violates this is invalid and is rejected by every node.
- **Upper bound:** the timestamp must be no more than 2 hours ahead of
  network-adjusted time.

The lower bound is the one that matters here, and it is weaker than the
spec's earlier wording implied: there is **no lower bound against real
time** other than the previous median, and the 2-hour rule bounds stamps
in the *future*, not the past. A miner may stamp a block behind real
time, and a sustained run of miners stamping at the legal minimum can
hold the median behind real time for as long as it keeps stamping. The
spec (§8.3, EN + PT-BR) previously said the skew "is bounded by the
consensus rules (each block time must exceed the previous
median-time-past and stay within network time + 2 hours)" — that is
wrong as a bound on the skew, and this round corrects it. The rule that
looks like a bound is exactly the mechanism of the freeze: each new
stamp need only exceed the previous median, so the median can be held
nearly still.

Sources: BIP 113 (bitcoin.org/bip/113/); Spark Money, "Median Time
Past" glossary and "Bitcoin Consensus Rules Reference"
(spark.money/glossary/median-time-past); bitcoin-research.jp,
"Bitcoin Block Timestamps Explained: MTP and the Two Rules".

### 2. Round 7's demonstration used a chain Bitcoin would reject

The round-7 test restamped 11 blocks by a flat −7200 s. Checked now
against the BIP 113 rule (`block_time_valid` / `chain_time_valid`,
new in this round): the first 6 of the 11 restamped blocks violate it —
each new stamp must exceed the median of the previous 11, and a flat
shift drops the early blocks below the median the honest blocks still
set. Only once 6 blocks are shifted does the median itself drop enough
for the later shifts to become legal. The rejection behaviour the test
demonstrated is real, but the chain it demonstrated it on could never
exist. The test is kept (its assertion still holds) with a note pointing
at the correction, and the honest version is now tested separately.

### 3. The honest attack: minimum-legal stamping freezes the median

New PoC helper `skew_chain_minimum_legal(chain, from_height,
through_height)` restamps each block, in order, at the lowest stamp
consensus accepts — the median of the previous 11 blocks' timestamps,
plus one second. Measured on the simulated chain (40 blocks, 600 s
spacing; skew from 900_021 to 900_032):

- The chain stays consensus-valid throughout (`chain_time_valid` true).
- MTP at 900_032 advances **7 s** over the 12 skewed blocks, while
  7200 s of real time pass — the median advances ~1 s per block once
  the run is established.
- MTP ends **7193 s behind** the honest median at the same height, and
  10,193 s behind the honest block time at that height.

The mechanism is visible in the numbers: each new stamp is the previous
median plus one second, so once the skewed stamps dominate the 11-block
window the median can only creep upward by a second per block. There is
no consensus bound that stops this — it stops only when miners stop
stamping low.

### 4. The false-rejection threshold is sharp, and it is about the frozen value

On the honest reference issuance (freshness at 900_020, anchor gap 6 at
900_026, claim `S` = the freshness block's time), varying the skew start:

| skew starts at | skewed blocks in the A-window (900_022..900_032) | `A − S` | verifies? |
|---|---|---|---|
| 900_025 (`h_A − 1`) | 8 | −594 s | **no — false rejection** |
| 900_026 (`h_A`) | 7 | +6 s | yes — by 6 seconds |
| 900_027 | 6 | +606 s | yes |
| 900_028 | 5 | +1205 s | yes |

Two findings. First, the boundary is not a count of skewed blocks:
with 7 of the 11 A-window blocks skewed the bundle still verifies,
because the frozen stamp is the median the honest chain had just set,
which sits just above `S`. Second, what decides it is the frozen
*value*: the frozen stamp is roughly the median of the 11 blocks
before the skew starts — about the time of the block 6 heights before
the skew start — so the skew must start at least one block before the
anchor for the frozen median to land below `S`. A single miner cannot
do this, and a minority of honest stamps keeps the median above `S`,
but a sustained majority stamping at the minimum can hold the median
behind real time indefinitely. In the measured attack the anchor block
itself is stamped at the frozen median, below `S`, so the basic
timestamp (`S ≤ A_raw`) fails together with the issuance form — the
§8.5 bullet previously suggested the bundle "may still verify as a
basic timestamp", which is not true for this attack.

### 5. Both frozen real header windows pass the BIP 113 check

New test: every block with 11 predecessors in both frozen real windows
(mainnet 979535..979574 and Signet 334609..334648) satisfies the rule —
including the two mainnet blocks stamped earlier than their predecessor
(979559 by 71 s, 979567 by 316 s). The real chains are consensus-valid
on their timestamps, as expected; the check is now part of the suite so
any future vector file is validated the same way.

### 6. Live Signet anchor: blocker unchanged

Re-checked read-only 2026-12-11: the local Signet node is still at
block 0, headers 0 (`bitcoin-cli -signet getblockchaininfo`). The
round-9 diagnosis stands (P2P blocked at the egress proxy; wallets at
0 sBTC; faucet needs a browser). This is the SATD loop's node and
config — not touched here, only recorded. The live anchor remains the
open lab step; nothing in this round depended on the node.

## Files changed

- `proof-of-concept/merkle_demo.py` — NEW: `previous_median_time_past`
  (BIP 113 bound: median of the 11 blocks *before* a height — distinct
  from `median_time_past`, the median of the 11 blocks *ending* at it),
  `block_time_valid`, `chain_time_valid`, `skew_chain_minimum_legal`
  (sequential restamping at the previous median + 1 s).
- `proof-of-concept/test_merkle_demo.py` — NEW round-10 section, 6
  tests: honest simulated chain passes BIP 113; both real header
  windows pass BIP 113; flat −7200 s shift is consensus-invalid (first
  6 restamped blocks); minimum-legal stamps freeze the median (7 s
  over 12 blocks, 7193 s behind honest); consensus-valid sustained
  skew false-rejects an honest bundle; threshold pinned (skew from the
  anchor verifies by 6 s). The round-7 test is annotated with the
  correction. Test count 61 → 67.
- `proof-of-concept/README.md` — §8 bullet: round-10 findings; test
  count 61 → 67.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §8.3: the
  "bounded by the consensus rules" sentence corrected (no consensus
  bound on how far behind real time the median can be held; the
  2-hour rule bounds future stamps only) with the measured freeze
  numbers; §8.5: sustained-skew bullet rewritten with the measured
  residual — minimum-legal freeze, the sharp threshold, the frozen
  value deciding it, and the basic timestamp failing together with
  the issuance form; implementation paragraph: round-10 functions and
  67 tests.
- This log: `docs/research/2026-12-11-round-10-minimum-legal-skew.md`

## Status

Local only, tests **67/67 passing** with the stdlib runner, demo runs
clean. **Bottleneck status (PLANO GARGALOS §7): the §8 residual is now
measured rather than asserted — the worst case inside the consensus
rules is quantified, its threshold is pinned, and an earlier
demonstration that used an impossible chain is corrected.** The batch
is upload-ready (list above; no push without the user's approval). No
decision from the user is needed for this round: the correction follows
the measured data, and the new helpers are additive.

## What this round does NOT change (thesis intact, claim strengthened)

- The core answer is unchanged: nothing in the artifacts alone
  guarantees a legacy email was not fabricated. What changed is the
  precision of one limit: the sustained-skew residual is now a measured
  quantity with a stated threshold, not a vague "many consecutive
  blocks" — and one of its earlier demonstrations is corrected as
  having used a chain Bitcoin would reject.
- The correction cuts both ways and is reported as such: the attack is
  *harder* than round 7's flat shift suggested (an arbitrary −2 h
  shift is invalid; the attacker must stamp at the legal minimum and
  start before the anchor), and *less bounded* than the spec's earlier
  wording suggested (no consensus rule limits how far behind real time
  a sustained majority can hold the median).
- §8 still does not help if the issuer does not use the issuance form,
  and it still does not stop an issuer who follows the protocol and
  lies in the content itself. Both limits remain stated in §8.5.

## Still open (not this round)

- **Live Signet issuance.** Full §8 flow on Signet: real OP_RETURN
  anchor, real confirmation wait for `K_A`, verification from real
  headers. Blocked on the environment, not the code: the local node
  cannot sync (P2P blocked at the egress proxy — SATD loop's finding,
  `satoshi-dollar/prototype/WP1_ENVIRONMENT.md` §5) and the wallets
  hold no test coins (faucet needs a browser: Turnstile failed 5×;
  Mutinynet needs GitHub sign-in). Re-checked 2026-12-11: node still
  at block 0.
- Pre-existing open items from rounds 5–9 (C3 salt/privacy, C2/M5
  opt-in paradox and Tier 0, C5 receipt vs transmission, M8
  canonicalization test vectors and a second implementation, M9 bundle
  as single point of failure, M10 full eIDAS comparison, the three
  Spanish decisions needing an official-record check, the 11/11/2026
  STJ thesis needing the published acórdão).
- New from this round: the upper-bound half of the timestamp rule (no
  more than 2 hours ahead of network-adjusted time) is not checkable
  from headers alone and is not covered by `chain_time_valid`; a
  verifier that also wanted to flag future-stamped blocks would need
  a network-time reference. The freeze measurement is on the simulated
  chain (regular 600 s spacing); the same `skew_chain_minimum_legal`
  experiment has not been run against the frozen real header windows.

## Sources

- BIP 113 — Median time-past as endpoint for lock-time calculations:
  https://bitcoin.org/bip/113/ — `GetMedianTimePast` definition
  (median of the last 11 blocks), activation July 2016, block 419,328.
- Spark Money, "Median Time Past" glossary:
  https://www.spark.money/glossary/median-time-past — the two timestamp
  rules: strictly greater than the MTP of the previous 11 blocks;
  no more than 2 hours ahead of network-adjusted time.
- Spark Money, "Bitcoin Consensus Rules Reference":
  https://www.spark.money/tools/bitcoin-consensus-rules-reference —
  timestamp lower bound (greater than median of last 11) and upper
  bound (≤ current time + 7,200 s) as protocol rules, current as of
  Bitcoin Core 31.0.
- bitcoin-research.jp, "Bitcoin Block Timestamps Explained: MTP and the
  Two Rules": https://bitcoin-research.jp/en/bitcoin-block-timestamps-mtp-rules/
- Local node state, checked read-only 2026-12-11 via
  `bitcoin-cli -signet getblockchaininfo`: blocks 0, headers 0.
- `proof-of-concept/test-vectors/real-headers-2026-12-10.json` and
  `test-vectors/signet-headers-2026-12-11.json` — frozen real headers,
  BIP 113-checked offline by the new tests.

## Resumo em português

Esta rodada mediu o residual da distorção baixa sustentada do §8 —
o caso em que uma sequência de blocos carimbados com horário baixo
empurra o `A` com atraso de confirmações para baixo da alegação
honesta `S` — dentro das regras de consenso, em vez de apenas
afirmá-lo. Dois achados: (1) **a demonstração da rodada 7 usava uma
cadeia que o Bitcoin rejeitaria** — o deslocamento plano de −7200 s
viola o BIP 113 nos 6 primeiros blocos recarimbados, porque cada
carimbo precisa exceder a mediana dos 11 blocos anteriores. (2) **o
ataque honesto congela a mediana**: carimbando cada bloco no mínimo
legal (mediana anterior + 1 s), a mediana avança só 7 s em 12 blocos
enquanto passam 7200 s de tempo real, terminando 7193 s atrás da
mediana honesta — e a cadeia continua válida. O limiar de rejeição
falsa é nítido e depende do *valor* congelado, não só da contagem:
uma distorção começando um bloco antes da âncora rejeita falsamente
um pacote honesto, enquanto uma começando no próprio bloco da âncora
continua verificando, por 6 segundos. A spec foi corrigida nos dois
sentidos: o ataque é mais difícil do que o deslocamento plano sugeria
e menos limitado do que a redação anterior dizia — nenhuma regra de
consenso impede uma maioria sustentada de manter a mediana atrás do
tempo real. Bônus: ambas as janelas reais congeladas de cabeçalhos
(mainnet e Signet) passam na checagem do BIP 113, e a âncora ao vivo
na Signet continua bloqueada pelo ambiente (nó local ainda no bloco
0, verificado hoje). **67/67 testes passando.** A tese central não
muda: nada nos artefatos sozinhos garante que um e-mail antigo não
foi fabricado.
