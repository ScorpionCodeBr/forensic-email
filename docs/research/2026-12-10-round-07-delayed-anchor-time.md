# Research Round 7 — 2026-12-10 — Confirmation-Delayed Anchor Time `A` (§8.3)

**Scope note (PLANO GARGALOS, 2026-12-09):** this loop works only on the
bottleneck — implementing §8 of CronoHash (bilateral issuance form,
freshness commitment, verifiable issuance window) in the proof-of-concept.
Round 6 implemented §8 with `A` = the anchor block's raw timestamp and
left one open corner: a low-stamped anchor block can false-reject an
honest bundle. This round closes that corner. All work local; nothing
pushed.

## Question

Round 6 left this open: `A` is the anchor block's raw timestamp. A miner
may stamp a block up to ~1 h behind real time (it must only exceed the
median-time-past of the previous 11 blocks), so an honest bundle whose
anchor block was stamped low fails `S ≤ A`. The remedy sketched was a
confirmation-delayed `A` (e.g. MTP at `h_A + k`). Does that remedy
actually work — and what does it cost in window width?

## What was verified (checked 2026-12-10)

### 1. OpenTimestamps uses the raw header time — and that is the wrong convention for a two-sided window

- An upgraded OpenTimestamps proof reports the anchor block header's
  raw timestamp as the attested time (python-opentimestamps checks the
  computed value against the header's Merkle root and reports the
  header's time; papex.org, checked 9 Oct 2026). For a one-sided
  "existed no later than" proof that convention is fine: a low stamp
  only makes the bound tighter (more conservative for the prover's
  opponent, looser for nobody who matters). For a two-sided issuance
  window it is the wrong convention: a low stamp can only hurt the
  honest issuer, by pushing `A` below an honest `S`. CronoHash §8
  therefore departs from OTS deliberately, and the spec now says so.
- Bitcoin Core exposes median-time-past directly as `mediantime` in
  `getblockheader` (nakedpnl.com/glossary/bitcoin-timestamp, example
  block 829,431: `"time": 1714867694, "mediantime": 1714865712`), so a
  production verifier reads `A` from headers without computing it.
- Consensus bounds, confirmed again from three sources: a block
  timestamp must be strictly greater than the median of the previous
  11 blocks (BIP 113) and less than network-adjusted time + 2 h
  (`MAX_FUTURE_BLOCK_TIME` = 7,200 s); "once a block is buried under
  several confirmations, its timestamp is effectively fixed"
  (nakedpnl.com). The 6-confirmation convention is the same one the
  basic form already uses, so `K_A` = 6 needs no new magic number.

### 2. The delay costs no window width in the reference configuration

`A` is now MTP at `h_A + K_A`, reference `K_A` = 6. With regular
10-minute blocks, MTP(`h_A` + 6) is exactly the anchor block's own
time — the median of the 11 blocks `h_A − 5 … h_A + 5` is the middle
one. The confirmation delay compensates the MTP lag exactly at
`K_A` = 6, so the reference window stays about one to two hours
(the demo still prints ~120 minutes; the honest-bundle test still
asserts `a − f == 7200`). The fix costs only one thing: the verifier
needs headers through `h_A + K_A` — it must wait for 6 confirmations
past the anchor. Verification normally happens later anyway.

### 3. One low stamp moves the delayed A by at most one block interval

MTP at `h_A + 6` is the median of 11 block times around `h_A`. A
single low-stamped block is one outlier among 11; the median shifts
by at most one position in the sorted order — one block interval
(600 s) in the regular case, verified in test
(`test_delayed_anchor_time_resists_single_low_stamp`: a 3,600 s low
stamp moves the delayed `A` by 600 s, while the raw anchor time drops
by the full 3,600 s). The demo's new attack 4 shows the contrast
end-to-end: an honest claim 30 min after freshness, anchor stamped
1 h low — the raw rule refutes it, the issuance form with delayed `A`
verifies it.

### 4. What the delay does not fix — stated, not hidden

A sustained, network-wide low-stamp skew still rejects an honest
bundle: if the median of the 11 block times around `h_A` runs behind
`S`, the delayed `A` falls below `S`. That needs many consecutive
blocks stamped low, not one miner's stamp, and it is bounded by the
consensus rules. The PoC demonstrates it
(`test_sustained_low_stamp_skew_still_rejects`: 11 blocks stamped
2 h low → issuance rejected). Two further honest statements added to
§8.5: the verifier must wait for `K_A` confirmations past the anchor
(if the headers are not yet available, verification fails with that
reason stated); and the basic form (`S ≤ A_raw`) still carries the
single low-stamp corner — the issuance form is the recommended form
for dated claims precisely because it closes it.

## Files changed

- `proof-of-concept/merkle_demo.py` — new `K_A_REFERENCE = 6`;
  `anchor_time(chain, height, confirmations)` = MTP at `h_A + K_A`;
  `restamp_block(chain, height, new_time)` simulation aid (re-chains
  hashes after a restamp; real chains cannot be restamped);
  `verify_issuance_window` uses the delayed `A` when headers are
  supplied, fails with a stated reason when headers do not reach
  `h_A + K_A`, and falls back to the raw anchor time with
  `anchor_time_delayed=False` when no headers are supplied;
  `verify_issued_message` passes the flag through; demo gains attack
  4 (low-stamped anchor block) and prints `A` as MTP at `h_A + K_A`.
- `proof-of-concept/test_merkle_demo.py` — 7 new tests (41 total, all
  passing; stdlib runner, `pytest` is not installed in this
  environment): delayed-`A` definition, single low-stamp resistance,
  restamp chain consistency, full issuance verifying with a
  low-stamped anchor while the raw rule false-rejects, headers-past-
  anchor requirement, no-chain fallback, sustained-skew rejection.
- `proof-of-concept/README.md` — §8 bullet: delayed `A`, low-stamp case.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §2 bullet,
  §7 status (41 tests), §8.3 (delayed `A`, `K_A`, window unchanged,
  OTS departure, header requirement, no-headers fallback), §8.5
  (sustained-skew residual, basic-form corner).
- This log: `docs/research/2026-12-10-round-07-delayed-anchor-time.md`

## Status

Local only, tests 41/41 passing, demo runs clean. **Bottleneck status
(PLANO GARGALOS §7): the §8 implementation step from round 6 is now
complete including its known corner — the PoC emits and verifies the
full bilateral form with a manipulation-resistant `A`.** The batch is
upload-ready (list above, plus the still-uncommitted round 6 changes;
no push without the user's approval). No decision from the user is
needed for this round: the design decision (confirmation-delayed `A`)
was the remedy sketched in round 6's log, and its cost turned out to
be zero window width, which the round-6 log had left open.

## What this round does NOT change (thesis intact, claim strengthened)

- The core answer is unchanged: nothing in the artifacts alone
  guarantees a legacy email was not fabricated — and the issuance
  window is now honest in both directions: `F` resists a miner
  stamping high, `A` resists a miner stamping low.
- §8 still does not help if the issuer does not use the issuance form,
  and it still does not stop an issuer who follows the protocol and
  lies in the content itself. Both limits remain stated in §8.5.
- No claim in this round depends on the simulated chain being real:
  the chain is explicitly a stand-in for headers.

## Still open (not this round)

- **Real-chain test vectors.** The simulated chain must be replaced by
  real headers before any claim about §8 leaves the lab — the natural
  next step is reproducing the §8 vectors on Signet (PLANO GARGALOS
  mentions Signet for the sibling project; same approach applies here).
  On Signet the low-stamp case can be tested against real miner
  behaviour instead of a restamped simulation.
- Pre-existing open items from rounds 5–6 (C3 salt/privacy, C2/M5
  opt-in paradox and Tier 0, C5 receipt vs transmission, M8
  canonicalization test vectors and a second implementation, M9 bundle
  as single point of failure, M10 full eIDAS comparison, the three
  Spanish decisions needing an official-record check, the 11/11/2026
  STJ thesis needing the published acórdão).

## Sources

- OpenTimestamps reports the raw header time: papex.org/blog/what-a-bitcoin-timestamp-proves
  ("the header's time is the time it reports", python-opentimestamps
  source; a timestamp proves data "existed prior to some point in
  time", one-sided); nakedpnl.com/glossary/bitcoin-timestamp (block
  timestamp = miner-supplied time in the header; consensus rejects
  timestamps earlier than the median of the previous 11 blocks or
  more than ~2 h in the future; "once a block is buried under several
  confirmations, its timestamp is effectively fixed"; `getblockheader`
  example with `"mediantime"` field).
- Median-time-past / timestamp validation rules: spark.money/glossary/bitcoin-timestamp-server
  (MTP rule, BIP 113, July 2016, block 419,328; `MAX_FUTURE_BLOCK_TIME`
  = 7,200 s; "timestamps do not need to be perfectly accurate for the
  system to work"); giovannifilardo.com/posts/proving-existence-and-authorship-on-decentralized-ledgers/
  (block header timestamps "strictly bounded by consensus rules";
  upgraded OTS proof "requires only the 80-byte Bitcoin block headers
  to verify").
- mesa.black/en/a-date-nobody-has-to-believe/ (OTS proof shape:
  "this digest existed **no later than** when that block was mined";
  header trust: own node, or two independent explorers that must agree).

## Resumo em português

Esta rodada fechou o canto aberto da rodada 6: o `A` da janela de
emissão do CronoHash (§8) agora é o median-time-past em `h_A + K_A`
(`K_A` = 6 confirmações), não o carimbo bruto do bloco da âncora. Um
minerador pode carimbar um bloco até ~1 h atrás do tempo real, e sob a
regra antiga um pacote honesto com a âncora carimbada baixa falharia
em `S ≤ A` — uma rejeição falsa causada pelo carimbo de um minerador.
Como `A` agora é a mediana dos horários de 11 blocos ao redor de `h_A`,
um único carimbo baixo o move no máximo um intervalo de bloco, e com
blocos regulares de 10 minutos `A` é exatamente o horário do próprio
bloco da âncora: a janela de referência continua de cerca de uma a duas
horas (o demo ainda imprime ~120 minutos). O custo é só um: o
verificador precisa de cabeçalhos até `h_A + 6`. Verificado com fontes:
o OpenTimestamps relata o horário bruto do cabeçalho — a convenção
certa para a prova unilateral de "existia até", a errada para uma
janela bilateral — e o Bitcoin Core expõe o MTP direto como
`mediantime` no `getblockheader`. O PoC ganhou o ataque 4 no demo
(âncora carimbada 1 h baixa: a regra bruta refuta, a forma de emissão
verifica) e 7 testes novos; 41/41 passando. Fica declarado o resíduo
honesto: uma distorção baixa sustentada em 11 blocos consecutivos ainda
rejeitaria um pacote honesto — precisa de muitos mineradores, não de
um só. A forma básica (`S ≤ A` bruto) continua com o canto; a forma de
emissão é a recomendada para alegações datadas justamente por fechá-lo.
