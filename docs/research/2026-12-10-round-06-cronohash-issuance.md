# Research Round 6 — 2026-12-10 — CronoHash Issuance Form (§8) Implemented in the PoC

**Scope note (PLANO GARGALOS, 2026-12-09):** this loop now works only on the
bottleneck — implementing §8 of CronoHash (bilateral issuance form, freshness
commitment, verifiable issuance window) in the proof-of-concept. Rotation
research on new angles is paused. This round is the implementation round:
the PoC goes from the basic form only (22 tests) to basic + issuance form
(34 tests). All work local; nothing pushed.

## Questions

1. How is the freshness time `F` actually defined on Bitcoin — raw block
   timestamp, or something more manipulation-resistant?
2. What does a verifier need to check `B_F` — a full node, or only headers?
3. Does the §8 window really come out at "minutes to about an hour", as
   the spec said, once `F` is defined honestly?
4. Does the implemented §8 kill the attack it exists for — a fabrication
   "from 2010", hashed and anchored in 2026?

## What was verified (checked 2026-12-10)

### 1. F must be median-time-past, and that changes the window

- **Median time past (MTP)** is the median of the previous 11 blocks'
  timestamps — Bitcoin's consensus clock (BIP 113, active since July 2016,
  block 419,328). A block's timestamp must be strictly greater than the MTP
  of the previous 11 blocks and less than network-adjusted time + 2 hours
  (`MAX_FUTURE_BLOCK_TIME` = 7,200 s). A miner would need to control 6 of
  the last 11 blocks (over 50% of recent hashrate) to move MTP
  meaningfully; a single block timestamp is miner-chosen within its window.
  MTP lags real time by roughly an hour on average (half the 11-block
  window) and never moves backward (nuri.com, spark.money,
  learnbitcoin.com, elementarybitcoin.org).
- The spec's §8.2 already said to use median-time-past for `F`, but §8.3
  said the reference window was "minutes to about an hour" — a sentence
  that only holds if `F` is the raw timestamp of `h_F`. With `F` = MTP,
  the window is **about one to two hours** in the reference configuration
  (`G_max` = 6, 10-minute blocks): ~1 h of MTP lag plus 0–1 h of anchor
  gap. The spec contradicted its own §8.2. **Corrected in both languages**
  (§2 and §8.3, EN + PT-BR), with the reasoning stated in the text so the
  next reader sees why the number changed. This is the same direction as
  round 5's correction ("hours, not tens of minutes") — the thesis gets
  more honest, not weaker.

### 2. A verifier needs only headers to check B_F (SPV)

- Simplified Payment Verification (Bitcoin whitepaper §8): a verifier keeps
  a copy of the block headers of the longest proof-of-work chain and the
  Merkle branch linking a transaction to a block — no full node needed.
  The same holds for freshness: `B_F` is checked by matching it against
  the header at height `h_F` in the header chain. The PoC simulates that
  header chain (a list of headers with chained hashes); a production
  verifier reads real headers from its own node or an SPV header chain.
  The simulation models the *structure* (chained, unpredictable-looking
  hashes), not proof-of-work — real unpredictability of `B_F` comes from
  mining, and the code says so.
- The verifier reports whether the freshness check against headers actually
  ran (`freshness_checked_against_chain`): without headers it says so
  instead of pretending to have checked.

### 3. The three attacks, demonstrated in the demo and in tests

- **The 2010 claim.** A fabrication "from 2010", hashed and anchored in
  2026: the basic form calls it *consistent* (`S <= A`); the issuance form
  rejects it — the claimed send time precedes `F` by 16 years. This is the
  test that matters most: `test_2010_claim_fails_issuance_but_passes_basic_timestamp`.
  The demo prints both verdicts side by side.
- **Late anchor.** An anchor 7 blocks after freshness, past `G_max` = 6,
  is rejected *as an issuance* — while still verifying as a basic timestamp
  (`S <= A` is true). The distinction is the point: §8 adds a rule on top
  of the basic form, it does not replace it.
- **Forged freshness.** An invented `B_F`, or the real hash of `h_F`
  claimed at `h_F + 1`, is rejected by the header check. And because the
  signature is over `H` and `H` commits to `B_F`, replaying a bundle with
  a different freshness block breaks the signature-bound leaf
  (`test_signature_commits_to_freshness`).

## Files changed

- `proof-of-concept/merkle_demo.py` — new §7: `simulated_chain`,
  `header_at`, `median_time_past`, `freshness_record`,
  `verify_issuance_window`, `verify_issued_message`; `message_hash`
  takes an optional `freshness_block_hash` (formula unchanged without it);
  demo gains the §8 flow with the three attacks. `G_MAX_REFERENCE = 6`.
- `proof-of-concept/test_merkle_demo.py` — 12 new tests (34 total, all
  passing; stdlib runner, `pytest` is not installed in this environment).
- `proof-of-concept/README.md` — §8 added to "What it proves"; the
  exact-minute bullet now states the ~1–2 h issuance window.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §7 status:
  the PoC now implements §8; §2 and §8.3 window corrected from
  "minutes to about an hour" to "about one to two hours" with the reason.
- This log: `docs/research/2026-12-10-round-06-cronohash-issuance.md`

## Status

Local only, tests 34/34 passing, demo runs clean. **Bottleneck status
(PLANO GARGALOS §7): the PoC now emits and verifies in the §8 format —
the "destravado quando" condition is met for the implementation step.**
The batch is upload-ready (list above, no push without the user's approval).

## What this round does NOT change (thesis intact, claim strengthened)

- The core answer is unchanged: nothing in the artifacts alone guarantees
  a legacy email was not fabricated — and now the lower bound has its real
  width stated in the open. A verifier that reports "issued at 10:04" from
  a CronoHash is lying; a verifier that reports "issued inside [09:00,
  11:00]" is telling the truth.
- §8 still does not help if the issuer does not use the issuance form, and
  it still does not stop an issuer who follows the protocol and lies in the
  content itself. Both limits remain stated in §8.5.
- No claim in this round depends on a fee level or on the simulated chain
  being real: the chain is explicitly a stand-in for headers.

## Still open (not this round)

- **Low-stamp false rejection (new corner, found while implementing).**
  `A` is the anchor block's raw timestamp. A miner may stamp a block up
  to ~1 h behind real time (it must only exceed MTP), so an honest bundle
  whose anchor block was stamped low could fail `S <= A`. The remedy is
  probably a confirmation-delayed `A` (e.g. MTP at `h_A + k`), which
  widens the window by ~1 h — a trade-off to decide, not a bug to hide.
  The PoC keeps `A` = anchor block time (the pre-existing convention) and
  documents the corner here.
- **Real-chain test vectors.** The simulated chain must be replaced by
  real headers before any claim about §8 leaves the lab — the natural next
  step is reproducing the §8 vectors on Signet (PLANO GARGALOS mentions
  Signet for the sibling project; same approach applies here).
- Pre-existing open items from round 5 (C3 salt/privacy, C2/M5 opt-in
  paradox and Tier 0, C5 receipt vs transmission, M8 canonicalization test
  vectors and a second implementation, M9 bundle as single point of
  failure, M10 full eIDAS comparison, the three Spanish decisions needing
  an official-record check, the 11/11/2026 STJ thesis needing the
  published acórdão).

## Sources

- Median time past: nuri.com/glossary/median-time-past (MTP = median of
  previous 11 block timestamps; 6 of 11 blocks needed to move it; BIP 113,
  activated July 2016 at block 419,328); spark.money/glossary/median-time-past
  (same; MTP always moves forward); learnbitcoin.com/glossary/mtp-median-time-past
  (average MTP lag from real time ~60 minutes; timestamp may run behind
  real time by as much as the median of the previous eleven allows);
  elementarybitcoin.org/chapters/13-blocks.html (MTP definition; valid
  block timestamp strictly greater than MTP, less than network time + 2 h).
- SPV / header-only verification: elementarybitcoin.org/chapters/17-spv-theory.html
  (Bitcoin whitepaper §8 quoted in full; SPV client keeps block headers of
  the longest PoW chain + Merkle branch; reliable as long as honest nodes
  control the network); nervos.org/knowledge-base/what_is_spv (headers are
  80 bytes; Merkle proof against the header's root).

## Resumo em português

Esta rodada implementou o §8 do CronoHash na prova de conceito — o gargalo
do plano de 09/12. O PoC agora emite e verifica no formato de emissão: o
hash do bloco de frescor `B_F` entra no hash da mensagem, a âncora precisa
vir dentro de `G_max` = 6 blocos, e a verificação relata a janela `[F, A]`,
com `F` sendo o median-time-past do bloco de frescor. Dois achados de
pesquisa: (1) o MTP é a mediana dos carimbos dos 11 blocos anteriores (BIP
113) e fica cerca de 1 h atrás do tempo real — por isso a janela honesta do
§8 é de **cerca de uma a duas horas**, não "minutos a cerca de uma hora"
como dizia a spec, que se contradizia; o texto foi corrigido em inglês e
português. (2) Para checar `B_F` o verificador só precisa dos cabeçalhos
de bloco (SPV), não de um nó completo. O demo mostra os três ataques
rejeitados: alegação "de 2010" (a forma básica a chama de consistente, a
forma de emissão rejeita), âncora 7 blocos depois de `B_F` (além de
`G_max`) e frescor forjado. Testes: 34/34 passando. Fica aberto um canto
novo: se o minerador do bloco-âncora carimbar o bloco com horário baixo,
uma emissão honesta pode falhar em `S ≤ A` — a correção provável é usar
um `A` com atraso de confirmações, ao custo de alargar a janela.
