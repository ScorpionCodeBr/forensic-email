# Research Round 5 — 2026-12-09 — Timechain Anchoring Costs, Fee Policy, and Alternatives (M6 + M2 + M1 + m8)

**Questions:**
1. What does anchoring actually cost today, and is the repo's US$ 0.50–2.00/anchor (US$ 70–300/day) still true?
2. What happens to the anchor — and to the send-time window — when the Bitcoin fee market spikes? Does the design have an answer?
3. Is OpenTimestamps still alive and maintained, and what trust does its calendar layer actually require?
4. What are the real alternatives to a Bitcoin anchor (RFC 3161 TSAs, transparency logs, other chains), and can any of them replace the public chain — or only supplement it?
5. Can a second anchor chain be named (adversarial review m8), and by what standard?

**Note on scope:** this is rotation angle (5) — OpenTimestamps / timechain anchoring costs and alternatives. It closes four adversarial-review items at once: M6 (cost inconsistency), M2 (anchorer accountability), M1 (the window is hours, not "tens of minutes"), and m8 (no second chain named). It also touches the review's attack 8 (fee-spike / anchor delay), which previously had no design answer at all.

## What was verified (checked 2026-12-09)

### 1. Fees today are far lower than the repo's numbers — the old figures were stale

- Live fee estimators on 2026-12-09 report **~1–4 sat/vB** for next-block inclusion (newhedge.io: fastest 4.19 sat/vB, hour 2.12 sat/vB; cryptokeyhole.com node estimates: 2 blocks 4 sat/vB, 6 blocks 2.12 sat/vB, 144 blocks 0.12 sat/vB; BTC ≈ US$ 47,000–50,000). A 140 vB native-SegWit transaction costs **~US$ 0.07–0.30**.
- 2026's average fee per transaction is **US$ 0.37**, the lowest yearly average since 2016 (simplemining.io, 9 Dec 2026); the 30-day average was US$ 0.44.
- The repo's US$ 0.50–2.00 per anchor was written for an earlier fee regime. At today's rates, 144 anchors/day costs **~US$ 10–45/day** (US$ 4,000–16,000/year), not US$ 70–300/day. The old numbers overstated the typical cost by roughly 3–7× — in the direction that made the design look *more* expensive than it is. Corrected in IMPLEMENTATION.md §4 and WHITEPAPER.md §6, with the measurement dated (Dec 2026) so the next reader knows when it goes stale.

### 2. Fee spikes are real, extreme, and unanswered by the design — until now

- Spike history (spark.money fee-rate history; geonicolaidis substack): May 2023 BRC-20 mania — average fee **~US$ 31** (654 sat/vB), mempool 465,000+ unconfirmed, ~10 days; December 2023 Ordinals peak — **~US$ 38.43** (385 sat/byte); **20 April 2024 Runes launch / halving — average fee US$ 127.97, median 1,805 sat/vB**, daily fee revenue US$ 80M; March 2025 panic sell-off — **~US$ 83**, collapsing to US$ 3.27 within 30 hours. Late 2024–2026: the floor collapsed (US$ 0.25–2.40 range) as inscription demand faded.
- At 1,805 sat/vB, one 140 vB anchor costs ≈ **US$ 126**; a day of 10-minute anchoring ≈ **US$ 18,000**. The repo previously had *no fee policy anywhere*: no maximum fee, no deferral rule, no statement of what happens to `T` when the market spikes. That is a design gap, not a documentation gap — and it is exactly adversarial-review attack 8 (fee-spike / anchor delay), which noted the window "blows up" in precisely the high-stakes moments when it matters.
- Fix applied: IMPLEMENTATION.md §4.1 makes the fee policy normative — the anchorer MUST publish a maximum fee rate, its RBF policy, and a maximum deferral; `T` MUST NOT exceed 60 minutes for Tier 3; submission receipts and public anchor records (now carrying `submitted_at`, `fee_paid_sats`, `anchor_period_T`) turn omission and delay from undetectable events into auditable ones. The honest statement of the anchorer's trust is now explicit: trusted for inclusion and liveness, not for authorship or time — and that residual trust is bounded by the published policy.

### 3. OpenTimestamps is alive, maintained, and free — and its calendars are a trust point the repo never named

- OpenTimestamps client **0.8.0 was released 27 October 2026** (Wikipedia, updated 11 days ago; phemex.com). Public calendar servers remain in service: `alice.btc.calendar.opentimestamps.org`, `bob.btc.calendar.opentimestamps.org`, `btc.calendar.opentimestamps.org`, `a.pool.opentimestamps.org`, `b.pool.opentimestamps.org`, `a.pool.eternitywall.com`.
- The service is free to users because calendars aggregate thousands of hashes into one Bitcoin transaction (one transaction per block per calendar at most; 750M+ Internet Archive files timestamped in a single Merkle tree in 2017). Verification without trusting a third party requires running your own Bitcoin node (Wikipedia; phemex.com).
- **The calendar trust the repo never stated:** a pending attestation is a *promise*, not a proof — the calendar attests it received your hash; the proof is complete only when the transaction is mined, typically hours later (a measured case: submitted 05:46 UTC, in block 06:11, complete proof before 07:41 after six confirmations — mesa.black). The design now requires submission to at least two independent calendars and keeping the submission receipts, so one calendar's failure or coercion does not silently drop a batch.
- **A real late-anchor incident:** a public anchoring service's batch index (kairossignal.com, measured 2026-11-25) shows 22 daily batches (10–31 Aug 2026) marked `anchored_late` — the nightly stamp step was broken and the proofs were created on 1 September, **12 days late**. The service is explicit that a late anchor "does not prove the batch existed on its stamp day". This is the concrete case study the thesis needed: anchor delay is not hypothetical, it happens to real operators, and the verifier must report the widened window. It is now the PoC's test case (`test_congestion_delay_widens_window_without_bound`).
- Relay policy is a moving target worth noting: Bitcoin Core v30.0 (October 2025) raised the default `OP_RETURN` relay limit to 100,000 bytes across multiple outputs, and v29.1 (September 2025) cut the minimum relay fee by 90% to 0.1 sat/vB (spark.money). An anchor transaction that is standard today may not be tomorrow; the standard pins the *format* (32-byte root in `OP_RETURN`), not a relay-policy version.

### 4. Alternatives: none replaces the public chain; one supplements it usefully

- **RFC 3161 timestamp authorities** (FreeTSA free; DigiCert, Sectigo, GlobalSign — whose free endpoints have largely disappeared or become unstable, per a November 2026 community review of the free-TSA list; Bernstein pairs a Bitcoin anchor with a qualified eIDAS timestamp from €39/month): a token arrives in seconds, cheaply, with mature tooling (`openssl ts -query` / `-verify`). But the token's authority is the TSA's key — a compromised or coerced TSA can backdate. It is a *second* time witness, not a substitute for the public chain. And where a qualified timestamp is needed for a legal presumption (eIDAS art. 43(2)), it is the *only* witness that carries one — the blockchain anchor never will (adversarial review M3). The repo now says so explicitly: a deployment MAY attach an RFC 3161 token as a supplementary witness; it MUST NOT present it as the anchor. This also answers M10's challenge in part — the honest comparison with qualified ERDS is now a *combination* (public anchor + qualified token), not a competition.
- **Transparency logs** (Sigstore's Rekor): append-only, publicly auditable, fast inclusion — but operated by a known set of parties, a weaker trust model than proof-of-work. Useful as an intermediate layer (ARCHITECTURE.md §5.3) and a place to publish anchor records, not the time witness itself.
- **Other chains.** Litecoin is now the *named candidate* second chain (ARCHITECTURE.md §5.4): same UTXO/proof-of-work model, public since 2011, materially lower fees. It is a candidate, not a supported anchor: the OpenTimestamps reference client supports Litecoin timestamping but **not Litecoin verification** (Wikipedia), so no verifier can check a Litecoin anchor end-to-end today. Ethereum is in the same position (timestamping supported in the OTS format, verification not), and a per-root Ethereum transaction costs more than a batched Bitcoin anchor at typical gas prices. Rule adopted: name first, measure against the five §5.4 criteria second, deploy third.

### 5. The window is hours, not "tens of minutes" (M1, confirmed and now fixed everywhere)

- Bitcoin block timestamps are miner-chosen: a block is valid if its timestamp is greater than the median of the previous 11 blocks and less than network time + 2 hours (Bitcoin Core `MAX_FUTURE_BLOCK_TIME` = 7,200 s). Six confirmations add about an hour. Fair-weather window with T = 10 min: **600 + 3,600 + 7,200 = 11,400 s (3 h 10 min)**.
- "Dezenas de minutos" / "tens of minutes" appeared in WHITEPAPER.md §3.5, README.md, HASH_TIME_BINDING.md and their PT-BR twins. All corrected to "one to three hours" with the congestion clause: under a fee spike the window grows by the deferral and is unbounded unless the fee policy caps it. ARCHITECTURE.md §5.7 now recommends median-time-past as the conservative anchor-time bound rather than the raw block timestamp, and requires the verifier to report congestion delay.

## Files changed

- `IMPLEMENTATION.md` — §4 rewritten with dated Dec 2026 fee measurement, typical-vs-spike table, spike history; new §4.1 (fee policy + anchorer accountability, normative); §7 anchorer bullet clarified (inclusion/liveness vs authorship/time); open question 2 updated (T bound + fee policy)
- `ARCHITECTURE.md` — §5.4: Litecoin named as candidate second chain with the OTS-verification caveat; anchor record extended with `submitted_at`, `fee_paid_sats`, `anchor_period_T`; §5.5: Litecoin referenced; §5.7: T bounded at 60 min for Tier 3, congestion clause, median-time-past recommendation, verifier must report congestion delay
- `WHITEPAPER.md` / `WHITEPAPER.pt-BR.md` — §3.5 window corrected (hours, congestion clause); cost sentence rewritten with dated figures + spike range; multi-chain line names Litecoin; §6 cost table updated
- `MANIFESTO.md` / `MANIFESTO.pt-BR.md` — "a few dollars a day" replaced with the honest range: tens of dollars a day at today's fees, hundredfold spikes in congestion, fee policy as part of the standard
- `README.md` / `README.pt-BR.md`, `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — window corrected to one to three hours with the congestion clause
- `proof-of-concept/merkle_demo.py` — new `anchor_cost_usd()` and `send_time_window_seconds()` helpers + demo output (typical US$ 0.14/anchor, peak US$ 126.35/anchor, US$ 20.16/day vs US$ 18,194.40/day, 3 h 10 min fair-weather window, 12-day deferred window)
- `proof-of-concept/test_merkle_demo.py` — 4 new tests (22 total)
- This log: `docs/research/2026-12-09-round-05-anchoring-costs.md`

## Status

Local only, tests 22/22 passing (stdlib runner; `pytest` is not installed in this environment). Batch pending upload.

## What this round does NOT change (thesis intact, claim strengthened)

- The core answer to the question is unchanged and now sharper: nothing in the artifacts alone guarantees a legacy email was not fabricated — and the anchor's own guarantees now carry their real limits in the open. The anchor proves existence no later than `A` within a window of hours (not minutes), and that window is unbounded under congestion unless the anchorer pays. A verifier that reports "sent at 10:04" from a Bitcoin anchor is lying; a verifier that reports "existed no later than 13:10, window 3 h 10 min" is telling the truth. The design is now honest about which one it produces.
- The pre-anchored fabrication attack (adversarial review C2) is untouched by this round: a planning adversary can still anchor a fabrication's hash in advance. The fee policy does not fix C2; it only stops the anchorer from silently widening the window. C2 remains open (see below).
- No claim in this round depends on a fee level staying low: every cost figure is dated Dec 2026 and paired with its spike scenario.

## Still open (not this round)

- C3 salt and privacy claims ("100% privacy", GDPR analysis in LEGAL.md §4.3 — needs a lawyer, not a paragraph).
- C2 / M5 opt-in paradox and Tier 0 — needs a position on mandate, not more research.
- C5 signed receipt does not prove transmission.
- M8 canonicalization test vectors and a second implementation.
- M9 bundle as single point of failure; M10 honest comparison with eIDAS qualified ERDS (partially addressed here via the RFC 3161 supplementary-witness rule — the full comparison is still owed).
- Manifesto tone (m1 "mathematically infeasible", m2 "no new trusted third party", m6 cost — m6 now fixed).
- The three Spanish provincial decisions still need an official-record check (ECLI/CENDOJ) before being cited in a filing; the 11/11/2026 STJ thesis still needs the published acórdão.
- The fee figures in this round (Dec 2026) will go stale; the next anchoring-costs round should re-measure rather than re-assert.

## Sources

- Fee levels, 2026-12-09: newhedge.io Bitcoin fee estimator (live node estimates: fastest 4.19 sat/vB, hour 2.12 sat/vB); cryptokeyhole.com Bitcoin fee estimator (node estimates at 22:11 UTC, block 979,474; mempool 76,191 txs); simplemining.io Bitcoin transaction fees (2026 average US$ 0.37/tx, lowest since 2016; 30-day average US$ 0.44); dailycryptonews.online (8 Dec 2026: next-block 2 sat/vB, ~US$ 0.13 per 141 vB tx).
- Spike history: spark.money — Bitcoin Fee Rate History (Dec 2017 US$ 54.64; Apr 2021 US$ 62.79; May 2023 ~US$ 31, 654 sat/vB; Dec 2023 US$ 38.43; Apr 2024 US$ 127.97, 1,805 sat/vB median; Mar 2025 US$ 82.53); spark.money — Fee Market by Era (late 2024–2026 US$ 0.25–2.40; 2025 high US$ 2.40 in May); geonicolaidis.substack.com — Issue 12: The Block Space Market (BRC-20 May 2023, Runes Apr 2024 US$ 80M daily fee revenue, Babylon Aug 2024).
- OpenTimestamps: en.wikipedia.org/wiki/OpenTimestamps (client 0.8.0, 27 Oct 2026; calendar servers; Litecoin/Ethereum timestamping supported, verification not supported); phemex.com/academy/who-is-peter-todd-bitcoin (OTS mechanics, 0.8.0 release); mesa.black/en/a-date-nobody-has-to-believe/ (block-timestamp margin, measured proof completion ~2 h, six confirmations); kairossignal.com/blog/2026-08-17-bitcoin-anchored-data-provenance-why-merkle-roots-matter-for-depin (22 batches anchored_late, Aug 2026, proofs created 1 Sep 2026; block 976815).
- Alternatives: blockchainsign.io/blog/blockchain-proof-of-existence-services-compared (prices verified 14 Aug 2026: OTS free, FreeTSA free, Bernstein from €39/month with qualified TSA, OriginStamp commercial, ScoreDetect ~US$ 11.31/month); proofledger.io/blog/blockchain-timestamping-tools-compared-how-each-option (OTS vs RFC 3161 vs Rekor); mpps.io/compare (OTS hours latency, bare hash, free; RFC 3161 seconds, trust the TSA); gist.github.com/Manouchehri/fd754e402d98430243455713efada710 (free RFC 3161 server list, reviewed Nov 2026 — DigiCert/Sectigo/Globalsign free endpoints largely gone or unstable; FreeTSA works).
- Relay policy: spark.money — Bitcoin OP_RETURN Use Cases (Bitcoin Core v30.0, Oct 2025: 100,000-byte OP_RETURN relay allowance); spark.money — Mempool Economics (Core v29.1, Sep 2025: minimum relay fee 0.1 sat/vB).

## Resumo em português

Esta rodada pesquisou quanto custa ancorar de verdade e o que acontece quando as taxas do Bitcoin disparam. Medição de 9 de dezembro de 2026: taxas de ~1–4 sat/vB, cerca de US$ 0,07–0,30 por âncora — 144 âncoras/dia custam US$ 10–45/dia, não os US$ 70–300/dia do texto antigo, que estava defasado. Mas o mercado de taxas já explodiu antes: média de US$ 31 em maio de 2023, US$ 38 em dezembro de 2023, recorde de US$ 128 em 20 de abril de 2024 (1.805 sat/vB) e US$ 83 em março de 2025 — nesse pico, uma âncora custaria ~US$ 126 e um dia de ancoragem ~US$ 18.000. O projeto não tinha nenhuma política de taxas: agora tem (IMPLEMENTATION.md §4.1) — taxa máxima publicada, regra de adiamento com limite, recibo de submissão e registros públicos de âncora, para que omissão e atraso virem falhas auditáveis, não silenciosas. O OpenTimestamps está vivo (cliente 0.8.0, outubro de 2026) e gratuito, mas o atestado pendente do calendário é uma promessa, não uma prova — e há um caso real de atraso: 22 lotes de agosto de 2026 foram ancorados 12 dias depois por falha no passo de carimbo. A janela de tempo também foi corrigida em todos os arquivos: não "dezenas de minutos", e sim **uma a três horas** em tempo bom (carimbo de bloco escolhido pelo minerador + seis confirmações), e sem limite sob congestionamento se o ancorador adiar em vez de pagar. O Litecoin foi nomeado como candidato a segunda cadeia — com a ressalva honesta de que o cliente de referência ainda não verifica âncoras em Litecoin. RFC 3161 virou testemunha suplementar (nunca a âncora), e é a única testemunha que carrega presunção legal qualificada no eIDAS. Testes: 22/22 passando.
