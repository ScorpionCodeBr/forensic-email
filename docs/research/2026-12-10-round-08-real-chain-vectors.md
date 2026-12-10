# Research Round 8 — 2026-12-10 — Real-Chain Test Vectors for §8 (and the MTP Off-by-One They Caught)

**Scope note (PLANO GARGALOS, 2026-12-09):** this loop works only on the
bottleneck — implementing §8 of CronoHash (bilateral issuance form,
freshness commitment, verifiable issuance window) in the proof-of-concept.
Rounds 6–7 implemented §8 and closed its known corner (confirmation-delayed
`A`). The open item round 7 left was real-chain test vectors: the PoC ran
only against a *simulated* chain. This round closes it. All work local;
nothing pushed. (Rounds 6–7 were pushed 2026-12-10 15:13 with the user's
approval, commit 4cb2d9b — including the first version of
`fetch_real_headers.py`, which a parallel run had added to that batch.)

## Questions

1. Can the §8 math be reproduced on real Bitcoin mainnet headers — not
   just the simulated chain with regular 10-minute spacing?
2. Does the PoC's median-time-past agree with what Bitcoin Core itself
   reports for the same blocks?
3. Does a *real* low-stamped anchor block behave the way round 7's
   simulated attack 4 predicted?

## What was verified (checked 2026-12-10)

### 1. Real headers are fetchable read-only, no node, no money — but the obvious source was down

- The blockstream.info Esplora API serves everything the vectors need
  in bulk: `GET /api/blocks/:startHeight` returns 10 blocks counting
  down, each with `id`, `height`, `version`, `timestamp`, `merkle_root`,
  `previousblockhash`, `mediantime`, `bits`, `nonce` — i.e. every field
  of the 80-byte header, plus Bitcoin Core's own median-time-past
  (`mediantime`). Public, no auth. 40 blocks = 4 bulk calls plus 1 tip
  call. (mempool.space REST API docs, https://mempool.space/docs/api/rest,
  describe the same fields; mempool.space itself timed out from this VM
  for the whole round — it had answered minutes earlier — and
  blockstream.info returned one 429 on a single-block endpoint before
  the bulk endpoint worked, so the fetcher retries 429/5xx with
  backoff and the vector file is frozen offline afterwards.)
- Each block hash in the vector file was verified at fetch time against
  its header reconstructed from the JSON fields (version, prev hash,
  merkle root, time, bits, nonce — hashes stored little-endian, as on
  the wire): double-SHA-256 of the reconstruction, byte-reversed, equals
  the block id. The tests re-derive the same check offline from the
  stored `header_hex`, so the vector file is self-authenticating and
  does not need the API to be trusted afterwards.

### 2. The vectors caught a real off-by-one in the PoC's median-time-past

- The PoC computed MTP(h) as the median of the timestamps of the 11
  blocks *before* h. Bitcoin Core's `mediantime` for block h is the
  median of the 11 blocks *ending at* h — the block itself and the 10
  before it. The two disagree by exactly one block on every height in
  the window (e.g. PoC MTP(979546) = 1796903653, Core `mediantime`
  (979546) = 1796904166 = PoC MTP(979547)).
- The distinction is real, not pedantic: BIP 113's validity rule ("a
  block's timestamp must exceed the median of the previous 11 blocks")
  uses the previous-11 median — which is the `mediantime` of block
  h − 1. The PoC had implemented the BIP 113 rule value while calling
  it "MTP at h" and telling readers a verifier could read it as
  `mediantime` from headers. A production verifier reading `mediantime`
  would therefore have computed a different `F` and `A` from the ones
  the spec's math assumed.
- **Fix (this round):** `median_time_past` now returns the median of the
  11 blocks ending at the height, inclusive — exactly Core's
  `mediantime`. Both window endpoints move one block later; the window
  width is unchanged (the simulated-chain window is still exactly
  7200 s; the real-chain window moved 110 → 115 min), and one round-7
  sentence was corrected: with regular spacing MTP(h_A + 6) is the
  timestamp of the block *one after* the anchor, not the anchor block's
  own time. The spec (EN + PT-BR, §2, §8.2, §8.3, §8.5) now pins the
  definition explicitly, and a regression test pins it against the
  previous-11 median on an irregular chain.

### 3. Real timestamps are irregular, and the §8 math holds on them

- Window: blocks 979535..979574, fetched 2026-12-10 (tip 979584 at
  fetch). Two blocks are stamped *earlier* than their predecessor —
  979559 by 71 s, 979567 by 316 s. MTP lags the raw block time by
  1002–4369 s (mean 2277 s), varying — not the constant ~1 h the
  simulation implies.
- Full §8 issuance on real headers (h_F = 979550, h_A = 979556, gap 6):
  verifies, window 6953 s (115 min) — inside the spec's ~1–2 h
  reference window. A 2010 claim fails issuance (passes the basic
  `S ≤ A` test); a 7-block anchor fails the `G_max` check.
- Real low-stamp case: block 979567 as anchor (freshness 979561, honest
  claim 60 min after F). The raw-timestamp rule refutes the claim — S
  exceeds the stamped anchor time by 615 s. The confirmation-delayed
  `A` verifies it: delayed `A` sits 1064 s above the raw anchor time,
  more than compensating the 316 s deficit. Round 7's simulated attack 4
  predicted exactly this behaviour; mainnet confirms it with real miner
  stamps. (Under the pre-round-8 MTP definition the same case gave
  A − raw = 316 s and S − raw = 289 s; the compensation is larger under
  the pinned definition because the median window is shifted one block.)

### 4. The tests could not actually be run with the standard library

- The test files are plain `test_*` functions, not `unittest.TestCase`
  classes, and pytest is not installed in this environment — so
  `python3 -m unittest test_merkle_demo` silently runs **zero** tests,
  while the round logs said "41/41 passing". The 41-test claim was only
  verifiable with pytest, which is not here. This round adds
  `proof-of-concept/run_tests.py`, a standard-library runner that
  discovers every `test_*.py` and calls each `test_*` function
  (non-zero exit on failure), and updates the README and file headers
  that told readers to run pytest. **51 tests now pass with the stdlib
  runner** (42 in `test_merkle_demo.py`, 9 in `test_real_chain_vectors.py`).

## Files changed

- `proof-of-concept/fetch_real_headers.py` — rewritten to the
  blockstream.info Esplora bulk endpoint (the mempool.space version in
  the pushed commit 4cb2d9b cannot run from this VM right now: the host
  times out); header reconstruction + hash verification, chain-linkage
  check, 429/5xx retry with backoff, polite 1 s between bulk calls.
- `proof-of-concept/test-vectors/real-headers-2026-12-10.json` — NEW:
  40 real mainnet headers (979535..979574), each with height, hash,
  time, prev_hash, merkle_root, mediantime, version, bits, nonce,
  header_hex; source and fetch time recorded in the file.
- `proof-of-concept/test_real_chain_vectors.py` — NEW: 9 tests (header
  re-derivation, chain linkage, real timestamp irregularity, PoC MTP
  == Core mediantime, independent median recomputation, full issuance
  on real headers, 2010 claim, late anchor, real low-stamp anchor).
- `proof-of-concept/merkle_demo.py` — `median_time_past` pinned to the
  inclusive 11-block median (Core `mediantime`); `anchor_time`
  docstring corrected; §7 comment corrected; test-command docstring
  updated to `run_tests.py`.
- `proof-of-concept/test_merkle_demo.py` — MTP test renamed and
  re-pinned (MTP(900_020) = start + 15·600, MTP(900_039) =
  start + 34·600, MTP(900_010) = start + 5·600); new regression test
  against the previous-11 median; `anchor_time` test re-pinned to
  start + 27·600; window-boundary test now uses the verified delayed
  `[F, A]` instead of the raw anchor time.
- `proof-of-concept/run_tests.py` — NEW: stdlib test runner.
- `proof-of-concept/README.md` — §8 bullet: MTP definition pinned,
  real-chain vectors noted; Run section uses `run_tests.py`.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §2, §7,
  §8.2, §8.3, §8.5: MTP definition pinned to Core `mediantime`
  (inclusive), off-by-one found and fixed, real-chain vectors and
  51 tests recorded, "anchor block's own time" corrected to "the
  block one after the anchor".
- This log: `docs/research/2026-12-10-round-08-real-chain-vectors.md`

## Status

Local only, tests 51/51 passing with the stdlib runner, demo runs clean
(window still ~120 min on the simulated chain). **Bottleneck status
(PLANO GARGALOS §7): the §8 implementation step is now verified against
real mainnet headers, not only a simulated chain — the "reproduced on
real headers" condition from round 7 is met for the time math.** The
batch is upload-ready (list above, plus the still-uncommitted
`fetch_real_headers.py` rewrite vs commit 4cb2d9b; no push without the
user's approval). No decision from the user is needed for this round:
the MTP definition fix follows the spec's own stated rule (a verifier
reads `mediantime` from headers), and the window width is unchanged.

## What this round does NOT change (thesis intact, claim strengthened)

- The core answer is unchanged: nothing in the artifacts alone
  guarantees a legacy email was not fabricated — and now the lower
  bound's definition is the one a real verifier actually reads from
  headers, so the window a verifier reports is the window the spec
  defines. A verifier that used the old definition would have reported
  a window shifted one block earlier than Core's own `mediantime`
  implies — a small error, but exactly the kind of silent drift this
  project exists to catch.
- §8 still does not help if the issuer does not use the issuance form,
  and it still does not stop an issuer who follows the protocol and
  lies in the content itself. Both limits remain stated in §8.5.
- No claim in this round depends on the simulated chain being real: the
  real-chain tests run on frozen, hash-verified mainnet headers, and
  the simulated chain is still only a stand-in in the demo.
- The Signet step is still open (see below): these vectors verify the
  *time math* on real headers, not a live anchoring flow. Reproducing
  a full §8 issuance (real OP_RETURN anchor on Signet, real
  confirmation wait) is the remaining lab-to-reality step.

## Still open (not this round)

- **Live Signet issuance.** Full §8 flow on Signet: real OP_RETURN
  anchor, real confirmation wait for `K_A`, verification from real
  headers. Needs the Signet environment (PLANO GARGALOS §2); same
  approach as the sibling projects.
- Pre-existing open items from rounds 5–7 (C3 salt/privacy, C2/M5
  opt-in paradox and Tier 0, C5 receipt vs transmission, M8
  canonicalization test vectors and a second implementation, M9 bundle
  as single point of failure, M10 full eIDAS comparison, the three
  Spanish decisions needing an official-record check, the 11/11/2026
  STJ thesis needing the published acórdão, sustained low-stamp skew
  residual).

## Sources

- blockstream.info Esplora API (public, no auth): `GET /api/blocks/tip/height`,
  `GET /api/blocks/:startHeight` — 10 blocks counting down, each with
  `id`, `height`, `version`, `timestamp`, `merkle_root`,
  `previousblockhash`, `mediantime`, `bits`, `nonce`. Verified live
  2026-12-10 (tip 979584 at fetch; one 429 on a single-block endpoint
  before the bulk endpoint answered — the API caps unauthenticated use
  at 700 requests/hour per IP since 15 Jul 2025, per its 429 message).
- mempool.space REST API docs, https://mempool.space/docs/api/rest
  (crawled 2026-12-06): `GET /api/block/:hash` returns `mediantime`
  and `GET /api/v1/block/:hash` returns `extras.header` (raw 80-byte
  header hex); the host timed out from this VM throughout this round.
- Bitcoin Core `mediantime` semantics: `getblockheader` returns the
  median of the block itself and the 10 preceding blocks; BIP 113's
  validity rule compares a block's timestamp against the median of the
  *previous* 11 blocks (the `mediantime` of the preceding block) —
  the distinction this round's vectors exposed (see §8.2 for the
  pinned definition and the reasoning).

## Resumo em português

Esta rodada reproduziu a matemática do §8 do CronoHash em cabeçalhos
reais da rede principal do Bitcoin, não só na cadeia simulada. Foram
buscados 40 blocos reais consecutivos (979535..979574, em 2026-12-10,
somente leitura na API pública Esplora do blockstream.info — o
mempool.space estava fora do ar a partir desta VM durante a rodada),
cada hash verificado contra seu cabeçalho de 80 bytes reconstruído, e
o arquivo de vetores ficou congelado para os testes rodarem offline.
Dois achados: (1) **um erro real de um bloco no PoC** — o
median-time-past era calculado como a mediana dos 11 blocos
*anteriores* à altura, mas o `mediantime` que o Bitcoin Core relata
para um bloco é a mediana dos 11 blocos que *terminam* nele, inclusive
o próprio bloco; os vetores reais mostraram a divergência em todas as
alturas, e a definição foi corrigida e fixada na spec (EN+PT-BR) — a
largura da janela não muda, só os limites andam um bloco. (2) Os
carimbos reais são irregulares: dois blocos do intervalo foram
carimbados *antes* do antecessor (979559 por 71 s, 979567 por 316 s), e
o MTP fica 1002–4369 s atrás do carimbo bruto. A emissão completa do
§8 verifica nos cabeçalhos reais (janela de 115 minutos); e a âncora
real carimbada baixa 979567 verifica uma alegação honesta que a regra
do carimbo bruto refuta — exatamente o comportamento que a rodada 7
havia previsto na simulação, agora confirmado com carimbos reais de
mineradores. Bônus: os testes eram funções em estilo pytest, e o pytest
não existe neste ambiente — `python3 -m unittest` rodava
silenciosamente **zero** testes, então foi criado `run_tests.py`, um
executor da biblioteca-padrão: **51/51 testes passando**. A tese central
não muda: nada nos artefatos sozinhos garante que um e-mail antigo não
foi fabricado — mas agora a definição do limite inferior é a mesma que
um verificador real lê dos cabeçalhos, sem deriva silenciosa de um
bloco. Falta ainda a emissão ao vivo em Signet (âncora OP_RETURN real),
que depende do ambiente Signet do plano de gargalos.
