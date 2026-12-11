# Research Round 9 — 2026-12-10 — Signet Vectors for §8 (and the Window Is Chain-Dependent)

**Scope note (PLANO GARGALOS, 2026-12-09):** this loop works only on the
bottleneck — implementing §8 of CronoHash (bilateral issuance form,
freshness commitment, verifiable issuance window) in the proof-of-concept.
Rounds 6–8 implemented §8, closed its confirmation-delayed-`A` corner, and
verified the time math on real Bitcoin mainnet headers. The open item round
8 left was the live Signet issuance. This round takes the step that is
actually available: the §8 math is now verified on real **Signet** headers
— the chain the live lab will use — and the round measures what Signet
does to the window. All work local; nothing pushed.

## Questions

1. Does the §8 math hold on real Signet headers, whose block production
   is burstier than mainnet's?
2. Is the spec's reference window ("about one to two hours") true on
   Signet, or is it a mainnet-only statement?
3. Can the live anchor be run from the local Signet node yet?

## What was checked (2026-12-10)

### 1. The Signet toolchain is present; the node is not syncing

- The SATD environment check (`satoshi-dollar/scripts/check_signet_env.py`)
  passes: `bitcoind`, `bitcoin-cli`, `cargo`, `rustc` are all present in
  the persistent dirs (`~/.local/bin`, `~/workspace/.toolchain/bin`) —
  installed by sibling loops on 2026-12-10. A `bitcoind` is running
  (Signet, started 2026-12-11 00:06 UTC).
- But it is stuck at block 0, headers 0, 0 peers, after ~21 hours. The
  debug log ends in repeated `connect() to 127.0.0.1:1080 failed after
  wait: Connection refused` — the node is configured with
  `proxy=127.0.0.1:1080` and nothing listens there. The SATD loop already
  diagnosed this in `satoshi-dollar/prototype/WP1_ENVIRONMENT.md` §5
  (2026-12-10): the sandbox egress proxy answers `CONNECT` to non-443
  ports only for `/usr/bin/curl`; bitcoind P2P (port 38333) gets silence,
  and the Python SOCKS5 bridge cannot carry it either. This is the SATD
  loop's node and config — not touched here, only recorded.
- Both Signet wallets (`satd-user`, `satd-hp`) hold 0 sBTC. The faucet
  needs a browser interaction (Turnstile failed 5× on 2026-12-10 per the
  SATD doc; the alternative needs GitHub sign-in) — so no test coins are
  available either. **A live OP_RETURN anchor from the local node is
  blocked on two independent counts (no sync, no funds), neither of them
  this project's to fix.** The public-API read path is what works: the
  blockstream.info Signet Esplora API answers (tip 334658 at fetch), as
  does mempool.space Signet (HTTP 200).

### 2. Real Signet headers fetched, verified, frozen

- `fetch_signet_headers.py` (adapted from the mainnet fetcher) pulled 40
  consecutive Signet blocks, 334609..334648, from the public Esplora
  API for Signet (fetched 2026-12-11 ~00:10 UTC; file dated by UTC).
  Every block hash was verified against its reconstructed 80-byte
  header at fetch time, and the chain linkage was checked — the vector
  file `test-vectors/signet-headers-2026-12-11.json` is self-authenticating
  and the tests run offline from it.

### 3. Signet is burstier, and the window is wider — the reference window is a mainnet statement

- Block-time gaps in the window: **min 4 s, max 1800 s, mean 640 s**
  (window spans 24,985 s over 39 gaps). Mainnet's round-8 window had no
  gap under a minute. Three gaps are exactly 1800 s (30 minutes).
- No block in this window is stamped earlier than its predecessor —
  unlike mainnet's two non-monotonic stamps — so there is no natural
  low-stamp case on Signet here; the low-stamp behaviour stays covered
  by the mainnet vectors.
- MTP lag behind raw block time: 867–5192 s, mean **3125 s** (mainnet:
  1002–4369 s, mean 2277 s).
- Full §8 issuance on real Signet headers (h_F = 334624, h_A = 334630,
  gap 6, honest claim 60 min after F): verifies. Window **8145 s
  (136 min)**. Across all 18 gap-6 anchors in the file the window is
  **7063–9660 s (118–161 min), mean 8215 s (137 min)**. A same-block
  anchor gives 2544–5283 s (42–88 min).
- **Finding:** the spec's "~1–2 h" reference window does not hold on
  Signet. The same `G_max` = 6 gives ~2–2.7 h there, because Signet
  blocks average ~640 s and MTP lags ~3100 s. This does not weaken the
  thesis — the window is still narrow and public — but it corrects a
  number that was stated as if it were a property of the protocol. The
  window width is a measured property of the chain: `G_max` counts
  blocks, and how much wall-clock time those blocks span is whatever
  the chain did. The spec (§8.3, EN + PT-BR) now says so, and §8.5
  records that the window cannot be narrowed below what the chain's
  block-time regime allows. A verifier must report the measured `[F, A]`
  for the chain the bundle names, never the reference width.
- The 2010 claim fails issuance on Signet headers (passes the basic
  `S ≤ A` test, as it should); a 7-block anchor fails the `G_max`
  check. The PoC's MTP equals Core's `mediantime` on every Signet
  block in the file (the round-8 definition, cross-checked again).

### 4. Small PoC fix: the freshness record now names its chain

- `freshness_record` hardcoded `"chain": "bitcoin"`. A Signet bundle
  built with it would have named the wrong chain — or the test would
  have had to lie about it. It now takes `chain_name="bitcoin"` (default
  unchanged, backward compatible), and `test_signet_vectors.py` asserts
  that a Signet freshness record paired with a mainnet anchor is
  rejected as a chain mismatch. The bundle must name the chain it was
  read from; verification already enforced same-chain, but the record
  could not express it.

## Files changed

- `proof-of-concept/fetch_signet_headers.py` — NEW: read-only fetch of
  real Signet headers from the public blockstream.info Signet Esplora
  API; header reconstruction + hash verification, chain-linkage check,
  429/5xx retry with backoff, polite 1 s between bulk calls.
- `proof-of-concept/test-vectors/signet-headers-2026-12-11.json` — NEW:
  40 real Signet headers (334609..334648), each with height, hash,
  time, prev_hash, merkle_root, mediantime, version, bits, nonce,
  header_hex; source and fetch time recorded in the file.
- `proof-of-concept/test_signet_vectors.py` — NEW: 10 tests (header
  re-derivation, chain linkage, Signet burstiness + MTP lag, PoC MTP ==
  Core mediantime on Signet, independent median, full issuance on
  Signet headers, window range over the file, 2010 claim, late anchor,
  freshness-record chain naming + mismatch rejection).
- `proof-of-concept/merkle_demo.py` — `freshness_record` takes a
  `chain_name` parameter (default `"bitcoin"`).
- `proof-of-concept/README.md` — §8 bullet: Signet vectors noted,
  window width on Signet, live anchor still open; test count 51 → 61.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` — §8.3:
  window width is chain-dependent (Signet ~2–2.7 h measured); §8.5:
  two new bullets (chain-dependent width; live Signet anchor not yet
  run — node cannot sync, wallets empty); implementation paragraph:
  Signet vectors and chain-named freshness records, 61 tests.
- This log: `docs/research/2026-12-10-round-09-signet-vectors.md`

## Status

Local only, tests **61/61 passing** with the stdlib runner, demo runs
clean. **Bottleneck status (PLANO GARGALOS §7): the §8 time math is
now verified on real headers of both chains that matter — mainnet
(round 8) and Signet (this round).** The batch is upload-ready (list
above; no push without the user's approval). No decision from the user
is needed for this round: the window-width correction follows the
measured data, and the chain-name parameter is backward compatible.

## What this round does NOT change (thesis intact, claim strengthened)

- The core answer is unchanged: nothing in the artifacts alone
  guarantees a legacy email was not fabricated. What changed is a
  number: the issuance window on the lab chain is ~2.3 h, not ~1–2 h
  — the window is still narrow, public, and measured, and the spec
  now says where the number comes from instead of presenting a
  mainnet measurement as a protocol property.
- §8 still does not help if the issuer does not use the issuance form,
  and it still does not stop an issuer who follows the protocol and
  lies in the content itself. Both limits remain stated in §8.5.
- No claim in this round depends on the local node: the Signet tests
  run on frozen, hash-verified headers fetched from the public API,
  and the local node's sync failure is recorded as a blocker for the
  live anchor, not papered over.

## Still open (not this round)

- **Live Signet issuance.** Full §8 flow on Signet: real OP_RETURN
  anchor, real confirmation wait for `K_A`, verification from real
  headers. Blocked on the environment, not the code: the local node
  cannot sync (P2P blocked at the egress proxy — SATD loop's finding,
  `satoshi-dollar/prototype/WP1_ENVIRONMENT.md` §5) and the wallets
  hold no test coins (faucet needs a browser: Turnstile failed 5×;
  Mutinynet needs GitHub sign-in). Possible routes that do not need
  the local node: broadcast the anchor transaction through the public
  Esplora API (`POST /tx`) after building and signing it in pure
  Python — but that still needs sBTC from a faucet, which is the same
  browser blocker. The next round should either attempt the faucet
  via the browser route (needs the user's browser, not this run) or
  record the blocker and move to the next §8-adjacent advance.
- Pre-existing open items from rounds 5–8 (C3 salt/privacy, C2/M5
  opt-in paradox and Tier 0, C5 receipt vs transmission, M8
  canonicalization test vectors and a second implementation, M9 bundle
  as single point of failure, M10 full eIDAS comparison, the three
  Spanish decisions needing an official-record check, the 11/11/2026
  STJ thesis needing the published acórdão, sustained low-stamp skew
  residual).

## Sources

- blockstream.info Esplora API, Signet (public, no auth):
  `GET /signet/api/blocks/tip/height`, `GET /signet/api/blocks/:startHeight`
  — verified live 2026-12-10 (Signet tip 334658 at fetch; mainnet tip
  979619 at the same time). mempool.space Signet API also returned
  HTTP 200 for the tip height.
- `satoshi-dollar/scripts/check_signet_env.py` — environment check,
  run 2026-12-10: all four tools present (bitcoind, bitcoin-cli,
  cargo, rustc).
- `satoshi-dollar/prototype/WP1_ENVIRONMENT.md` §5 — root-cause
  diagnosis of why the local node cannot sync (egress proxy answers
  `CONNECT` to non-443 ports only for `/usr/bin/curl`; bitcoind P2P
  gets silence), and §7 — faucet status (Turnstile failed 5×,
  Mutinynet needs GitHub sign-in).
- Local node state, checked 2026-12-10 via `bitcoin-cli -signet
  getblockchaininfo` / `getbalances`: blocks 0, headers 0,
  verification progress ~0, both wallets 0 sBTC; debug log ends in
  `connect() to 127.0.0.1:1080 failed ... Connection refused`.

## Resumo em português

Esta rodada verificou a matemática do §8 do CronoHash em cabeçalhos
reais da Signet — a cadeia que o laboratório de emissão ao vivo vai
usar — e mediu o que a Signet faz com a janela. Foram buscados 40
blocos reais consecutivos da Signet (334609..334648, somente leitura
na API pública Esplora do blockstream.info para Signet), cada hash
verificado contra seu cabeçalho de 80 bytes reconstruído, e o arquivo
de vetores ficou congelado para os testes rodarem offline. Dois
achados: (1) **a janela de referência não vale na Signet** — os
blocos da Signet são irregulares (intervalos de 4 s a 1800 s, média
640 s) e o MTP fica em média 3125 s atrás do tempo real, de modo que
o mesmo `G_max` = 6 dá janelas de 118–161 minutos (média 137 min,
caso fixado 8145 s / 136 min), contra ~1–2 h na rede principal. A
tese não enfraquece — a janela continua estreita e pública — mas a
spec agora diz que a largura é uma propriedade medida da cadeia, não
do protocolo. (2) **A âncora ao vivo continua bloqueada pelo
ambiente, não pelo código**: a toolchain da Signet está instalada e
o `bitcoind` está rodando, mas parado no bloco 0 há ~21 horas porque
o proxy configurado (127.0.0.1:1080) não responde — diagnóstico já
feito pelo loop do SATD — e as carteiras têm 0 sBTC, porque o faucet
exige navegador (Turnstile falhou 5×). Bônus: o registro de frescor
agora nomeia a cadeia de onde foi lido, e um registro da Signet com
âncora da rede principal é rejeitado como divergência de cadeia.
**61/61 testes passando** com o executor da biblioteca-padrão. A tese
central não muda: nada nos artefatos sozinhos garante que um e-mail
antigo não foi fabricado.
