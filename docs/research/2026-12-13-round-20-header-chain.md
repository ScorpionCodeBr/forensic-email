# Research Round 20 — 2026-12-13 — The Header List Itself, and Gap 0 Enforced

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 19 closed the anchor record and named
the residual: "the headers themselves (production validates
proof-of-work and the header chain; the simulation does not)".
This round checked what of that residual is checkable in the PoC —
and found two holes, both reproduced before fixing. The previous
round (2026-12-13, ~02:34 -03) was blocked before implementation
by an execution-risk security notice; the maintainer then explicitly
authorized proceeding in all projects, so this round ran the code.

## Hole 1: the header list was read at face value

`verify_issuance_window` read every quantity in `[F, A]` — `B_F`,
both median windows, the anchor header — out of the supplied header
list without checking that the list is one chain. Reproduced
against the pre-round-20 code, each verifying `ok=True` exactly
like the honest chain: a broken `prev_hash` link inside the relied
range; a missing block (median windows silently computed over the
wrong blocks); a height rewritten to 999999. The round-18 rule —
every quantity must come from the chain or the verifier's own
configuration, and anything checkable must be checked — applied
to the bundle's fields but not to the headers those fields are
checked against.

Fix: `verify_header_chain(chain, from_height, through_height)`
checks internal consistency — integer heights/times, 32-byte
hash/prev_hash/merkle_root, consecutive ascending heights,
`prev_hash` linkage, BIP 113 for every block with 11 predecessors
in the list. `verify_issuance_window` enforces it scoped to the
headers the window is actually read from, `h_F − 10` (freshness
median window) through `h_A + K_A` (anchor median window), and
reports `header_chain_checked`. Scoping is deliberate: headers
outside that range are not evidence for the window, and the skew
measurements (rounds 13/15) restamp only through `h_A + K_A`,
leaving a counterfactual tail no verifier reads — whole-list
enforcement would have rejected those measurements for their
tail, not for anything in the window.

Honest limit, stated in the spec (§8.4/§8.5): internal consistency
is not proof-of-work, difficulty, most-work or chain identity. A
fabricated self-consistent list passes, exactly as a simulated
chain does. This stops tampering with, or accidental corruption
of, a header list; inventing one wholesale is what the verifier's
own header source/checkpoint exists to stop, and that remains
production work.

## Hole 2: gap 0 was spec-only

§8.3 has read `1 ≤ h_A − h_F ≤ G_max` since round 19, but the
verifier still rejected only `gap < 0`. Round 19's test embedded
the anchor at `h_F` *after* taking the freshness record, so the
changed `B_F` caught it. Taking the freshness record *after*
embedding — the post-hoc shape — verified `ok=True` with
`gap_blocks == 0`, width 3600 s. A same-block anchor cannot be
constructed honestly (fixed point, round 19), so any bundle
presenting one is fabricated or misassembled; the verifier now
rejects gap 0 explicitly with that reason.

## Third finding: the PoC's own low stamp was consensus-invalid

Enforcing BIP 113 on the relied headers immediately failed the
round-7 low-stamp test and demo: they stamped the anchor block
exactly 3600 s low, which in the regular geometry equals the
previous-11 median — BIP 113 requires strictly greater, so the
stamp was invalid by one second. The lowest legal stamp is
median + 1 (~1 h low, not exactly). Test and demo now stamp
`t_F + 1`; the delayed-`A` outcome is unchanged. The round-7
flat −7200 s test, already documented as consensus-invalid since
round 10, now rejects at the header-chain check instead of the
window arithmetic; its expectation was updated to say so.

## What changed

- `proof-of-concept/merkle_demo.py`: `verify_header_chain`;
  enforced, scoped, in `verify_issuance_window` with
  `header_chain_checked` in the result (also in
  `verify_issued_message`'s base result); gap 0 rejected
  explicitly; demo gains the tampered-header-list attack and the
  corrected lowest-legal low stamp.
- Tests: 3 new in `test_merkle_demo.py` (gap 0 post-hoc; header
  chain honest + broken-link/missing/reordered/duplicated/
  BIP 113-invalid/malformed; window rejects tampered lists and
  reports the flag), 1 each in the real-mainnet and Signet vector
  files (frozen real headers pass the same check), low-stamp and
  flat-skew expectations corrected as above. 101 → **106 tests,
  all passing**; demo clean, tampered header list rejected.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: §7
  round-20 sentence and test count, §8.4 verification bullet,
  §8.5 residual narrowed from "the headers themselves" to
  proof-of-work/chain identity.
- `proof-of-concept/README.md`: round-20 sentence, test count.
- No external sources: both holes are reproductions against the
  PoC itself, pinned as tests; BIP 113 and header linkage are
  already cited in §7/§8.

## What remains open

Unchanged from round 19, minus the two holes above: real author
signature (HMAC stand-in), production anchor-transaction parsing
(OP_RETURN), proof-of-work / chain-identity validation from the
verifier's own source, live Signet issuance (environment-blocked:
no synced node, no faucet coins), short skews under the width
cap, cap constants for non-Bitcoin block intervals.

## Resumo em português

A rodada 19 fechou o registro da âncora e nomeou o resíduo: os
próprios cabeçalhos. Esta rodada checou o que desse resíduo é
checável no PoC — e encontrou dois buracos, reproduzidos antes da
correção. Primeiro: o verificador lia cada quantidade em `[F, A]`
da lista de cabeçalhos fornecida sem checar que a lista é uma
única cadeia; ligação `prev_hash` quebrada, bloco faltando (as
janelas de mediana calculadas silenciosamente sobre os blocos
errados) e altura reescrita verificavam como a cadeia honesta.
Correção: `verify_header_chain`, exigida no intervalo de que a
janela realmente depende (`h_F − 10` até `h_A + K_A`): alturas
consecutivas, ligação `prev_hash`, BIP 113, com
`header_chain_checked` no resultado. Limite honesto: consistência
interna não é prova de trabalho nem identidade da cadeia — uma
lista fabricada e autoconsistente passa; isso barra adulterar uma
lista, não inventar uma, que continua sendo trabalho da fonte/
checkpoint do próprio verificador. Segundo: o limite inferior 1
do §8.3 era só especificação — tirando o registro de frescor
depois de incorporar a âncora no mesmo bloco, o pacote verificava
com intervalo 0; agora o verificador rejeita o intervalo 0
explicitamente. Terceiro achado: a própria demonstração de
carimbo baixo do PoC carimbava exatamente na mediana do BIP 113,
inválido por um segundo; agora carimba no menor valor legal
(mediana + 1), sem mudar o resultado. Testes 101 → **106/106**,
demo limpo com a lista de cabeçalhos adulterada rejeitada.
