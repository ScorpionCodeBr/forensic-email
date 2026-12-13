# Research Round 36 — 2026-12-13 — The Unworked Bridge From the Checkpoint

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 22/35 added proof-of-work under a
verifier ceiling and the difficulty schedule; round 24 added the
checkpoint. This round audits how those three compose: what range
the work checks cover when identity is pinned.

## The trap: checked tail, invented bridge

`verify_issuance_window` ran `verify_header_pow` and
`verify_difficulty_schedule` over the relied-on range only
(`h_F - 10` through `h_A + K_A`), even when a checkpoint was
configured far outside that range. The checkpoint span itself was
checked only for internal consistency (round 20/24: consecutive
heights, linkage, hash binding) — which simulated-form headers
satisfy by construction, carrying no work at all.

Reproduced this round against the round-35 code: headers
900000–900008 simulated-form, 900009–900032 mined at easy bits
(`0x207fffff`) with the anchor root in block 900026, checkpoint
pinned at height 900000, PoW ceiling and pow limit set at the easy
target, schedule required. The verdict was ok with
`checkpoint_checked`, `header_pow_checked` and
`difficulty_schedule_checked` all true. The relied-on tail was
honest work; the bridge carrying continuity from the trusted block
to that tail was invented at zero cost. With a real checkpoint
(an old hardcoded block, a known tip) and a real difficulty
ceiling, that is a fork the presenter builds between the
checkpoint and the window, paying only for the ~23 relied-on
headers instead of the whole span — and every flag a downstream
reader checks says the span was verified.

The one incidental guard was the schedule's predecessor lookup:
a simulated header immediately before the relied-on range rejects.
One mined header of bridge was enough to step over it.

## What changed

- In `verify_issuance_window`, when a checkpoint is configured,
  the PoW ceiling and the difficulty schedule cover
  `min(checkpoint, h_F - 10)` through
  `max(checkpoint, h_A + K_A)` — the whole span whose continuity
  is being claimed, in either direction (checkpoint before the
  window or a known tip after it). Without a checkpoint the
  relied-on range is unchanged: it is the only evidence presented.
- The receipt-anchor path needed no change: it already checks
  work through `h_R + K_A` from `h_F - 10`, and issuance now
  covers checkpoint-to-relied-on, so the composed coverage is
  checkpoint through receipt anchor.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-36 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

This is not most-work. A presenter who mines the entire span at
the chain's difficulty still presents a minority fork that passes
checkpoint, ceiling and schedule; only the verifier's own header
source / most-work following stops that, as rounds 22–24 already
stated. What changed is the price of the bridge: continuity now
costs the work of every header in the span, which is what
"checkpoint_checked" was always read as claiming. Without a PoW
ceiling or the schedule configured, a simulated bridge still
verifies as continuity-only, with `header_pow_checked` /
`difficulty_schedule_checked` reported false — the production
settings remain the verifier's to set. None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: work-check scope extended to
  the checkpoint span in `verify_issuance_window`; docstring
  round-36 passage.
- Tests: 1 new (simulated bridge + mined tail verifies unpinned,
  rejects under checkpoint with PoW, rejects under checkpoint with
  schedule alone, fully mined span verifies with every flag
  checked). 139 → **140 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` round-36
  passage, test count; `proof-of-concept/README.md` passage and
  count.

## Sources

- This repo's own verifier (rounds 20/22/24/35) and the round-18
  rule that checkable bundle fields must be checked; reproduced
  against the round-35 code directly (simulated bridge, mined
  tail, all three flags true). No new external source was needed:
  the span a checkpoint claims continuity over is defined by
  round 24 itself.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, Signet block-signing check, live
Signet issuance (environment-blocked: no synced node, no test
coins), short skews under the width cap, cap constants for
non-Bitcoin block intervals, SMTP integration, independent review.

## Resumo em português

A ponte sem trabalho a partir do checkpoint. A prova de trabalho
(rodada 22) e o cronograma de dificuldade (rodada 35) só cobriam o
intervalo relied-on, mesmo com checkpoint configurado — reproduzido
nesta rodada, uma lista com ponte de cabeçalhos simulados (sem
trabalho algum) do checkpoint até uma cauda relied-on minerada
verificava com checkpoint, prova de trabalho e cronograma todos
reportados como checados. Agora, com checkpoint, os dois checks
cobrem todo o trecho entre o checkpoint e a janela, nos dois
sentidos; sem checkpoint, o intervalo relied-on continua sendo a
única evidência. Limite honesto: isso não é most-work — quem minerar
o trecho inteiro na dificuldade da cadeia ainda apresenta um fork
minoritário que passa; o que mudou é o preço da ponte, que agora
custa o trabalho de cada cabeçalho do trecho. Testes 139 →
**140/140**, demo limpo.
