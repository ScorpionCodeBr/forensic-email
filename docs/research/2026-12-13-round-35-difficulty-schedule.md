# Research Round 35 — 2026-12-13 — Difficulty That Changed Every Block

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 20–24 hardened the header list
(consistency, proof-of-work under a ceiling, anchor inclusion,
chain identity); this round audits the one consensus quantity
those rounds read but never scheduled: nBits itself.

## The trap: meet the ceiling, ignore the schedule

`verify_header_pow` (round 22) checks each relied-on header's hash
against its own nBits target and that target against a
verifier-configured ceiling. It never checks that the targets
follow the chain's difficulty schedule. Reproduced this round
against the round-34 code: three mined headers at heights
100–102, in the middle of one 2016-block period, with nBits
changing at every block (`0x207fffff` → `0x20700000` →
`0x20600000`), met proof-of-work under a ceiling set at the
easiest target and passed. No consensus node accepts a
mid-period difficulty change, and at a period boundary nothing
stopped a header claiming whatever target suited it within the
ceiling. A ceiling bounds how easy a fabricated header may be;
it does not stop splicing headers mined under different
difficulty regimes into one list. The schedule is checkable from
the headers alone, so by the round-18 rule it must be checked
when production-grade header validation is asked for.

## What changed

- `verify_difficulty_schedule`: every relied-on header must carry
  its 80-byte header (bits read from the worked bytes, never a
  stated field), in canonical compact encoding at or below the
  verifier-configured pow limit; nBits constant within a
  2016-block period; at a boundary, exactly the retarget value —
  previous target scaled by the previous period's timespan (last
  minus first block time, the known 2015-interval span), clamped
  to a factor of four either way, capped at the pow limit. The
  recomputation includes the reference implementation's
  overflow-avoidance shift, which truncates a bit before the
  multiplication near the pow limit and changes the exact result
  there; exact-arithmetic-only recomputation would reject honest
  boundary headers in that regime. A boundary whose period-start
  header was not supplied rejects as uncheckable — reporting the
  schedule checked would be the round-18 trap; the period-start
  header may sit outside the relied-on range.
- Wired into the verdict as a production setting alongside the
  PoW ceiling: `require_difficulty_schedule` +
  `pow_limit_bits` on `verify_issuance_window`,
  `verify_issued_message` and `verify_issued_bundle`, reported
  as `difficulty_schedule_checked`, checked through the receipt
  anchor's range too when a receipt anchor is presented. Without
  it the schedule is reported unchecked, never assumed — the
  simulated chain has no nBits to check, and demanding the
  schedule on it rejects.
- `verify_header_pow` now also requires coverage through
  `through_height` (the round-34 coverage rule at that layer: a
  truncated tail previously passed the PoW check while the
  headers the window is read from went unchecked for work).
- The frozen real windows pin the parameters: mainnet passes
  under its pow limit; Signet passes only under its own (its
  target sits above the mainnet limit, round 22) — the schedule
  parameters are verifier chain configuration, like the ceiling,
  never values read from the bundle.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md and the PoC README carry
  the round-35 passage, the two stale "retarget unchecked"
  sentences are corrected, and the test count is updated.

## Honest limits

The schedule is not most-work and not chain identity: a minority
fork following the schedule passes, exactly as it passes the
ceiling, and the checkpoint / verifier's own header source
remain what stop it. A relied-on segment that begins mid-period
has its starting difficulty asserted, not derived — constancy
from there and every boundary inside the segment are checked,
but that the starting value is the chain's is the checkpoint's
job. Signet's block-signing rule remains unchecked. None of
this touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `compact_encode`,
  `retarget_bits`, `verify_difficulty_schedule`; schedule setting
  threaded through the three verifiers (receipt range included);
  PoW through-coverage; demo attack 10 (spliced difficulty).
- Tests: 2 new (retarget clamp/cap/canonical encoding incl.
  exact-timespan at the pow limit and at a frozen mainnet bits
  value; mid-period change meets PoW but rejects the schedule,
  boundary exact/wrong/uncheckable, non-canonical and
  above-pow-limit reject, frozen mainnet/Signet windows under
  their own pow limits, PoW through-coverage, issuance wiring).
  137 → **139 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` round-35
  passage, stale retarget sentences corrected, test count;
  `proof-of-concept/README.md` passage and count.

## Sources

- This repo's own verifier (`verify_header_pow`, rounds 20–24)
  and the round-18 rule that checkable bundle fields must be
  checked; reproduced against the round-34 code directly
  (mid-period nBits changes met proof-of-work under the
  ceiling). The retarget formula, clamp, pow-limit cap and
  compact encoding are the consensus rules the spec already
  assumed for the chain it anchors to; no new external source
  was needed.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real
mail (MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following, Signet block-signing
check, live Signet issuance (environment-blocked: no synced
node, no test coins), short skews under the width cap, cap
constants for non-Bitcoin block intervals, SMTP integration,
independent review.

## Resumo em português

Dificuldade que mudava a cada bloco. O teto de prova de trabalho
da rodada 22 limita o quão fácil um cabeçalho fabricado pode ser,
mas nada checava se os alvos seguiam o cronograma de dificuldade
da cadeia — reproduzido nesta rodada, cabeçalhos minerados
mudando o nBits a cada bloco no meio de um período de 2016
cumpriam a prova de trabalho sob o teto e passavam: uma lista
emendada que nenhum nó de consenso aceita. Agora
`verify_difficulty_schedule` exige nBits constante dentro do
período, valor exato de retarget na fronteira (timespan limitado
a um fator de quatro, teto no pow limit, encoding canônico,
incluindo o deslocamento de prevenção de overflow da
referência), e fronteira sem o cabeçalho inicial do período
rejeita como não verificável; ligado ao veredito como
`require_difficulty_schedule` com pow limit do verificador e
reportado como `difficulty_schedule_checked`. As janelas reais
congeladas passam cada uma sob seu pow limit. Limite honesto:
cronograma não é most-work nem identidade de cadeia, e a
dificuldade inicial de um segmento que começa no meio do período
continua asseverada — é trabalho do checkpoint. Testes 137 →
**139/139**, demo limpo.
