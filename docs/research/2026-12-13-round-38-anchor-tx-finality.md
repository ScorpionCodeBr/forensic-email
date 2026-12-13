# Research Round 38 — 2026-12-13 — The Anchor That Cannot Be in Its Block Yet

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 37 checked where in the block the
anchor claims to sit. This round checks whether the anchor
transaction could be in that block at all, in time.

## The trap: included, but not final

`_verify_anchor_inclusion_detail` parsed the real anchor
transaction strictly (round 23: exactly one canonical OP_RETURN
output carrying the root, coinbase refused) and checked the
Merkle branch to the header's root (round 19) and the position
(round 37). It never read the transaction's locktime. A
transaction whose locktime has not been reached, with at least
one non-final input sequence, is not final: no consensus node
accepts it in that block, whatever its branch says.

Reproduced this round against the round-37 code, all verifying
as included in block h_A with honest branches: a height locktime
of h_A + 10000, a height locktime of exactly h_A (finality needs
locktime < height), and a time locktime years past the block.
The subtle form is a time locktime after the median-time-past of
h_A − 1 but before the block's raw stamp: since BIP 113 the
finality endpoint for time locktimes is that median, not the
miner-chosen stamp, so such a transaction is still not final in
h_A even though the stamp is past its locktime — the same
raw-stamp trap §8.3 already refuses for the anchor time A. Same
class as rounds 34–37: evidence shaped like a block no node
accepts must not verify, however internally consistent.

## What changed

- `_anchor_tx_final_at` implements consensus finality for a real
  anchor transaction at the claimed height: locktime zero, a
  passed locktime (height locktimes against h_A; time locktimes
  against the median-time-past of h_A − 1, BIP 113), or every
  input sequence final. A time locktime whose median window was
  not supplied rejects as uncheckable — in the full bundle the
  relied-on range (h_F − 10 .. h_A + K_A, gap ≥ 1) always covers
  that window, so an honest bundle can always show it.
- `_verify_anchor_inclusion_detail` applies it to every real
  anchor transaction, issuance and receipt anchors alike (shared
  inclusion path). The simulated stand-in carries no locktime
  and is unaffected; production already rejects it under
  `require_real_tx`.
- `embed_anchor` refuses to construct a non-final anchor, and
  `build_op_return_anchor_transaction` refuses out-of-range
  locktime/sequence values instead of crashing in `to_bytes`.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-38 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Finality is one more decidable validity rule, not transaction or
block validation. Still unchecked, as before: input existence
and value, signatures, duplicate inputs, output-value sum over
the money cap, relative locktimes (BIP 68, which need the spent
outputs' heights), coinbase maturity, block weight and script
validity. A presenter who shapes a plausible block and mines it
at the chain's difficulty still presents a minority fork, stopped
only by the verifier's own header source / most-work following,
as rounds 22–24 stated. None of this touches the legacy answer:
mail issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_anchor_tx_final_at` and
  its constants, finality check in
  `_verify_anchor_inclusion_detail`, `embed_anchor` refusal,
  builder locktime/sequence range validation, docstring
  passages.
- Tests: 1 new (future/exact height locktimes, time locktimes
  at/after the previous median including between median and raw
  stamp, and a far-future time locktime all reject as not final;
  locktime zero, passed height/time locktimes and the
  all-final-sequences form verify; time locktime without the
  median window rejects uncheckable; constructor and builder
  refusals). 141 → **142 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` round-38
  passage, test count; `proof-of-concept/README.md` passage and
  count.

## Sources

- This repo's own verifier (rounds 19/23/37) and the consensus
  finality rule it already relies on in pieces — BIP 113's
  median-time-past endpoint, already implemented here as
  `median_time_past` and used for F and A — applied to the anchor
  transaction's locktime; reproduced against the round-37 code
  directly (future-locked real anchor, honest branch, verified
  as included). No new external source was needed.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, Signet block-signing check, live
Signet issuance (environment-blocked: no synced node, no test
coins), short skews under the width cap, cap constants for
non-Bitcoin block intervals, remaining transaction-validity
checks (duplicate inputs, output sum, BIP 68), SMTP integration,
independent review.

## Resumo em português

A âncora que ainda não pode estar no seu bloco. A inclusão era
checada (branch, posição, OP_RETURN canônico), mas o locktime da
transação de âncora nunca era lido — reproduzido nesta rodada,
uma âncora real com locktime futuro de altura (inclusive
exatamente h_A) ou de tempo, com sequência não-final, verificava
como incluída num bloco que nenhum nó de consenso aceita
contendo-a. A forma sutil é o locktime de tempo depois do
median-time-past de h_A − 1 mas antes do carimbo bruto do bloco:
desde o BIP 113 o ponto final é a mediana, não o carimbo do
minerador — a mesma armadilha que o §8.3 já recusa para o tempo
da âncora. Agora a finality é checada nos dois caminhos de
âncora (emissão e recibo), locktime de tempo sem a janela de
mediana é rejeitado como não-checável, e o construtor se recusa
a modelar o bloco impossível. Limite honesto: é mais uma regra
de validade decidível, não validação de transação/bloco — fork
minoritário com forma plausível continua passando, como já dito.
Testes 141 → **142/142**, demo limpo.
