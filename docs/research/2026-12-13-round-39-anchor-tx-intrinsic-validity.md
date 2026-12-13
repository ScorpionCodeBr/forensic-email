# Research Round 39 — 2026-12-13 — The Anchor That Spends the Same Coin Twice

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 38 checked whether the anchor
transaction could be in its claimed block yet (finality). This
round checks whether it could be in any block at all.

## The trap: included, but intrinsically invalid

Some consensus validity rules need no UTXO set and no context —
they are decidable from the transaction bytes alone. The parser
(range-checked each output value, round 23) and the inclusion
check (branch, position, finality) never applied them.
Reproduced this round against the round-38 code, all verifying
as included in block h_A with honest branches:

- the same outpoint spent twice in one transaction (duplicate
  input);
- outputs each individually inside the money range but summing
  past the money cap (the parser checked each value, never
  their sum);
- a null outpoint input — zero previous txid, or vout
  0xFFFFFFFF — a form only a coinbase may carry, and an anchor
  is never a coinbase (round 23), including hidden among honest
  inputs.

Same class as rounds 34–38: evidence shaped like a block no
consensus node accepts must not verify, however internally
consistent. The pattern is now explicit: every decidable rule
the verifier skips is a shape a fabricator can mint for free,
because shaping bytes costs nothing and only the rules actually
checked constrain the shape.

## What changed

- `_anchor_tx_intrinsically_valid` implements the three
  context-free rules with specific rejection reasons.
- `_verify_anchor_inclusion_detail` applies it to every real
  anchor transaction, issuance and receipt anchors alike
  (shared inclusion path), before the finality check. The
  simulated stand-in carries no inputs or outputs and is
  unaffected; production already rejects it under
  `require_real_tx`.
- `embed_anchor` refuses to construct an intrinsically invalid
  anchor, as it already refused index 0 (round 37) and a
  non-final transaction (round 38).
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-39 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Intrinsic validity is the decidable-from-bytes subset, not
transaction validation. Still unchecked, as before, because
they need context this verifier does not have: input existence
and value, signatures, relative locktimes (BIP 68, which need
the spent outputs' heights), coinbase maturity, block weight
and script validity. A presenter who shapes a plausible block
and mines it at the chain's difficulty still presents a
minority fork, stopped only by the verifier's own header
source / most-work following, as rounds 22–24 stated. None of
this touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`:
  `_anchor_tx_intrinsically_valid`, intrinsic check in
  `_verify_anchor_inclusion_detail`, `embed_anchor` refusal,
  docstring passages.
- Tests: 1 new (duplicate input, output sum one satoshi past
  the cap, null outpoint in both forms and hidden among honest
  inputs all reject with specific reasons and the constructor
  refuses each; distinct inputs — same prev txid, different
  vout — and outputs summing to exactly the cap still verify).
  142 → **143 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-39 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- This repo's own verifier (rounds 23/37/38) and the
  context-free consensus validity rules it already relies on
  in pieces — the money cap the parser applied per-output,
  the coinbase form round 23 refused as an anchor — applied
  to the whole transaction; reproduced against the round-38
  code directly (each invalid form, honest branch, verified
  as included). No new external source was needed.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real
mail (MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following, Signet block-signing
check, live Signet issuance (environment-blocked: no synced
node, no test coins), short skews under the width cap, cap
constants for non-Bitcoin block intervals, remaining
context-dependent transaction-validity checks (input
existence/value, signatures, BIP 68), SMTP integration,
independent review.

## Resumo em português

A âncora que gasta a mesma moeda duas vezes. Algumas regras de
validade de consenso não precisam de conjunto UTXO nem de
contexto — são decidíveis só pelos bytes da transação — e
nenhuma era aplicada: reproduzido nesta rodada, uma âncora
real gastando o mesmo outpoint duas vezes, uma cujas saídas
somam além do teto monetário (cada saída dentro da faixa, a
soma nunca checada) e formas com outpoint nulo (txid anterior
zero ou vout 0xFFFFFFFF, forma só da coinbase) verificavam
como incluídas com branch honesto, num bloco que nenhum nó de
consenso aceita contendo-as. Agora as três regras são checadas
nos dois caminhos de âncora (emissão e recibo), com motivos
específicos, e o construtor se recusa a modelar o bloco
impossível. Limite honesto: é o subconjunto decidível pelos
bytes, não validação de transação — existência/valor dos
inputs, assinaturas e BIP 68 continuam fora, e fork
minoritário com forma plausível continua passando, como já
dito. Testes 142 → **143/143**, demo limpo.
