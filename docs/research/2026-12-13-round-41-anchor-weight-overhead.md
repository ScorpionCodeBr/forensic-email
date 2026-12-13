# Research Round 41 — 2026-12-13 — The Anchor That Leaves No Room for Its Block

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 40 bounded the anchor transaction at
the whole-block weight cap itself and stated the remainder
plainly: cap-minus-coinbase was not modelled. This round closes
that remainder.

## The trap: the anchor never sits alone in its block

The 4,000,000 weight-unit cap (BIP 141) is on the whole block,
whose base size includes the 80-byte header and the
transaction-count varint as well as the transactions — and round
37 already established the anchor never occupies the block alone:
index 0 is the coinbase's. So an anchor just under the cap still
describes a block that cannot exist. Reproduced this round
against the round-40 code: a legacy anchor weighing 3,999,996
weight units and a SegWit anchor weighing 3,999,984, each embedded
with an honest Merkle branch, verified as included in block h_A,
although the smallest block that could contain either weighs past
the cap once the header, the count and the coinbase are added.

The overhead floors are absolute minima, derived byte by byte:

- header: 80 base bytes × 4 = 320 weight units;
- transaction count: 1 base byte × 4 = 4;
- coinbase: the smallest legacy coinbase is 62 stripped bytes
  (version, input count, null outpoint, 2-byte minimum
  scriptSig, sequence, output count, one empty-script output,
  locktime) = 248;
- a SegWit anchor means the block contains witness data, so its
  coinbase must also carry the BIP 141 witness commitment: the
  smallest such coinbase is 100 stripped bytes plus marker/flag
  and the 32-byte witness reserved value, weight 436.

Overhead is therefore 572 weight units beside a legacy anchor
and 760 beside a SegWit one; the anchor bounds are 3,999,428 and
3,999,240 respectively.

## What changed

- `_MIN_BLOCK_OVERHEAD_WU` / `_MIN_BLOCK_OVERHEAD_SEGWIT_WU`
  constants with the byte-by-byte derivation in comments.
- `_anchor_tx_intrinsically_valid` rejects an anchor weighing
  more than cap-minus-overhead for its form, with a specific
  reason naming the overhead. Both anchor paths (issuance and
  receipt) share the inclusion check; `embed_anchor` refuses to
  construct it, as with rounds 37–40.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-41 passage and
  test count; proof-of-concept README passage and count. The
  round-40 test's "just under the cap" forms moved to exactly
  cap-minus-overhead, where they still verify.

## Honest limits

The floors are era-independent minima, so the bound is sound but
not tight: at modern heights the BIP 34 height push and
minimum-transaction-size rules raise the real coinbase floor,
and a block whose transaction count needs a wider varint carries
more overhead still — an anchor between the true modern bound
and this one still verifies here, a stated remainder. Weight is
also not block validation: input existence/value, signatures,
BIP 68 relative locktimes and script validity remain unchecked,
and a plausible-shaped minority fork still passes, stopped only
by the verifier's own header source / most-work following
(rounds 22–24). None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: overhead constants,
  cap-minus-overhead check in `_anchor_tx_intrinsically_valid`,
  docstring/comment passages.
- Tests: 1 new (one legacy byte past cap-minus-overhead, the
  reproduced cap−4 legacy anchor, a SegWit anchor one unit past
  its larger overhead bound, and a SegWit anchor at the legacy
  bound — which fits only if the witness commitment is forgotten
  — all reject with a weight reason and the constructor refuses
  each); the round-40 test's honest forms now sit exactly at
  cap-minus-overhead and still verify, including a nearly-4 MB
  SegWit anchor. 144 → **145 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-41 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- BIP 141 (Segregated Witness): block weight is base size × 3 +
  total size over the whole block serialization — header,
  transaction count and transactions — capped at 4,000,000
  weight units; a block containing witness data requires the
  coinbase witness commitment (38-byte OP_RETURN script) and the
  32-byte witness reserved value in the coinbase input.
- Coinbase scriptSig length 2–100 bytes (the original consensus
  rule the parser already applied to a coinbase-shaped
  transaction), giving the 62-byte stripped coinbase floor.
- This repo's own verifier (rounds 37/40) — the coinbase-slot
  rule and the cap bound it feeds; reproduced against the
  round-40 code directly (legacy weight 3,999,996 and SegWit
  weight 3,999,984, honest branches, both verified as included).

## What remains open

Height-aware overhead tightening (BIP 34 / minimum-size floors)
and pre-SegWit era size rules, public-key identity binding and
revocation (author, recipient server, recipient client),
canonicalization freeze for real mail (MIME/encodings/
encoded-words), algorithm agility for long-term archives,
most-work following, Signet block-signing check, live Signet
issuance (environment-blocked: no synced node, no test coins),
short skews under the width cap, cap constants for non-Bitcoin
block intervals, remaining context-dependent
transaction-validity checks (input existence/value, signatures,
BIP 68), SMTP integration, independent review.

## Resumo em português

A âncora que não deixa espaço para o próprio bloco. A rodada 40
limitava a âncora ao teto do bloco inteiro e declarou o resíduo:
teto-menos-coinbase não era modelado. O teto de 4.000.000 de
unidades de peso (BIP 141) vale para o bloco inteiro, cuja base
inclui o cabeçalho de 80 bytes e a contagem de transações — e a
âncora nunca ocupa o bloco sozinha (rodada 37: o índice 0 é da
coinbase). Reproduzido nesta rodada: âncora legacy pesando
3.999.996 e âncora SegWit pesando 3.999.984, com branches
honestos, verificavam como incluídas em blocos que
necessariamente pesam acima do teto. Agora o limite é
teto-menos-overhead: cabeçalho 320 + contagem 4 + coinbase
mínima 248 = 572 ao lado de âncora legacy, e 760 ao lado de
âncora SegWit (a coinbase precisa carregar o compromisso de
witness, peso mínimo 436), nos dois caminhos (emissão e recibo),
e o construtor se recusa a modelar o excesso; âncora exatamente
em teto-menos-overhead continua verificando. Limite honesto: os
pisos são mínimos independentes de era — o limite é sólido, mas
não justo em alturas modernas, resíduo declarado. Testes 144 →
**145/145**, demo limpo.
