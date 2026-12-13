# Research Round 40 — 2026-12-13 — The Anchor Heavier Than Its Block

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 39 checked the anchor transaction's
intrinsic validity rules decidable from its bytes. This round adds
the one that is about size: weight.

## The trap: byte length is not weight

The strict parser (round 23) bounded a real anchor transaction at
4,000,000 bytes, on the reasoning that a block is at most
4,000,000 weight units (BIP 141). But byte length is not weight:
legacy bytes weigh 4x, witness bytes weigh 1x, and the whole
block — coinbase included — must fit under the cap. Reproduced
this round against the round-39 code: a legacy anchor transaction
of 1,000,108 bytes (weight 4,000,432, past the whole-block cap
before any coinbase is added), embedded with an honest Merkle
branch, verified as included in block h_A. The block it claims
cannot exist, however internally consistent the branch is — the
same class as rounds 34–39: every decidable rule the verifier
skips is a shape a fabricator can mint for free.

## What changed

- `parse_bitcoin_transaction` now reports `weight` — BIP 141
  weight, 3 × stripped size + total size (legacy: 4 × byte
  length; witness bytes weigh 1x).
- `_anchor_tx_intrinsically_valid` rejects an anchor weighing
  4,000,000 weight units or more, with a specific reason: a whole
  block is at most that and must also contain a coinbase, so the
  transaction fits in no block. Both anchor paths (issuance and
  receipt) share the inclusion check; `embed_anchor` refuses to
  construct it, as with rounds 37–39.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-40 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

The bound is the block cap itself, not cap-minus-coinbase (nor
cap-minus-header): an anchor just under 4,000,000 weight units
still verifies here although no real coinbase could share its
block. That is a stated remainder — tightening it needs the
minimum coinbase weight and header accounting pinned as spec
constants, and era rules (pre-SegWit blocks had a 1 MB serialized
limit) are likewise not modelled. Weight is also not block
validation: input existence/value, signatures, BIP 68 relative
locktimes and script validity remain unchecked, and a
plausible-shaped minority fork still passes, stopped only by the
verifier's own header source / most-work following (rounds
22–24). None of this touches the legacy answer: mail issued
outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `weight` in the parser
  result, `_MAX_BLOCK_WEIGHT`, weight check in
  `_anchor_tx_intrinsically_valid`, docstring/comment passages.
- Tests: 1 new (weight computed as 4 × bytes legacy and
  3 × stripped + total SegWit; anchor at exactly the cap, past
  it legacy, and past it witness-padded all reject with a weight
  reason and the constructor refuses each; just under the cap —
  including a nearly-4 MB SegWit anchor whose witness weighs 1x —
  still verifies). 143 → **144 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-40 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- BIP 141 (Segregated Witness): block weight limit of
  4,000,000 weight units and the weight formula
  (3 × stripped size + total size) the parser now applies.
- This repo's own verifier (rounds 23/37–39) — the parser's byte
  bound and the intrinsic-validity check it feeds; reproduced
  against the round-39 code directly (1,000,108-byte legacy
  anchor, honest branch, verified as included).

## What remains open

Cap-minus-coinbase/header tightening and pre-SegWit era size
rules, public-key identity binding and revocation (author,
recipient server, recipient client), canonicalization freeze for
real mail (MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following, Signet block-signing
check, live Signet issuance (environment-blocked: no synced
node, no test coins), short skews under the width cap, cap
constants for non-Bitcoin block intervals, remaining
context-dependent transaction-validity checks (input
existence/value, signatures, BIP 68), SMTP integration,
independent review.

## Resumo em português

A âncora mais pesada que o próprio bloco. O parser limitava a
transação âncora a 4.000.000 de bytes, mas comprimento em bytes
não é peso: bytes legacy pesam 4x, bytes de witness pesam 1x, e
o bloco inteiro — coinbase incluída — precisa caber no teto de
4.000.000 de unidades de peso (BIP 141). Reproduzido nesta
rodada: uma âncora legacy de 1.000.108 bytes (peso 4.000.432),
com branch honesto, verificava como incluída num bloco que não
pode existir. Agora o parser reporta o peso BIP 141 e a validade
intrínseca rejeita âncora com peso igual ou acima do teto, nos
dois caminhos (emissão e recibo), e o construtor se recusa a
modelá-la; uma âncora SegWit de quase 4 MB cujo witness pesa 1x
e fica abaixo do teto continua verificando. Limite honesto: o
limite é o próprio teto, não teto-menos-coinbase — âncora logo
abaixo do teto ainda verifica aqui, resíduo declarado. Testes
143 → **144/144**, demo limpo.
