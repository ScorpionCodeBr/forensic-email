# Research Round 37 — 2026-12-13 — The Anchor in the Coinbase Slot

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 19 added anchor inclusion, round 23
the real anchor transaction (a coinbase is never an anchor), and
the inclusion index is checked against the Merkle branch. This
round audits the position itself, not its description.

## The trap: truthful claim, impossible position

`_verify_anchor_inclusion_detail` checked that the stated index
is the position the branch describes — bit *i* of the index says
whether the sibling at level *i* sits on the left. That catches a
lie about position (the existing test relabels an honest index-1
anchor as index 0 and rejects). It does not catch a truthful
claim to a position an anchor cannot occupy: index 0, the
coinbase slot. The first transaction in every block is the
coinbase, and this verifier already refuses a coinbase as the
anchor transaction — so an anchor at index 0 is a block with no
coinbase, which no consensus node accepts.

Reproduced this round against the round-36 code:
`embed_anchor(..., index=0)` placed the anchor before the
simulated coinbase with an honest branch, and
`verify_anchor_inclusion` returned ok. The extreme form is the
single-transaction block: empty branch, header Merkle root equal
to the anchor txid itself — inclusion "proven" by identity, in a
block that cannot exist. A presenter mining a minority fork
(already the honest limit of rounds 22–24/36) still had to shape
the anchor block like a block; this let the shape itself be
impossible while every inclusion flag reported checked. Same
class as rounds 34–36: evidence shaped like a chain or block no
node would accept must not verify, however internally consistent.

## What changed

- `_verify_anchor_inclusion_detail` rejects index 0 with a
  coinbase-slot reason, after the index/branch consistency
  check. This covers both the issuance anchor and the receipt
  anchor, which share the inclusion path.
- `embed_anchor` refuses to construct index 0: the honest
  constructor no longer models the impossible block.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-37 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

This checks one block-shape rule that is decidable from the
branch alone. It is not block validation: transaction count,
block weight, duplicate-txid mutation (the odd-duplication
ambiguity in the tx Merkle tree), witness commitment and script
validity remain unchecked — a presenter who shapes a plausible
block and mines it at the chain's difficulty still presents a
minority fork, stopped only by the verifier's own header source
/ most-work following, as rounds 22–24 already stated. None of
this touches the legacy answer: mail issued outside the protocol
still carries nothing in its artifacts showing the operator did
not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: index-0 rejection in
  `_verify_anchor_inclusion_detail`, `embed_anchor` index range
  now 1..len(others), docstring passages.
- Tests: 1 new (stand-in anchor at index 0 rejects, real anchor
  as a block's only transaction rejects under
  `require_real_tx`, honest coinbase-first index-1 anchor
  verifies, constructor refuses index 0). 140 → **141 tests, all
  passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` round-37
  passage, test count; `proof-of-concept/README.md` passage and
  count.

## Sources

- This repo's own verifier (rounds 19/23) and the consensus rule
  it already encodes — a coinbase transaction is never an anchor
  (round 23) — applied to the position the anchor claims;
  reproduced against the round-36 code directly (anchor embedded
  at index 0, honest branch, verified as included). No new
  external source was needed: the first transaction in a block
  being the coinbase is the same rule round 23's coinbase
  rejection rests on.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, Signet block-signing check, live
Signet issuance (environment-blocked: no synced node, no test
coins), short skews under the width cap, cap constants for
non-Bitcoin block intervals, SMTP integration, independent review.

## Resumo em português

A âncora no lugar da coinbase. O índice de inclusão era checado
contra o branch (uma mentira sobre a posição é rejeitada), mas
uma reivindicação verdadeira de uma posição impossível passava —
reproduzido nesta rodada, uma âncora embutida no índice 0, com
branch honesto, verificava como incluída. O índice 0 é o lugar da
coinbase em todo bloco e uma âncora nunca é coinbase (rodada 23),
então isso é um bloco sem coinbase, que nenhum nó de consenso
aceita — inclusive a forma extrema, bloco de uma só transação com
branch vazio. Agora o índice 0 é rejeitado na inclusão (âncora de
emissão e de recibo, mesmo caminho) e o construtor se recusa a
modelar esse bloco. Limite honesto: é uma regra de forma de bloco
decidível a partir do branch, não validação de bloco — quem minerar
um fork minoritário com forma plausível continua passando, como já
dito. Testes 140 → **141/141**, demo limpo.
