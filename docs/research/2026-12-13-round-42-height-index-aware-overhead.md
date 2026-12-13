# Research Round 42 — 2026-12-13 — The Overhead Depends on Where the Anchor Sits

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 41 bounded the anchor at
cap-minus-overhead with era-independent floors and stated the
remainder plainly: the bound was sound but not tight at modern
heights, and it ignored the anchor's own position in the block.
This round closes that remainder.

## The trap: the floors move with height and index

Round 41's overhead (572 weight units beside a legacy anchor, 760
beside a SegWit one) assumed a 2-byte coinbase scriptSig, a 1-byte
transaction count, and no transactions besides coinbase and
anchor. None of those floors is the real one where a modern
anchor actually sits:

- **Height.** Since the BIP 34 enforcement height (227,931) the
  coinbase scriptSig must begin with the block height as a
  minimally encoded serialized CScript number — a length byte
  plus the height in little-endian including a sign bit. That is
  4 bytes at every height from 227,931 to 2^23 − 1, so the
  2-byte scriptSig floor no longer exists there: the coinbase
  floor rises by 8 weight units (legacy 248 → 256; with the
  BIP 141 witness commitment a SegWit anchor forces, 436 → 444),
  and the index-1 overhead becomes 580 / 768, not 572 / 760.
- **Index.** An anchor claimed at index *i* means the block holds
  at least *i* + 1 transactions. The transaction-count
  CompactSize widens past 252 transactions (3 bytes, then 5 past
  65,535, then 9), and each of the *i* − 1 transactions between
  coinbase and anchor weighs at least 240 weight units: the
  smallest transaction shape (one input, one output, empty
  scripts) is 60 stripped bytes, legacy weighs 4× that, and a
  SegWit form weighs more, never less.

Reproduced this round against the round-41 code, each with an
honest Merkle branch: a legacy anchor weighing 3,999,428 —
exactly round 41's cap-minus-572 — at height 900,026 verified as
included, although the smallest block that could contain it
weighs 8 units past the 4,000,000 cap; and a legacy anchor
weighing 3,999,420 at index 252 verified as included, although
the 251 transactions before it alone weigh at least 60,240 units
the bound never charged.

## What changed

- `_min_block_overhead_wu(segwit, height, index)`: header (320) +
  transaction count (4 per CompactSize byte, priced for at least
  index + 1 transactions) + coinbase floor for the height and
  anchor form (BIP 34 height push from 227,931; witness
  commitment when the anchor is SegWit) + 240 per transaction
  between coinbase and anchor. `_coinbase_min_scriptsig_len`
  derives the push length from the height, sign bit included;
  below the enforcement height the 2-byte era floor still
  applies.
- `_anchor_tx_intrinsically_valid` takes the claimed height and
  index; both anchor paths (issuance and receipt, which share
  the inclusion check) pass them, and `embed_anchor` validates
  the index before pricing the overhead and refuses to construct
  the excess, as with rounds 37–41.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-42 passage and
  test count; proof-of-concept README passage and count. The
  round-40/41 tests' honest forms moved to the height-aware
  bounds at their height (cap − 580 / cap − 768), where they
  still verify.

## Honest limits

The bound is now tight for the floors it models, but it is still
only a floor: a chain enforcing BIP 34 from genesis (Signet) at
low heights, pre-SegWit era size rules (a SegWit anchor before
SegWit activation), and any other floor-raising rule make it
looser, never unsound — stated remainders. Weight is also not
block validation: input existence/value, signatures, BIP 68
relative locktimes and script validity remain unchecked, and a
plausible-shaped minority fork still passes, stopped only by the
verifier's own header source / most-work following (rounds
22–24). None of this touches the legacy answer: mail issued
outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_BIP34_ENFORCEMENT_HEIGHT`
  / `_MIN_TX_WEIGHT_WU` constants, `_coinbase_min_scriptsig_len`,
  `_compact_size_width`, `_min_block_overhead_wu`, height/index
  parameters on `_anchor_tx_intrinsically_valid`, both call
  sites, index validation order in `embed_anchor`, docstring and
  comment passages.
- Tests: 1 new (round 41's bound rejecting at a modern height
  and verifying below the BIP 34 height, exactly cap − 580
  verifying at height 900,026, the 240-unit index step at
  index 2, and the reproduced index-252 anchor rejecting — each
  with the constructor refusing the excess); the round-40/41
  tests' bounds updated to the height-aware overhead.
  145 → **146 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-42 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- BIP 34 (Block v2, Height in Coinbase): the coinbase scriptSig
  begins with the height as a minimally encoded serialized
  CScript number — first byte is the number of bytes in the
  number (0x03 on mainnet until 2^23 − 1 blocks), following
  bytes little-endian including a sign bit; enforcement height
  227,931 (BIP 90 hardcoded thresholds).
- CompactSize encoding: 1 byte for values 0–252, 3 bytes for
  253–65,535, 5 for up to 2^32 − 1, 9 beyond; the block's
  transaction count uses it, as do the parser's own varints
  (round 23).
- BIP 141 (Segregated Witness): whole-block weight cap of
  4,000,000 weight units and the coinbase witness commitment
  (round 41).
- This repo's own verifier (rounds 37/40/41) — the coinbase-slot
  rule and the cap-minus-overhead bound it feeds; reproduced
  against the round-41 code directly (legacy weight 3,999,428 at
  height 900,026 and 3,999,420 at index 252, honest branches,
  both verified as included).

## What remains open

Pre-SegWit era size rules and Signet-from-genesis BIP 34 floors,
public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, Signet block-signing check, live
Signet issuance (environment-blocked: no synced node, no test
coins), short skews under the width cap, cap constants for
non-Bitcoin block intervals, remaining context-dependent
transaction-validity checks (input existence/value, signatures,
BIP 68), SMTP integration, independent review.

## Resumo em português

O overhead depende de onde a âncora está. Os pisos da rodada 41
eram mínimos independentes de era: scriptSig da coinbase de 2
bytes, contagem de transações de 1 byte e nenhuma outra transação
no bloco. Reproduzido nesta rodada: âncora legacy pesando
3.999.428 — exatamente o limite da rodada 41 — na altura 900.026
verificava como incluída, embora desde a altura de imposição do
BIP 34 (227.931) o scriptSig da coinbase precise começar com o
push da altura (4 bytes em alturas modernas; overhead 580/768 no
índice 1, não 572/760); e âncora pesando 3.999.420 no índice 252
verificava, embora as 251 transações antes dela pesem pelo menos
240 unidades cada e a contagem exija CompactSize de 3 bytes.
Agora o overhead é calculado a partir da altura e do índice
alegados, nos dois caminhos (emissão e recibo), e o construtor se
recusa a modelar o excesso; âncora exatamente no limite
dependente de altura/índice continua verificando, e o piso de 2
bytes pré-BIP-34 continua valendo abaixo da altura de imposição.
Limite honesto: continua sendo só um piso — regras que o elevam
(Signet desde a gênese, era pré-SegWit) deixam o limite mais
frouxo, nunca incorreto. Testes 145 → **146/146**, demo limpo.
