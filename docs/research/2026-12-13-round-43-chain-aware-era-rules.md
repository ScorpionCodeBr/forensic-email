# Research Round 43 — 2026-12-13 — Era Rules Belong to the Pinned Chain

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 42 priced the block overhead from the
anchor's height and index and stated the remainders plainly:
pre-SegWit era rules and Signet-from-genesis BIP 34 floors. This
round closes both.

## The trap: the floors are chain rules, and the label is a claim

Rounds 41–42 priced one era's floors for every chain. Two
impossible blocks verified as included, each with an honest
Merkle branch, reproduced this round against the round-42 code:

- **SegWit before activation.** A small SegWit-serialized anchor
  claimed at mainnet height 481,823 verified as included. SegWit
  (BIPs 141/143/144) activated on mainnet at height 481,824; one
  block earlier the marker/flag form did not exist and no node
  of that era accepts it in that block.
- **Signet floors.** A legacy anchor weighing 3,999,428
  (cap − 572, the mainnet pre-BIP-34 bound) at Signet height
  100,026 verified as included. Signet enforces BIP 34
  immediately after genesis, so the coinbase scriptSig there
  starts with a 4-byte height push, and BIP 325 requires a
  BIP 141 witness commitment in *every* block's coinbase,
  legacy anchor or not. The overhead at that height is 768
  weight units, not 572: the smallest Signet block containing
  that anchor weighs 196 units past the 4,000,000 cap.

The subtlety is where the era comes from. Chain identity is the
verifier's to pin (`expected_chain`, round 24); the bundle's own
chain name is an assertion. Reading era rules from the bundle's
label would let a presenter relabel a pre-activation mainnet
anchor "signet" to relax activation, or borrow Signet's floors
for a mainnet claim. So the rules below read only the
verifier-pinned chain — and the constructor's own `chain_name`
in `embed_anchor`, which is the issuer stating what it built.
Unpinned, only era-independent rules apply: identity unchecked
means era unchecked, reported as such upstream, never assumed.

## What changed

- `_SEGWIT_ACTIVATION_HEIGHT = 481_824`. On the pinned mainnet
  (`expected_chain == "bitcoin"`), a SegWit anchor below that
  height rejects with the activation reason; a SegWit anchor
  with no integer height on the pinned mainnet rejects as
  uncheckable.
- `_coinbase_min_scriptsig_len(height, chain_name)`: on Signet
  the BIP 34 height push is charged at every height (heights
  1–16 push a single OP_1..OP_16 byte, still under the 2-byte
  scriptSig minimum, so the floor only rises from height 128).
- `_min_block_overhead_wu(..., chain_name)`: the coinbase
  carries the witness commitment when the anchor is SegWit —
  and on Signet always. At Signet height 100 the overhead is
  760; at 100,026 it is 768.
- `_anchor_tx_intrinsically_valid(..., chain_name)`,
  `_verify_anchor_inclusion_detail(..., expected_chain)` and
  `verify_anchor_inclusion(..., expected_chain)` thread the
  pinned chain through; both anchor paths (issuance and
  receipt, which share the inclusion check) pass the bundle
  verifier's `expected_chain`, and `embed_anchor` passes its
  own `chain_name` and refuses to construct either excess.
  A malformed `expected_chain` is verifier configuration and
  raises, as in `verify_issuance_window`.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-43 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

The block-signing solution BIP 325 appends to the Signet
commitment is not charged: a custom signet may carry an empty
solution, so charging it would overstate the floor — the bound
stays a floor, never a claim of block validity, and Signet
block-signing validation remains open. Other chains' era rules
(testnet variants and their own activation heights) are not
modelled: a pinned name other than "bitcoin"/"signet" gets the
era-independent bound plus the mainnet BIP 34 floor, stated
here rather than silently generalised. Weight and era are still
not block validation: input existence/value, signatures, BIP 68
relative locktimes and script validity remain unchecked, and a
plausible-shaped minority fork still passes, stopped only by
the verifier's own header source / most-work following (rounds
22–24). None of this touches the legacy answer: mail issued
outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_SEGWIT_ACTIVATION_HEIGHT`,
  chain-aware `_coinbase_min_scriptsig_len` /
  `_min_block_overhead_wu` / `_anchor_tx_intrinsically_valid`,
  `expected_chain` on the inclusion detail and its public
  wrapper, both bundle-verifier call sites, `embed_anchor`,
  docstring and comment passages.
- Tests: 1 new (SegWit at 481,823 rejecting pinned to mainnet
  even relabelled "signet", verifying at 481,824, pinned to
  Signet, and unpinned; cap − 572 legacy at Signet 100,026
  rejecting with the 768 overhead named, exactly cap − 768
  verifying, the same anchor verifying pinned to mainnet;
  cap − 756 / cap − 760 at Signet height 100; constructor
  refusing each excess). 146 → **147 tests, all passing**;
  demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-43 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- BIP 141 (Segregated Witness, consensus layer), BIP 143 and
  BIP 144: mainnet deployment by BIP 9 version bits, activated
  at height 481,824 — the first height whose blocks may carry
  witness data in the marker/flag form.
- BIP 34 (Block v2, Height in Coinbase): height as the first
  scriptSig item, minimally encoded; new chains such as Signet
  enforce the rule immediately after genesis, heights 1–16
  encoded as the single byte OP_1..OP_16, coinbase scriptSig
  minimum still two bytes, genesis exempt. Mainnet enforcement
  height 227,931 (round 42).
- BIP 325 (Signet): every block must carry a BIP 141 witness
  commitment in the coinbase transaction, whose optional data
  carries the block-signing solution.
- This repo's own verifier (rounds 24/41/42) — the pinned-chain
  discipline and the cap-minus-overhead bound the era floors
  feed; reproduced against the round-42 code directly (SegWit
  anchor at height 481,823 and legacy anchor weighing
  3,999,428 at Signet height 100,026, honest branches, both
  verified as included).

## What remains open

Other chains' era/activation rules, Signet block-signing check,
public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures, BIP 68), SMTP
integration, independent review.

## Resumo em português

As regras de era pertencem à cadeia fixada pelo verificador.
As rodadas 41–42 precificavam os pisos de uma só era para toda
cadeia. Reproduzido nesta rodada: uma âncora SegWit na altura
481.823 da mainnet — um bloco antes da ativação do SegWit
(481.824) — verificava como incluída; e uma âncora legacy
pesando teto − 572 na altura 100.026 da Signet verificava,
embora a Signet imponha o BIP 34 desde a gênese e o BIP 325
exija compromisso de testemunha BIP 141 em todo bloco (overhead
768 ali, não 572; o menor bloco Signet que a contém passa 196
unidades do teto). Agora as regras de era são lidas da cadeia
fixada pelo verificador (`expected_chain`), nunca do nome que o
pacote afirma: renomear o pacote nem relaxa a ativação nem toma
emprestados os pisos da Signet, nos dois caminhos (emissão e
recibo), e o construtor se recusa a modelar o excesso. Âncora
exatamente no limite dependente da cadeia continua verificando;
identidade não fixada deixa a era não verificada, reportada como
tal. Limite honesto: a solução de assinatura de bloco da Signet
não é cobrada (uma signet customizada pode ter solução vazia) e
regras de era de outras cadeias não são modeladas. Testes
146 → **147/147**, demo limpo.
