# Research Round 44 — 2026-12-13 — The Anchor Must Fit the Block's Sigop Budget

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 40–43 capped the anchor by block
weight (cap, cap-minus-overhead, height/index-aware,
chain-aware). Weight is not the only whole-block budget.

## The trap: a light anchor can still bust the block

A block's signature-operation cost is capped at 80,000 weighted
units (`MAX_BLOCK_SIGOPS_COST`; before SegWit the same bound
read as 20,000 legacy sigops, and SegWit scaled it by the
witness factor 4 alongside block weight). The cost has three
terms: legacy (the transaction's own input scriptSigs and
output scriptPubKeys), P2SH (the redeem script an input
pushes), and witness (the witness program an input spends).
The last two read the outputs the inputs spend, which a bundle
does not carry — but the legacy term is decidable from the
anchor's own bytes, and every other term, the coinbase and
the other transactions only add. So the legacy term is a
floor on the containing block's cost: past 80,000, no block
contains the anchor, in any era, however light it weighs.

Counting rules for the legacy term: `OP_CHECKSIG` and
`OP_CHECKSIGVERIFY` count 1 each; `OP_CHECKMULTISIG` and
`OP_CHECKMULTISIGVERIFY` count a flat 20 — the legacy count
is deliberately not the accurate per-key count (that applies
to P2SH redeem and witness scripts), so `OP_1 OP_CHECKMULTISIG`
still counts 20. Each legacy sigop costs 4. Bytes inside a
data push are payload, not opcodes, and never count; a
truncated push ends the count where a script parser stops
reading opcodes.

Reproduced this round against the round-43 code, each with an
honest Merkle branch: an anchor whose change script carries
20,001 `OP_CHECKSIG` bytes (legacy cost 80,004; weight only
80,424 WU, nowhere near the weight cap) and one carrying
1,001 `OP_CHECKMULTISIG` bytes (20,020 sigops, cost 80,080)
both verified as included — in blocks whose sigop budget
either transaction alone exceeds.

## What changed

- `_legacy_sigop_count(script)`: walks opcodes, skipping
  direct pushes and `OP_PUSHDATA1/2/4` payloads; a truncated
  push ends the count. CHECKSIG forms count 1, CHECKMULTISIG
  forms the flat legacy 20.
- `_anchor_tx_intrinsically_valid` sums the legacy count over
  the anchor's input scriptSigs and output scriptPubKeys and
  rejects when `4 × count > 80,000`, naming the count, the
  cost and the cap. Both anchor paths (issuance and receipt,
  which share the inclusion check) inherit it, and
  `embed_anchor` refuses to construct the excess.
- An anchor exactly at the budget (20,000 legacy sigops, or
  1,000 CHECKMULTISIG) still verifies: the bound is the cap
  itself, not cap-minus-something — the coinbase and other
  transactions may legitimately carry zero sigops, so no
  overhead is charged here (unlike weight, rounds 41–43,
  where header and coinbase have nonzero minimum weight).
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-44 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Only the legacy term is charged — a floor, never the block's
actual cost. The P2SH and witness terms need the spent
outputs, which the verifier does not have, so an anchor under
the legacy floor can still bust the budget through its redeem
or witness scripts; that remains unchecked, like input
existence/value, signatures and BIP 68. Tapscript's per-input
budget (BIP 342) does not change the legacy term: it governs
witness spends, which this round does not count. Weight,
era and sigops together are still not block validation, and
a plausible-shaped minority fork still passes, stopped only
by the verifier's own header source / most-work following
(rounds 22–24). None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_MAX_BLOCK_SIGOPS_COST`,
  opcode constants, `_legacy_sigop_count`, the sigop check in
  `_anchor_tx_intrinsically_valid`, docstring and comment
  passages.
- Tests: 1 new (20,001 OP_CHECKSIG in the change script
  rejecting with cost 80,004 named, exactly 20,000 verifying;
  1,001 `OP_1 OP_CHECKMULTISIG` rejecting, 1,000
  OP_CHECKMULTISIG verifying; 20,001 OP_CHECKSIGVERIFY in the
  scriptSig rejecting; the same bytes as push payload and
  behind a truncated push verifying; constructor refusing
  the excess). 147 → **148 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-44 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- BIP 141 (Segregated Witness, consensus layer): sigop
  accounting scaled with block weight — legacy/P2SH sigops
  cost 4, witness sigops cost 1, block cap 80,000
  (`MAX_BLOCK_SIGOPS_COST`), carrying forward the pre-SegWit
  20,000-sigop block limit.
- Legacy counting (`CScript::GetSigOpCount` without the
  accurate flag, as `GetLegacySigOpCount` calls it):
  CHECKSIG/CHECKSIGVERIFY count 1, CHECKMULTISIG/
  CHECKMULTISIGVERIFY count a flat 20
  (`MAX_PUBKEYS_PER_MULTISIG`); the accurate per-key count
  applies only to P2SH redeem and witness scripts, which
  read the spent output. `GetTransactionSigOpCost` sums the
  legacy, P2SH and witness terms; block validation rejects
  a total past the cap.
- BIP 342 (Tapscript): per-input sigop budget for Taproot
  script-path spends, replacing the block-wide cap for those
  inputs only — the legacy term is unaffected.
- This repo's own verifier (rounds 40–43) — the whole-block
  budget discipline the sigop floor joins; reproduced against
  the round-43 code directly (20,001 OP_CHECKSIG and 1,001
  OP_CHECKMULTISIG change scripts, honest branches, both
  verified as included).

## What remains open

P2SH/witness sigop terms (need spent outputs), other chains'
era/activation rules, Signet block-signing check, public-key
identity binding and revocation (author, recipient server,
recipient client), canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin
block intervals, remaining context-dependent
transaction-validity checks (input existence/value,
signatures, BIP 68), SMTP integration, independent review.

## Resumo em português

A âncora precisa caber no orçamento de sigops do bloco. As
rodadas 40–43 limitaram a âncora pelo peso do bloco, mas peso
não é o único orçamento: o custo de operações de assinatura
de um bloco é no máximo 80.000 unidades ponderadas (antes do
SegWit, 20.000 sigops legacy). O termo legacy — OP_CHECKSIG e
sua forma VERIFY valendo 1, OP_CHECKMULTISIG e sua forma
VERIFY valendo 20 fixos (a contagem legacy não é a contagem
precisa por chave, que vale para scripts P2SH/witness), nos
scriptSigs e scriptPubKeys da própria âncora, com custo x4 —
é decidível dos bytes e é um piso do custo do bloco, pois os
termos P2SH/witness, a coinbase e as outras transações só
somam. Reproduzido nesta rodada: uma âncora com 20.001
OP_CHECKSIG no script de troco (custo legacy 80.004, peso de
só 80.424 WU) e outra com 1.001 OP_CHECKMULTISIG (custo
80.080) verificavam como incluídas, embora qualquer uma
sozinha estoure o orçamento do bloco inteiro. Agora o excesso
rejeita nos dois caminhos (emissão e recibo) e o construtor se
recusa a modelá-lo; âncora exatamente no orçamento (20.000
sigops legacy) continua verificando, e bytes dentro de push
de dados nunca contam. Limite honesto: só o termo legacy é
cobrado — os termos P2SH/witness precisam das saídas gastas,
que o verificador não tem. Testes 147 → **148/148**, demo
limpo.
