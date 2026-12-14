# Research Round 72 — 2026-12-14 — Nested P2WSH WitnessScript Execution (BIP 141)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 69 matched a nested P2WSH
witnessScript to its program by SHA256 and stopped there; the
script itself was never read. This round reads its execution.

## Matching the hash is not executing the script

BIP 141's 32-byte version-0 rule does not end at the hash: the
witnessScript "is deserialized, and executed after normal script
evaluation with the remaining witness stack (≤ 520 bytes for each
stack item). The script must not fail, and result in exactly a
single TRUE on the stack." In the nested form both the script
and its initial stack are in hand — the program sits in the
scriptSig, the witness carries stack and script — so the whole
decidable reading rounds 45–66 built for scriptSigs applies,
with one difference: a scriptSig starts from an empty stack,
a witnessScript from the known witness items. That known start
also makes the final stack decidable whenever tracking follows
it to the end: any tracked depth other than one, or a single
known false, is not a single TRUE.

Reproduced this round against the round-71 code, each beside a
hash-matching nested program with an honest Merkle branch at
pinned mainnet height 900,030: OP_0, an empty script on an
empty stack, OP_1 OP_1, a stack item beside OP_1 (dirty final
stacks), OP_CAT, an executed OP_RETURN, an unbalanced OP_IF,
202 non-push operations, a 521-byte push inside the script,
OP_0 OP_VERIFY and an underflowing OP_DROP all verified as
included. Round 69's own still-verify list even carried the
stack-item-beside-OP_1 form; that fixture now consumes the item
(OP_DROP OP_1).

Two boundaries were kept deliberate. The legacy SIGHASH_SINGLE
bug (round 66) is not read inside a witnessScript: the BIP 143
sighash has no constant-1 case, so a strict-DER SIGHASH_SINGLE
signature there — even in an input past the outputs — still
verifies unread, pinned by test. And the 100-item witness-stack
cap sometimes quoted for P2WSH is relay policy, not consensus
(BIP 141's consensus caps are the 10,000-byte script and the
520-byte items, already read in round 69), so no item-count
rule was added; a stack too deep to clean up is caught only
where the tracked execution itself decides it.

## What changed

- `_script_sig_limit_violation` takes `initial_stack` (the known
  witness items; empty for a scriptSig) and
  `require_single_true`: the guaranteed-depth floor, the
  underflow ceiling and the known contents all start from that
  stack, and a fully tracked final stack that is not exactly a
  single TRUE rejects. A final stack tracking could not follow
  (unknown branch, unknown multisig count) claims nothing.
- `_witness_form_violation` threads the pinned era (strict DER,
  NULLDUMMY, CLTV, CSV) and the transaction fields in, and after
  the round-69 hash match runs that reading over the
  witnessScript. Both anchor paths inherit it, and
  `embed_anchor` refuses to construct the form.
- Round 69 test corrected: its with-stack still-verify form now
  consumes the stack item.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-72 passage and
  test count; proof-of-concept README passage and count.
- Tests 175 → **176/176**, demo clean.

## Honest limits

A plausible signature against a real-point key inside the
witnessScript still verifies unread: whether it verifies needs
the BIP 143 sighash, which reads the spent output's value.
Where tracking loses the stack — a branch testing an unknown
element, an unknown multisig count, OP_IFDUP on an unknown top —
the final-stack reading claims nothing, and only the
presence/limit failures still reject. The native form stays
unjudged (no program exposed), and nested future versions carry
no contents rule here. None of this touches the legacy answer:
mail issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 141 (Segregated Witness, consensus layer): a 32-byte
  version-0 program is P2WSH — witnessScript at most 10,000
  bytes, SHA256 matching the program, then executed with the
  remaining witness stack (each item at most 520 bytes); "the
  script must not fail, and result in exactly a single TRUE on
  the stack"; versions 1–16 carry no witness-stack size
  restriction (bitcoin.org/bip/141, consulted 2026-12-14).
- The 100-stack-item P2WSH cap is relay policy, not a BIP 141
  consensus limit — the consensus caps are the 10,000-byte
  witnessScript and 520-byte stack items (bitcoin-dev,
  segwit consensus/policy rules summary, consulted 2026-12-14).
- This repo's own verifier (round 71) — reproduced against it
  directly (the forms above, honest branches, all verified as
  included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys under any non-constant
sighash, branches testing unknown elements, unknown multisig
counts, values after `OP_IFDUP` on an unknown top or `OP_ROLL`
with an unknown index, non-DER signatures in later multisig
slots), witness contents of the native form and
version-specific witness rules (including any later version's
length/contents/era rules), non-canonical push encoding of a
nested program, BIP 68 relative lock-time satisfaction against
the spent output, P2SH/witness sigop terms and redeem/witness
script limits (need spent outputs), other chains' era/activation
rules, Signet block-signing check, public-key identity binding
and revocation (author, recipient server, recipient client),
canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures under a real sighash,
BIP 68), SMTP integration, independent review.

## Resumo em português

Execução do witnessScript P2WSH aninhado (BIP 141). A rodada 69
casava o witnessScript com o programa por SHA256 e parava aí; o
script nunca era lido. Mas o BIP 141 o executa com a pilha
restante da testemunha, e ele não pode falhar e precisa resultar
em exatamente um único TRUE. Na forma aninhada, script e pilha
inicial estão em mãos, então a leitura decidível das rodadas
45–66 se aplica inteira, partindo da pilha conhecida da
testemunha em vez da pilha vazia de um scriptSig — e a pilha
final rastreada decide o resultado. Reproduzido nesta rodada:
OP_0, script vazio sobre pilha vazia, OP_1 OP_1, item de pilha
ao lado de OP_1 (pilhas finais sujas; o fixture da rodada 69
carregava essa forma e agora consome o item), OP_CAT, OP_RETURN
executado, OP_IF desbalanceado, 202 operações, push de 521 bytes
dentro do script, OP_0 OP_VERIFY e OP_DROP com underflow
verificavam como incluídos a 900.030 pinado. Agora rejeitam nos
dois caminhos de âncora. Duas fronteiras deliberadas: o bug
legado SIGHASH_SINGLE não é lido aqui (o sighash BIP 143 não tem
caso de constante 1), e o teto de 100 itens de pilha do P2WSH é
política de retransmissão, não consenso, então nenhuma regra de
contagem foi adicionada. Testes 175 → **176/176**, demo limpo.
