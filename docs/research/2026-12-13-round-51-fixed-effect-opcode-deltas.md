# Research Round 51 — 2026-12-13 — Fixed-Effect Opcode Deltas in the Guaranteed Depth

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 50's honest limits recorded the
remainder this round closes: arithmetic, logic, hash and signature
opcodes also have fixed or bounded net effects and still reset the
guaranteed-depth floor.

## Fixed net effects, priced instead of reset

Every remaining defined opcode except the multisignature forms
changes the combined main-plus-alt count by a fixed amount whenever
it succeeds, and the floor is conditional on success (a bad operand,
a false `OP_VERIFY`, or a signature check that must hold failing,
fails execution — invalid anyway). So the floor prices them:

- unchanged: the unary forms (`OP_1ADD` / `OP_1SUB` / `OP_NEGATE` /
  `OP_ABS` / `OP_NOT` / `OP_0NOTEQUAL`), the five hash forms
  (`OP_RIPEMD160` / `OP_SHA1` / `OP_SHA256` / `OP_HASH160` /
  `OP_HASH256`), `OP_CODESEPARATOR`, `OP_NOP1` and
  `OP_NOP4`..`OP_NOP10`, and the timelock forms
  `OP_CHECKLOCKTIMEVERIFY` / `OP_CHECKSEQUENCEVERIFY`, which only
  peek at the top element (and are no-ops where their check is not
  enabled — either way the count does not move);
- −1: the binary forms (`OP_ADD` / `OP_SUB`, `OP_BOOLAND` /
  `OP_BOOLOR`, `OP_NUMEQUAL`, `OP_NUMNOTEQUAL`, the comparisons,
  `OP_MIN` / `OP_MAX`, `OP_EQUAL`), `OP_VERIFY` and `OP_CHECKSIG`;
- −2: the VERIFY pairs (`OP_EQUALVERIFY` / `OP_NUMEQUALVERIFY` /
  `OP_CHECKSIGVERIFY`) and `OP_WITHIN` (three in, one out).

`OP_CHECKMULTISIG` and `OP_CHECKMULTISIGVERIFY` stay unmodelled:
how much they pop is read off the stack (the signature and key
counts), so no positive depth is guaranteed across them and the
floor still resets there. The floor stays sound, not complete.
Growth inside a conditional may never execute, a depth only
`OP_CHECKMULTISIG` completes, and bytes in a push payload or in the
change output's `scriptPubKey` still verify; exactly 1,000 through
the same opcodes, including the shrinking forms making room, still
verifies.

Reproduced this round against the round-50 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries 1,000
pushes then `OP_SHA256`, `OP_1ADD`, `OP_CODESEPARATOR` or
`OP_CHECKLOCKTIMEVERIFY` then one more push, 1,000 then `OP_ADD`,
`OP_EQUAL` or `OP_CHECKSIG` then two pushes, and 1,000 then
`OP_WITHIN` then three pushes each verified as included — in blocks
whose validation fails on that input.

## What changed

- `_FIXED_EFFECT_OPCODE_DELTAS` (opcode → guaranteed net delta) and
  its use in `_script_sig_limit_violation`; comment block,
  docstrings and the intrinsic-validity / constructor comments now
  span rounds 39–51.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the excess. Rounds 49–50's test example of an
  unmodelled opcode moved from `OP_EQUAL` (now priced) to
  `OP_CHECKMULTISIG`.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-51 passage and test
  count; proof-of-concept README passage and count.

## Honest limits

Executed branches, stack truth and underflow, undefined opcodes
(including the tapscript-only forms, which are not valid in a
`scriptSig` position), signatures and the P2SH redeem / witness
scripts still need fuller execution against the spent output, which
the bundle does not carry; the P2SH / witness sigop terms remain
unchecked (round 44). None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`:
  `_FIXED_EFFECT_OPCODE_DELTAS`, the priced branch in
  `_script_sig_limit_violation`, docstring and comment passages.
- Tests: 1 new (each guaranteed excess rejecting named as the
  stack limit — every unchanged, −1 and −2 family; constructor
  refusing; exactly-at-limit, conditional growth,
  `OP_CHECKMULTISIG`-completed depth and change-script shapes
  still verifying), rounds 49–50's unmodelled example updated.
  154 → **155 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` round-51
  passage, test count; `proof-of-concept/README.md` passage and
  count.

## Sources

- Opcode values and stack effects for the priced forms —
  `OP_VERIFY` 0x69, `OP_EQUAL` 0x87 through `OP_WITHIN` 0xa5,
  the hash forms 0xa6–0xaa, `OP_CODESEPARATOR` 0xab,
  `OP_CHECKSIG` 0xac / `OP_CHECKSIGVERIFY` 0xad, and
  `OP_NOP1` 0xb0 through `OP_NOP10` 0xb9 with the timelock
  peeks at 0xb1 / 0xb2 (script opcode references, consulted
  2026-12-13).
- Stack limit: `MAX_STACK_SIZE` is 1,000 elements on the main and
  alt stacks combined, checked during execution (script execution
  references, consulted 2026-12-13).
- This repo's own verifier (round 50) — the guaranteed-depth floor
  this extends; reproduced against the round-50 code directly
  (1,000 pushes + `OP_SHA256` / `OP_1ADD` / `OP_CODESEPARATOR` /
  `OP_CHECKLOCKTIMEVERIFY` + push, 1,000 + `OP_ADD` / `OP_EQUAL` /
  `OP_CHECKSIG` + two pushes, 1,000 + `OP_WITHIN` + three pushes,
  honest branches, all verified as included).

## What remains open

Script execution itself (signatures, stack truth and underflow,
executed branches, undefined opcodes), P2SH/witness sigop terms
and redeem/witness script limits (need spent outputs), other
chains' era/activation rules, Signet block-signing check,
public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short skews
under the width cap, cap constants for non-Bitcoin block
intervals, remaining context-dependent transaction-validity checks
(input existence/value, signatures, BIP 68), SMTP integration,
independent review.

## Resumo em português

Deltas dos opcodes de efeito fixo na profundidade garantida. A
rodada 50 precificava o piso com pushes e opcodes de manipulação de
pilha; os opcodes aritméticos, lógicos, de hash e de assinatura,
também de efeito líquido fixo, ainda zeravam a garantia. Agora o
piso precifica todos eles: formas unárias e de hash,
OP_CODESEPARATOR, OP_NOP1 / OP_NOP4..OP_NOP10 e as espiadas de
timelock sem mudança; formas binárias, OP_VERIFY e OP_CHECKSIG −1;
pares VERIFY e OP_WITHIN −2 — sempre que o opcode tem sucesso, e
falha já é inválida de qualquer forma. OP_CHECKMULTISIG continua
não modelado, porque a contagem de pops é lida da pilha. O piso
continua sólido, não completo: crescimento dentro de condicional,
profundidade que só OP_CHECKMULTISIG completa e as mesmas formas
no scriptPubKey de troco continuam verificando, assim como
exatamente 1.000 pelos mesmos opcodes. Reproduzido nesta rodada:
âncoras com 1.000 pushes + OP_SHA256 / OP_1ADD / OP_CODESEPARATOR /
OP_CHECKLOCKTIMEVERIFY + push, 1.000 + OP_ADD / OP_EQUAL /
OP_CHECKSIG + dois pushes e 1.000 + OP_WITHIN + três pushes
verificavam como incluídas acima do limite. Agora cada uma rejeita
nos dois caminhos (emissão e recibo) nomeando o limite da pilha, e
o construtor se recusa a modelá-la. Testes 154 → **155/155**, demo
limpo.
