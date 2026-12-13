# Research Round 48 — 2026-12-13 — Executed-Only Failure Opcodes at Depth Zero

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 46 refused the opcodes that fail a
`scriptSig` by presence and left the reserved forms and
`OP_RETURN` alone because they fail only when executed. Round 47
added conditional balance. Together they make a further shape
decidable that round 47's honest limits still listed as needing
the spent output: an executed-only failure opcode sitting
outside every conditional.

## The trap: "only when executed" — and at depth zero it is

Execution of a `scriptSig` starts outside every conditional,
and the script language has no jumps: the only way an opcode
is skipped is by sitting inside a conditional branch that does
not execute. So an opcode at conditional depth zero is reached
executed whenever every earlier opcode succeeded — and if an
earlier opcode failed, the input is invalid anyway. Either way
the transaction sits in no block, whatever output it spends
and whatever the stack holds. That holds for the five
executed-only failure forms:

- `OP_RESERVED` (0x50), `OP_VER` (0x62), `OP_RESERVED1` (0x89),
  `OP_RESERVED2` (0x8a) — invalid unless in an unexecuted
  `OP_IF` branch;
- `OP_RETURN` (0x6a) — halts and invalidates when executed.

Inside a conditional (depth above zero) the same opcode may
sit in the branch that never executes, so presence there still
proves nothing and is not rejected — whether that branch
executes depends on stack values this check does not track,
including constant-foldable ones. Bytes inside a data push
are not opcodes, and the change output's `scriptPubKey` is not
executed at creation (rounds 45–47's line), so the same shapes
in either place still verify. A `scriptSig` is never a
tapscript — a taproot spend's `scriptSig` must be empty and
the tapscript lives in the witness — so the OP_SUCCESS reading
these bytes carry in tapscript never applies to this position;
in every form that can carry a non-empty `scriptSig` (legacy,
nested, native witness) the refusal is necessary, and a
witness form only tightens it further.

Reproduced this round against the round-47 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
`OP_RETURN`, `OP_RESERVED`, `OP_VER`, `OP_RESERVED1` or
`OP_RESERVED2` in the open, or `OP_RETURN` after a balanced
conditional closes back to depth zero, each verified as
included — in blocks whose validation fails on that input.

## What changed

- `_EXECUTED_FAILURE_OPCODES` (the five forms above);
  `_script_sig_limit_violation` refuses one at conditional
  depth zero by name, in interpreter order, while the same
  opcode at depth above zero passes.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the excess.
- Still verifying, by design: the five opcodes inside a
  conditional (unexecuted branch, `OP_ELSE` branch, nested
  two levels), their bytes inside a push payload, and the
  same shapes in the change `scriptPubKey`.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-48 passage and
  test count; proof-of-concept README passage and count;
  `verify_anchor_inclusion` docstring also gains the round-47
  paragraph it was missing.

## Honest limits

Depth is all this round decides. An executed-only failure
opcode inside a conditional whose branch does execute — even
one a constant fold could settle, such as `OP_1 OP_IF
OP_RETURN OP_ENDIF` — still verifies, because stack values
are not tracked. Undefined opcodes at depth zero, stack size
(a `scriptSig` of 1,001 pushes was reproduced this round as
still verifying, past the 1,000-element combined stack limit,
and is left for a later round), stack truth and underflow,
signatures and the P2SH redeem / witness scripts still need
execution against the spent output, which the bundle does not
carry; the P2SH/witness sigop terms remain unchecked (round
44). None of this touches the legacy answer: mail issued
outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: executed-failure opcode
  table and comment block, the depth-zero refusal in
  `_script_sig_limit_violation`, docstring and comment
  passages (intrinsic-validity, inclusion and constructor
  comments now span rounds 39–48).
- Tests: 1 new (each of the five opcodes in the open, after
  a balanced conditional and after a nested pair rejecting
  named as outside any conditional; constructor refusing;
  the same opcodes inside a conditional, in an `OP_ELSE`
  branch, nested, in a push payload and in the change script
  still verifying). 151 → **152 tests, all passing**; demo
  clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-48 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Reserved-word semantics: `OP_RESERVED` 0x50, `OP_VER` 0x62,
  `OP_RESERVED1` 0x89 and `OP_RESERVED2` 0x8a are invalid
  unless occurring in an unexecuted `OP_IF` branch;
  `OP_RETURN` 0x6a halts and invalidates the transaction when
  executed (script opcode references, consulted 2026-12-13).
- Opcode values and the tapscript OP_SUCCESS readings of the
  reserved bytes, which apply only inside a tapscript and
  therefore never to a `scriptSig` (script opcode references,
  consulted 2026-12-13).
- This repo's own verifier (rounds 39–47) — the intrinsic-
  validity discipline this joins; reproduced against the
  round-47 code directly (the five opcodes in the open and
  `OP_RETURN` after a balanced conditional, honest branches,
  all verified as included; 1,001 pushes likewise, recorded
  above as the next remainder).

## What remains open

Script execution itself (signatures, stack truth, stack size
and underflow, executed failure opcodes inside a conditional
whose branch executes, undefined opcodes), P2SH/witness sigop
terms and redeem/witness script limits (need spent outputs),
other chains' era/activation rules, Signet block-signing
check, public-key identity binding and revocation (author,
recipient server, recipient client), canonicalization freeze
for real mail (MIME/encodings/encoded-words), algorithm
agility for long-term archives, most-work following, live
Signet issuance (environment-blocked: no synced node, no test
coins), short skews under the width cap, cap constants for
non-Bitcoin block intervals, remaining context-dependent
transaction-validity checks (input existence/value,
signatures, BIP 68), SMTP integration, independent review.

## Resumo em português

Opcodes de falha só-quando-executados na profundidade zero. A
rodada 46 recusou os opcodes que falham um scriptSig pela mera
presença e deixou as formas reservadas e OP_RETURN de lado
porque elas só falham quando executadas. Mas a execução de um
scriptSig começa fora de qualquer condicional e a linguagem
não tem saltos: um opcode na profundidade condicional zero é
alcançado executado sempre que todos os anteriores tiveram
sucesso — e se algum anterior falhou, a entrada já é inválida
de qualquer forma. Por isso OP_RESERVED, OP_VER, OP_RETURN,
OP_RESERVED1 e OP_RESERVED2 no aberto, ou OP_RETURN depois de
um condicional balanceado, falham qualquer que seja a saída
gasta. Dentro de um condicional o mesmo opcode pode estar no
ramo que nunca executa, então lá a presença continua sem
provar nada e não é recusada; bytes dentro do payload de um
push são dados, e as mesmas formas no scriptPubKey de troco,
que não é executado na criação, continuam verificando. Um
scriptSig nunca é um tapscript (o de um gasto taproot tem de
ser vazio), então a leitura OP_SUCCESS desses bytes nunca se
aplica a esta posição. Reproduzido nesta rodada: âncoras com
scriptSig carregando cada um dos cinco opcodes no aberto, ou
OP_RETURN após condicional balanceado, verificavam como
incluídas, embora a validação do bloco falhe nessa entrada.
Agora cada uma rejeita nos dois caminhos (emissão e recibo)
como fora de qualquer condicional, e o construtor se recusa a
modelá-la. Limite honesto: é só profundidade — o mesmo opcode
num ramo que executa, opcodes indefinidos e o tamanho da
pilha (1.001 pushes reproduzidos ainda verificando) seguem
para rodadas seguintes. Testes 151 → **152/152**, demo limpo.
