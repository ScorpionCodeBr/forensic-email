# Research Round 49 — 2026-12-13 — Guaranteed Combined Stack Depth

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 48's honest limits recorded the
remainder this round closes: a `scriptSig` of 1,001 pushes still
verified as included, past the 1,000-element stack limit.

## The floor: guaranteed depth from an empty stack

Execution of a `scriptSig` starts on an empty stack, and the
interpreter fails it once the main and alt stacks together hold
more than 1,000 elements (`MAX_STACK_SIZE`), checked after every
opcode. Round 48's depth-zero argument prices a guaranteed depth
— a floor on the combined count, conditional on every earlier
opcode having succeeded (an earlier failure is invalid anyway):

- a push outside every conditional (data pushes, `OP_0`,
  `OP_1NEGATE`, `OP_1`..`OP_16`) necessarily executes: +1;
- `OP_DUP` duplicates whenever it succeeds: +1;
- `OP_DROP` removes one: −1, floored at zero;
- `OP_NOP`, `OP_TOALTSTACK` and `OP_FROMALTSTACK` leave the
  combined count unchanged — moving an element to the alt stack
  is no refuge from a limit that counts both;
- every other depth-zero opcode, `OP_IF` / `OP_NOTIF` included,
  resets the guarantee to zero: an unmodelled opcode may pop any
  number of elements, and inside a conditional a push may never
  execute while a pop may, so no depth is guaranteed there or
  carried across it.

The floor is sound, not complete. A guaranteed depth past 1,000
fails whatever output is spent and whatever the stack values are;
a depth that exceeds only through unmodelled opcodes (a net-zero
`OP_SWAP` between 1,000 pushes and one more push is the test's
example) or through a branch that executes still verifies. Bytes
inside a push payload are data, and the change output's
`scriptPubKey` is not executed at creation, so 1,001 pushes there
still verify (rounds 45–48's line). A witness spend only tightens
the form, so the refusal is necessary in every form.

Reproduced this round against the round-48 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries 1,001
`OP_1`, 1,001 data pushes, 1,000 pushes then `OP_TOALTSTACK` then
a push, and 999 pushes then two `OP_DUP`, each verified as
included — in blocks whose validation fails on that input.

## What changed

- `_MAX_STACK_SIZE` (1,000) and the modelled opcode constants;
  `_script_sig_limit_violation` tracks the guaranteed combined
  depth in interpreter order (element-size refusal still precedes
  the stack count for the same push) and refuses a guaranteed
  depth past the limit, naming the floor it reached.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the excess.
- Still verifying, by design: exactly 1,000 elements (including
  `OP_DROP` making room and an alt-stack move at 1,000), pushes
  inside a conditional, a depth only an unmodelled opcode
  completes, and the same pushes in the change `scriptPubKey`.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-49 passage and
  test count; proof-of-concept README passage and count;
  intrinsic-validity, inclusion and constructor comments now span
  rounds 39–49.

## Honest limits

Only the modelled opcodes price the floor. Other stack opcodes
(`OP_2DUP`, `OP_OVER`, `OP_TUCK`, `OP_DEPTH`, `OP_SIZE`, the
`OP_2DROP` / `OP_NIP` family and the rest), executed branches,
stack truth and underflow, undefined opcodes, signatures and the
P2SH redeem / witness scripts still need fuller execution against
the spent output, which the bundle does not carry; the P2SH /
witness sigop terms remain unchecked (round 44). None of this
touches the legacy answer: mail issued outside the protocol still
carries nothing in its artifacts showing the operator did not
fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: stack-limit comment block
  and constants, the guaranteed-depth tracking in
  `_script_sig_limit_violation`, docstring and comment passages.
- Tests: 1 new (each guaranteed excess rejecting named as the
  stack limit — every push form, alt-stack moves, `OP_DUP`
  growth, `OP_DROP` priced in, pushes after a balanced
  conditional; constructor refusing; exactly-at-limit, conditional
  pushes, unmodelled-opcode depth and change-script pushes still
  verifying). 152 → **153 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` round-49
  passage, test count; `proof-of-concept/README.md` passage and
  count.

## Sources

- Stack limit: `MAX_STACK_SIZE` is 1,000 elements on the main and
  alt stacks combined, checked during execution; `OP_TOALTSTACK`
  (0x6b) / `OP_FROMALTSTACK` (0x6c) move elements between the two
  (script execution references, consulted 2026-12-13).
- Opcode values and stack effects for the modelled forms —
  pushes, `OP_DUP` 0x76, `OP_DROP` 0x75, `OP_NOP` 0x61 (script
  opcode references, consulted 2026-12-13).
- This repo's own verifier (rounds 45–48) — the execution-limit
  and depth-zero discipline this joins; reproduced against the
  round-48 code directly (1,001 `OP_1`, 1,001 data pushes, the
  alt-stack shape and the `OP_DUP` shape, honest branches, all
  verified as included).

## What remains open

Script execution itself (signatures, stack truth and underflow,
unmodelled stack opcodes, executed branches, undefined opcodes),
P2SH/witness sigop terms and redeem/witness script limits (need
spent outputs), other chains' era/activation rules, Signet
block-signing check, public-key identity binding and revocation
(author, recipient server, recipient client), canonicalization
freeze for real mail (MIME/encodings/encoded-words), algorithm
agility for long-term archives, most-work following, live Signet
issuance (environment-blocked: no synced node, no test coins),
short skews under the width cap, cap constants for non-Bitcoin
block intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures, BIP 68), SMTP
integration, independent review.

## Resumo em português

Profundidade garantida da pilha combinada. A rodada 48 registrou
o resíduo: um scriptSig com 1.001 pushes ainda verificava, acima
do limite de 1.000 elementos. A execução de um scriptSig começa
com a pilha vazia e falha quando pilha principal e altstack
somam mais de 1.000 elementos, checado após cada opcode. Com o
argumento da profundidade zero, dá para precificar um piso:
push fora de condicional e OP_DUP garantem um elemento a mais
cada, OP_DROP um a menos, e OP_NOP / OP_TOALTSTACK /
OP_FROMALTSTACK deixam a contagem combinada inalterada — a
altstack não é refúgio de um limite que conta as duas. Todo
outro opcode na profundidade zero, OP_IF / OP_NOTIF incluídos,
zera a garantia: opcode não modelado pode desempilhar qualquer
número, e dentro de um condicional um push pode nunca executar
enquanto um pop pode. O piso é sólido, não completo: profundidade
garantida acima de 1.000 falha qualquer que seja a saída gasta,
mas profundidade que só um opcode não modelado ou um ramo
executado completa continua verificando, assim como exatamente
1.000 elementos, pushes dentro de condicional e os mesmos pushes
no scriptPubKey de troco. Reproduzido nesta rodada: âncoras com
1.001 OP_1, 1.001 pushes de dados, 1.000 pushes + OP_TOALTSTACK +
push e 999 pushes + dois OP_DUP verificavam como incluídas.
Agora cada uma rejeita nos dois caminhos (emissão e recibo)
nomeando o limite da pilha, e o construtor se recusa a modelá-la.
Testes 152 → **153/153**, demo limpo.
