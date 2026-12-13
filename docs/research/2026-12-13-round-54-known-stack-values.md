# Research Round 54 — 2026-12-13 — Known Stack Values

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 53's honest limits recorded the
remainder this round closes in part: value-dependent depth and
failures, decidable from the `scriptSig` bytes alone before
execution reaches anything the spent output decides.

## From depth ceiling to exact contents

Rounds 49–53 priced depths: a guaranteed floor, then a greatest
reachable ceiling. But before the first conditional the stack
*contents* are decidable too. A `scriptSig` starts empty and
pushes everything on it, so literal pushes (data pushes, `OP_0`,
`OP_1NEGATE`, `OP_1`..`OP_16`) and the deterministic stack,
arithmetic and logic forms give exact known values; only hash
and signature results are unknown, and even those keep the depth
exact as placeholders. Failures that follow from the known
values alone therefore hold whatever output is spent:

- `OP_VERIFY` on a known false top — including negative zero
  and a computed zero (`OP_1 OP_1 OP_SUB OP_VERIFY`);
- `OP_EQUALVERIFY` / `OP_NUMEQUALVERIFY` on known unequal
  operands;
- `OP_PICK` / `OP_ROLL` with a known index that is negative or
  past the elements below it;
- a numeric opcode whose known operand is over the 4-byte
  script-number limit — results may overflow to 5 bytes and sit
  on the stack, but no numeric opcode may consume them again;
- `OP_IFDUP` on a known false top adding nothing, so a later
  opcode underflows at the exact depth round 53's ceiling
  could not see (`OP_0 OP_IFDUP OP_ADD` verified in round 53);
- `OP_CHECKMULTISIG` whose known key count is negative or past
  20, whose known signature count is negative or past the key
  count, or whose counts need more elements — keys, signatures,
  both counts and the dummy — than the exact depth holds
  (round 53 charged only three, so three `OP_1` verified
  although 1 signature and 1 key need five elements).

Deliberate non-claims keep the bound sound. Hash and signature
results are unknown placeholders, never computed or guessed.
The timelock peeks stay uncharged (no-ops where their check is
not enabled, round 51), and the dummy element's emptiness is
era-dependent, so neither is judged. Tracking stops at the
first conditional, `OP_CHECKMULTISIG` form, or `OP_IFDUP` on an
unknown top, where branch execution or depth stops being
decidable here. Bytes inside a push payload are data, and the
change output's `scriptPubKey` is not executed at creation, so
the same shapes there still verify.

Reproduced this round against the round-53 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
`OP_0 OP_VERIFY`, `OP_1 OP_2 OP_EQUALVERIFY`, `OP_1 OP_5
OP_PICK`, a 5-byte push then `OP_1ADD`, `OP_1 OP_1 OP_SUB
OP_VERIFY`, `OP_0 OP_IFDUP OP_ADD`, and dummy / 0 signatures /
2 keys then `OP_CHECKMULTISIG` each verified as included — in
blocks whose validation fails on that input.

## What changed

- `_known_stack_step` (exact known main/alt stacks, script-number
  decode/encode, boolean cast, the count and index checks) and
  its wiring in `_script_sig_limit_violation`, naming the
  opcode and the known value that fails; comment block,
  docstrings and the intrinsic-validity / constructor comments
  now span rounds 39–54.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form. Round 53's test shapes that the known
  values now refute (three `OP_1` before `OP_CHECKMULTISIG`,
  `OP_0 OP_IFDUP OP_ADD` still verifying) were updated to the
  shapes that still verify.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-54 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Known values past a conditional or a CHECKMULTISIG form (branch
execution is value-dependent there), hash/signature results,
the dummy element's emptiness and the timelock peeks
(era-dependent), signatures and the P2SH redeem / witness
scripts still need fuller execution against the spent output,
which the bundle does not carry; the P2SH / witness sigop
terms remain unchecked (round 44). None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not
fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_known_stack_step`,
  `_script_num_decode` / `_script_num_encode` / `_cast_to_bool`,
  the known-stack tracking in `_script_sig_limit_violation`
  (push payloads now captured), docstring and comment passages.
- Tests: 1 new (fourteen known-value failure shapes rejecting
  named, including negative zero, a computed zero, an overflow
  result consumed again, and the count range/depth forms;
  constructor refusing; known values that pass, unknown hash
  results, era-dependent peeks, post-conditional and
  post-CHECKMULTISIG shapes, push payloads and change-script
  shapes still verifying), round 53's refuted shapes updated.
  157 → **158 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-54 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Script-number semantics — numeric opcodes restricted to
  4-byte operands, results may overflow to 5 bytes and are
  refused only when a numeric opcode consumes them again
  (script-number references, consulted 2026-12-13).
- `OP_CHECKMULTISIG` limits — at most 20 public keys, the
  signature count bounded by the key count, and one extra
  dummy element always popped, so a form consumes
  signatures + keys + 3 elements (script opcode references,
  consulted 2026-12-13).
- Boolean cast and `OP_VERIFY` / `OP_PICK` / `OP_ROLL`
  failure forms — false is any zero representation including
  negative zero; a negative or out-of-range pick/roll index
  fails (script opcode references, consulted 2026-12-13).
- This repo's own verifier (round 53) — reproduced against it
  directly (`OP_0 OP_VERIFY`, `OP_1 OP_2 OP_EQUALVERIFY`,
  `OP_1 OP_5 OP_PICK`, 5-byte push + `OP_1ADD`, `OP_1 OP_1
  OP_SUB OP_VERIFY`, `OP_0 OP_IFDUP OP_ADD`, dummy / 0
  signatures / 2 keys + `OP_CHECKMULTISIG`, honest branches,
  all verified as included).

## What remains open

Script execution itself past the decidable prefix (signatures,
executed branches, values after a conditional or CHECKMULTISIG
form), era-dependent dummy/timelock rules, P2SH/witness sigop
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

Valores conhecidos da pilha. Antes do primeiro condicional, o
conteúdo da pilha de um scriptSig também é decidível: ele
começa vazio e empurra tudo o que está nele, então pushes
literais e as formas determinísticas de pilha, aritmética e
lógica dão valores exatos (resultados de hash e assinatura
ficam como marcadores desconhecidos em profundidade exata).
Falhas que seguem só desses valores — OP_VERIFY sobre topo
conhecido falso (inclusive zero negativo e zero computado),
comparações VERIFY com operandos conhecidos desiguais,
OP_PICK / OP_ROLL com índice conhecido negativo ou além dos
elementos abaixo, opcode numérico sobre operando conhecido
acima do limite de 4 bytes do script number, OP_IFDUP sobre
topo conhecido falso deixando a profundidade exata curta, e
OP_CHECKMULTISIG com contagens conhecidas fora da faixa
(chaves negativas ou acima de 20, assinaturas negativas ou
acima das chaves) ou precisando de mais elementos do que há —
agora rejeitam nos dois caminhos (emissão e recibo), e o
construtor se recusa a modelá-las. Os peeks de timelock e o
dummy vazio são dependentes de era e não são cobrados; o
rastreamento para no primeiro condicional ou forma
CHECKMULTISIG. Reproduzido nesta rodada: âncoras com OP_0
OP_VERIFY, OP_1 OP_2 OP_EQUALVERIFY, OP_1 OP_5 OP_PICK, push
de 5 bytes + OP_1ADD, OP_1 OP_1 OP_SUB OP_VERIFY, OP_0
OP_IFDUP OP_ADD e dummy / 0 assinaturas / 2 chaves +
OP_CHECKMULTISIG verificavam como incluídas. Testes 157 →
**158/158**, demo limpo.
