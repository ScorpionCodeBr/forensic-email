# Research Round 53 — 2026-12-13 — Guaranteed Stack Underflow

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 52's honest limits recorded the
remainder this round closes in part: stack underflow, which is
decidable from the `scriptSig` bytes alone before execution
reaches anything value-dependent.

## The ceiling mirror of rounds 49–51

Rounds 49–51 priced a guaranteed-depth *floor*: from the empty
initial stack, depth-zero pushes and fixed-effect opcodes
guarantee at least so many elements, and past 1,000 execution
fails. The same empty start gives a *ceiling* before the first
conditional or `OP_CHECKMULTISIG` form:

- pushes and `OP_DEPTH` add exactly one element;
- `OP_IFDUP` adds at most one (only on a nonzero top);
- every fixed-effect form moves the depth by its priced delta
  (rounds 50–51);
- `OP_TOALTSTACK` / `OP_FROMALTSTACK` transfer one element
  between the main and alt stacks, so both ceilings are
  tracked separately.

An opcode at conditional depth zero needing more main-stack
elements than that ceiling therefore underflows necessarily,
whatever output is spent (or an earlier opcode already
failed): `OP_DROP` or `OP_IF` on an empty stack, `OP_ADD`
with one push, `OP_WITHIN` with two, `OP_PICK` with one (it
needs its index plus the element copied), `OP_2ROT` with
five. `OP_FROMALTSTACK` with an empty alt stack underflows
the same way even with elements on the main stack.
`OP_CHECKMULTISIG` and its VERIFY form need at least three
elements in any form that can succeed — the key count, the
signature count, and the extra dummy element the interpreter
always pops — so two pushes before it cannot succeed either.

Two deliberate non-claims keep the bound sound. After a
conditional opens, which branch executes depends on stack
values, and after a CHECKMULTISIG form the pop count was
read off the stack, so the depth is no longer decidable here
and no underflow is claimed from that point. The timelock
peeks (`OP_CHECKLOCKTIMEVERIFY` / `OP_CHECKSEQUENCEVERIFY`)
are charged no minimum: where their check is not enabled
they are no-ops needing nothing (round 51), and this check
does not know the era. `OP_IFDUP` on a false top adds
nothing, but the ceiling cannot see values, so a shape that
underflows only through that still verifies. Bytes inside a
push payload are data, and the change output's
`scriptPubKey` is not executed at creation, so the same
shapes there still verify.

Reproduced this round against the round-52 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
`OP_DROP` alone, `OP_1 OP_ADD`, `OP_IF..OP_ENDIF` on an
empty stack, a push then `OP_FROMALTSTACK`, five pushes
then `OP_2ROT`, and two pushes then `OP_CHECKMULTISIG` each
verified as included — in blocks whose validation fails on
that input.

## What changed

- `_OPCODE_MIN_MAIN_STACK` (minimum main-stack elements per
  opcode, CHECKMULTISIG forms at three) and the ceiling
  tracking in `_script_sig_limit_violation`, naming the
  opcode, its minimum and the greatest depth reachable;
  comment block, docstrings and the intrinsic-validity /
  constructor comments now span rounds 39–53.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-53 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Underflow after a conditional or a CHECKMULTISIG form,
value-dependent depth (`OP_IFDUP` on a false top, branch
execution, `OP_PICK` / `OP_ROLL` indices past the depth),
signatures and the P2SH redeem / witness scripts still need
fuller execution against the spent output, which the bundle
does not carry; the P2SH / witness sigop terms remain
unchecked (round 44). None of this touches the legacy
answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not
fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`:
  `_OPCODE_MIN_MAIN_STACK`, the ceiling tracking and
  underflow check in `_script_sig_limit_violation`,
  docstring and comment passages.
- Tests: 1 new (seventeen underflow shapes rejecting named,
  including depth spent by earlier opcodes and an element
  moved to the alt stack; constructor refusing; exactly
  enough depth, the alt-stack round trip, `OP_IFDUP` and
  `OP_DEPTH` growth, three-element CHECKMULTISIG forms,
  post-conditional and post-CHECKMULTISIG shapes, timelock
  peeks, push payloads and change-script shapes still
  verifying). 156 → **157 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-53 passage, test count; `proof-of-concept/README.md`
  passage and count. The three files' pre-existing naming of
  the header-vector data source was also generalised to "a
  public Esplora API" in the same lines this round touched.

## Sources

- Opcode stack inputs/outputs — the stack, arithmetic,
  logic, hash and signature forms' element counts, including
  `OP_PICK` / `OP_ROLL` copying or moving the item *n* back
  (so index plus element), `OP_2ROT` moving the fifth and
  sixth items, and `OP_CHECKMULTISIG` popping the key count,
  keys, signature count, signatures and one extra dummy
  element (script opcode references, consulted 2026-12-13).
- Execution model: a script starts on an empty main stack
  with a separate alt stack, processed left to right
  (script execution references, consulted 2026-12-13).
- This repo's own verifier (round 52) — reproduced against it
  directly (`OP_DROP` alone, `OP_1 OP_ADD`,
  `OP_IF..OP_ENDIF` empty, push + `OP_FROMALTSTACK`, five
  pushes + `OP_2ROT`, two pushes + `OP_CHECKMULTISIG`,
  honest branches, all verified as included).

## What remains open

Script execution itself (signatures, stack values and
executed branches, underflow past a conditional or
CHECKMULTISIG form), P2SH/witness sigop terms and
redeem/witness script limits (need spent outputs), other
chains' era/activation rules, Signet block-signing check,
public-key identity binding and revocation (author,
recipient server, recipient client), canonicalization freeze
for real mail (MIME/encodings/encoded-words), algorithm
agility for long-term archives, most-work following, live
Signet issuance (environment-blocked: no synced node, no
test coins), short skews under the width cap, cap constants
for non-Bitcoin block intervals, remaining
context-dependent transaction-validity checks (input
existence/value, signatures, BIP 68), SMTP integration,
independent review.

## Resumo em português

Underflow de pilha garantido. Um scriptSig começa com as
pilhas principal e alternativa vazias, então antes do
primeiro condicional ou da forma OP_CHECKMULTISIG a maior
profundidade alcançável da pilha principal é decidível só
pelos bytes: pushes e OP_DEPTH somam um, OP_IFDUP no máximo
um, as formas de efeito fixo movem pelo delta já precificado
(rodadas 50–51) e os movimentos de pilha alternativa
transferem um elemento entre as pilhas. Um opcode que
precisa de mais elementos que esse teto — OP_DROP ou OP_IF
com a pilha vazia, OP_ADD com um push, OP_2ROT com cinco —
sofre underflow necessariamente, assim como
OP_FROMALTSTACK com a pilha alternativa vazia e
OP_CHECKMULTISIG com menos de três elementos (contagem de
chaves, contagem de assinaturas e o elemento dummy que o
interpretador sempre retira). Depois de um condicional ou
de uma forma CHECKMULTISIG a profundidade não é mais
decidível aqui e nenhum underflow é alegado; os peeks de
timelock não são cobrados (no-ops onde a checagem não está
habilitada). Reproduzido nesta rodada: âncoras com OP_DROP
sozinho, OP_1 OP_ADD, OP_IF..OP_ENDIF vazio, push +
OP_FROMALTSTACK, cinco pushes + OP_2ROT e dois pushes +
OP_CHECKMULTISIG verificavam como incluídas. Agora cada uma
rejeita nos dois caminhos (emissão e recibo) nomeando o
underflow garantido, e o construtor se recusa a modelá-la.
Testes 156 → **157/157**, demo limpo.
