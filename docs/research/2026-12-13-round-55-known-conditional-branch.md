# Research Round 55 — 2026-12-13 — Known Conditional Branch

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 54's honest limits recorded the
remainder this round closes in part: known values past a
conditional, where branch execution was treated as
value-dependent even when the tested element is known.

## From depth zero to the taken branch

Rounds 48 and 52 judged the executed-only failure opcodes and
the undefined opcodes at conditional depth zero, and round 54
tracked the exact known stack contents until the first
conditional. But a conditional whose top element is known has
a decidable branch: the scriptSig pushed that element itself,
so which side executes follows from the bytes alone. The
execution state of each conditional level is now tracked the
way the interpreter tracks it:

- a level opened inside a necessarily unexecuted branch is
  itself unexecuted and pops nothing — its `OP_ELSE` toggles
  only its own level and cannot revive it past the outer one;
- `OP_ELSE` toggles its level (a repeated `OP_ELSE` toggles it
  back to executed), `OP_ENDIF` closes it;
- a level is unknown only when the element it tests is
  unknown — a hash or signature result, or contents past a
  `OP_CHECKMULTISIG` form.

Inside a branch that necessarily executes, the round-48/52
executed-failure and undefined opcodes and the round-54
known-value failures reject exactly as they do at depth zero,
the exact known depth prices underflow there (`OP_1 OP_IF
OP_DROP OP_ENDIF`: the `OP_IF` spent the only element), and
known contents survive the conditional, so the value an
`OP_ELSE` branch leaves is still judged after `OP_ENDIF`.
Inside a branch that necessarily does not execute, nothing is
applied — the same shapes still verify — and inside a branch
whose execution is unknown, no claim is made either way.

Reproduced this round against the round-54 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
`OP_1 OP_IF OP_RETURN OP_ENDIF`, `OP_0 OP_IF OP_1 OP_ELSE
OP_RETURN OP_ENDIF`, `OP_0 OP_NOTIF OP_RETURN OP_ENDIF`,
`OP_1 OP_IF OP_0 OP_VERIFY OP_ENDIF`, `OP_1 OP_IF OP_DROP
OP_ENDIF`, and `OP_1 OP_IF OP_1 OP_IF 0xBA OP_ENDIF OP_ENDIF`
each verified as included — in blocks whose validation fails
on that input.

## What changed

- Execution-state tracking (`exec_stack`) in
  `_script_sig_limit_violation`: the executed-failure and
  undefined-opcode checks now fire wherever execution is
  necessary, the known-stack step applies only there, an
  unknown branch ends decidability, and `OP_FROMALTSTACK`
  against the exact known alt stack rejects inside a taken
  branch as it did at depth zero. Comment block, docstrings
  and the intrinsic-validity / constructor comments now span
  rounds 39–55.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form. Round 53's and 54's test shapes that
  the known branch now refutes (`OP_1 OP_IF OP_DROP OP_ENDIF`
  and `OP_1 OP_IF OP_0 OP_VERIFY OP_ENDIF` still verifying)
  were updated to the unknown-branch shapes that still
  verify.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-55 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

A branch testing an unknown element (hash/signature result,
contents past a CHECKMULTISIG form), signatures and the P2SH
redeem / witness scripts still need fuller execution against
the spent output, which the bundle does not carry; the P2SH /
witness sigop terms remain unchecked (round 44). None of this
touches the legacy answer: mail issued outside the protocol
still carries nothing in its artifacts showing the operator
did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `exec_stack` tracking in
  `_script_sig_limit_violation`, the widened executed-failure
  / undefined-opcode checks, known-step gating on necessary
  execution, docstring and comment passages.
- Tests: 1 new (ten known-branch failure shapes rejecting
  named, including the ELSE-taken, OP_NOTIF, nested
  undefined-opcode, post-conditional known-value,
  bad-multisig-counts and repeated-OP_ELSE forms; constructor
  refusing; necessarily unexecuted and unknown branches, a
  nested conditional inside an unexecuted branch, push
  payloads and change-script shapes still verifying), round
  53's and 54's refuted shapes updated. 158 → **159 tests,
  all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-55 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Conditional flow-control semantics — `OP_IF` / `OP_NOTIF`
  pop the top element and execute their statements only when
  it is not false / is false, `OP_ELSE` executes exactly when
  the preceding branch did not (including after a previous
  `OP_ELSE`), and reserved forms fail only when executed, not
  in an unexecuted branch (script opcode references, consulted
  2026-12-13).
- This repo's own verifier (round 54) — reproduced against it
  directly (`OP_1 OP_IF OP_RETURN OP_ENDIF`, `OP_0 OP_IF OP_1
  OP_ELSE OP_RETURN OP_ENDIF`, `OP_0 OP_NOTIF OP_RETURN
  OP_ENDIF`, `OP_1 OP_IF OP_0 OP_VERIFY OP_ENDIF`, `OP_1 OP_IF
  OP_DROP OP_ENDIF`, `OP_1 OP_IF OP_1 OP_IF 0xBA OP_ENDIF
  OP_ENDIF`, honest branches, all verified as included).

## What remains open

Script execution itself past the decidable prefix (signatures,
branches testing unknown elements, values after a
CHECKMULTISIG form), era-dependent dummy/timelock rules,
P2SH/witness sigop terms and redeem/witness script limits
(need spent outputs), other chains' era/activation rules,
Signet block-signing check, public-key identity binding and
revocation (author, recipient server, recipient client),
canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures, BIP 68), SMTP
integration, independent review.

## Resumo em português

Ramo condicional conhecido. Um condicional cujo elemento do
topo é conhecido tem ramo decidível: o próprio scriptSig
empurrou esse elemento, então qual lado executa segue só dos
bytes. O estado de execução de cada nível condicional agora é
rastreado como o interpretador faz — nível aberto dentro de
ramo necessariamente não executado é não executado e não
desempilha nada (o OP_ELSE dele não o revive além do nível
externo), OP_ELSE alterna o seu nível (repetido, alterna de
volta), OP_ENDIF o fecha, e um nível só é desconhecido quando
o elemento testado é desconhecido (resultado de hash ou
assinatura, ou conteúdo depois de uma forma CHECKMULTISIG).
Dentro de um ramo que necessariamente executa, os opcodes de
falha executada e os indefinidos e as falhas de valores
conhecidos rejeitam como na profundidade zero, a profundidade
exata conhecida precifica o underflow ali (OP_1 OP_IF OP_DROP
OP_ENDIF: o OP_IF gastou o único elemento), e o conteúdo
conhecido sobrevive ao condicional. Ramo necessariamente não
executado ou desconhecido não gera alegação nenhuma.
Reproduzido nesta rodada: âncoras com OP_1 OP_IF OP_RETURN
OP_ENDIF, OP_0 OP_IF OP_1 OP_ELSE OP_RETURN OP_ENDIF, OP_0
OP_NOTIF OP_RETURN OP_ENDIF, OP_1 OP_IF OP_0 OP_VERIFY
OP_ENDIF, OP_1 OP_IF OP_DROP OP_ENDIF e OP_1 OP_IF OP_1 OP_IF
0xBA OP_ENDIF OP_ENDIF verificavam como incluídas. Testes 158
→ **159/159**, demo limpo.
