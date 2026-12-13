# Research Round 47 — 2026-12-13 — Unbalanced Conditionals

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 46 refused the opcodes that fail a
`scriptSig` by presence. It did not ask whether the conditional
structure itself balances.

## The trap: balanced limits, unbalanced branches

The interpreter tracks every `OP_IF` / `OP_NOTIF` on its
conditional stack, and it does so even inside a branch that never
executes — that tracking is how it knows where the branch ends.
Three shapes therefore fail whatever output is spent and whatever
the value stack holds:

- an `OP_ELSE` or `OP_ENDIF` with no conditional open;
- a script that ends with a conditional still open (no
  `OP_ENDIF`);
- the nested forms of both — a pair of nested conditionals
  closed once, or an extra `OP_ENDIF` after a balanced pair.

One neighbouring shape is *not* a failure: repeated `OP_ELSE` at
one level merely toggles that level in the interpreter, so
refusing it would over-reject. Only the depth is judged, never
the else count. Bytes inside a data push are not opcodes, and
the change output's `scriptPubKey` is not executed at creation
(rounds 45–46's line), so the same shapes in either place still
verify. A witness spend only tightens the form — its `scriptSig`
must be empty or the single nested-program push — so the refusal
is necessary in every form, legacy, nested or native.

Reproduced this round against the round-46 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries a lone
`OP_ENDIF`, a lone `OP_ELSE`, an unclosed `OP_IF`, an unclosed
`OP_NOTIF`, a nested conditional closed once, or an extra
`OP_ENDIF` after a balanced pair each verified as included — in
blocks whose validation fails on that input.

## What changed

- `_OP_IF` / `_OP_NOTIF` / `_OP_ELSE` / `_OP_ENDIF` constants;
  `_script_sig_limit_violation` tracks conditional depth in
  opcode position (push payloads skipped as before), refusing a
  lone `OP_ELSE` / `OP_ENDIF` by name and a script ending with
  conditionals still open, each reported as an unbalanced
  conditional.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the excess.
- Still verifying, by design: balanced pairs, repeated `OP_ELSE`
  toggling one level, a nested pair inside an unexecuted branch,
  conditional bytes inside a push payload, and the same shapes
  in the change `scriptPubKey`.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-47 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Structure is all this round decides. Whether an executed
`OP_IF` finds a value on the stack, what that value is, stack
truth and stack size, signatures and the executed reserved /
`OP_RETURN` forms still need execution against the spent
output, which the bundle does not carry; the P2SH redeem and
witness scripts remain unchecked, as do the P2SH/witness sigop
terms (round 44). None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: conditional opcode
  constants, depth tracking and the two refusals in
  `_script_sig_limit_violation`, docstring and comment
  passages.
- Tests: 1 new (lone `OP_ENDIF` / `OP_ELSE`, unclosed
  `OP_IF` / `OP_NOTIF`, nested-closed-once, extra `OP_ENDIF`
  and `OP_ELSE`s without `OP_ENDIF` rejecting as unbalanced;
  constructor refusing; balanced pairs, repeated `OP_ELSE`,
  nested pair unexecuted, push-payload bytes and
  change-script shapes still verifying). 150 → **151 tests,
  all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-47 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Interpreter conditional-stack semantics: `OP_ELSE` / `OP_ENDIF`
  without a preceding `OP_IF` / `OP_NOTIF`, and end of script
  with a conditional still open, are the unbalanced-conditional
  error; conditional opcodes are tracked inside unexecuted
  branches; repeated `OP_ELSE` toggles one level (interpreter
  step semantics and opcode references, consulted 2026-12-13).
- Opcode values `OP_IF` 0x63, `OP_NOTIF` 0x64, `OP_ELSE` 0x67,
  `OP_ENDIF` 0x68, and the rule that all blocks must end and an
  `OP_ENDIF` without an earlier `OP_IF` is invalid (script
  opcode references, consulted 2026-12-13).
- This repo's own verifier (rounds 39–46) — the intrinsic-
  validity discipline this joins; reproduced against the
  round-46 code directly (lone `OP_ENDIF`, lone `OP_ELSE`,
  unclosed `OP_IF`, unclosed `OP_NOTIF`, nested closed once,
  extra `OP_ENDIF`, honest branches, all verified as
  included).

## What remains open

Script execution itself (signatures, stack truth, executed
reserved/`OP_RETURN` forms, stack size), P2SH/witness sigop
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

Condicionais desbalanceados. O interpretador acompanha cada
OP_IF / OP_NOTIF na sua pilha de condicionais mesmo dentro de
um ramo que nunca executa — é assim que ele sabe onde o ramo
termina. Por isso um OP_ELSE ou OP_ENDIF sem condicional
aberto, um script que termina com condicional ainda aberto, um
par aninhado fechado uma vez só e um OP_ENDIF extra depois de
um par balanceado falham qualquer que seja a saída gasta e o
conteúdo da pilha. OP_ELSE repetido num mesmo nível não é
falha: ele apenas alterna o nível, então só a profundidade é
julgada. Bytes de condicional dentro do payload de um push são
dados, e as mesmas formas no scriptPubKey de troco, que não é
executado na criação, continuam verificando. Reproduzido nesta
rodada: âncoras com scriptSig carregando OP_ENDIF sozinho,
OP_ELSE sozinho, OP_IF sem fechamento, OP_NOTIF sem
fechamento, condicional aninhado fechado uma vez e OP_ENDIF
extra verificavam como incluídas, embora a validação do bloco
falhe nessa entrada. Agora cada uma rejeita nos dois caminhos
(emissão e recibo) como condicional desbalanceado, e o
construtor se recusa a modelá-la. Limite honesto: é só
estrutura — assinaturas, verdade e tamanho da pilha e os
scripts redeem/witness seguem sem checagem. Testes 150 →
**151/151**, demo limpo.
