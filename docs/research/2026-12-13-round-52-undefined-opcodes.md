# Research Round 52 — 2026-12-13 — Undefined Opcodes at Depth Zero

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 51's honest limits recorded the
remainder this round closes: undefined opcodes, including the
tapscript-only forms, which are not valid in a `scriptSig`
position.

## The opcode space, closed at depth zero

Every byte up to `OP_NOP10` (0xB9) is assigned: pushes, the
disabled and reserved forms rounds 46–48 judge, and the defined
forms rounds 49–51 price. Above it there is no legacy meaning:

- 0xBA is `OP_CHECKSIGADD`, defined only in tapscript;
- 0xBB..0xFE are unassigned outside tapscript (the `OP_SUCCESSx`
  upgrade hooks there);
- 0xFF is the invalid opcode, failing if executed even in
  tapscript.

A `scriptSig` is never a tapscript (round 48: a taproot spend's
`scriptSig` must be empty; the tapscript lives in the witness),
so none of those readings applies in this position: executed,
each byte at or above 0xBA is a bad opcode and fails. Round 48's
depth-zero argument then applies unchanged — execution starts
outside every conditional, there are no jumps, and an earlier
failure is invalid anyway — so an undefined opcode at conditional
depth zero sits in no block, whatever output is spent. Inside a
conditional it may sit in the branch that never executes, so
presence there still proves nothing and is not rejected; bytes
inside a push payload are data, and the change output's
`scriptPubKey` is not executed at creation, so the same shapes
there still verify. The highest assigned opcode, `OP_NOP10`,
still verifies in the open.

Reproduced this round against the round-51 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries 0xBA,
0xBB, 0xFE or 0xFF in the open, and 0xBA after a balanced
conditional, each verified as included — in blocks whose
validation fails on that input.

## What changed

- `_FIRST_UNDEFINED_OPCODE` (0xBA) and its depth-zero check in
  `_script_sig_limit_violation`, naming `OP_CHECKSIGADD
  (tapscript-only)`, an unassigned opcode, or
  `OP_INVALIDOPCODE`; comment block, docstrings and the
  intrinsic-validity / constructor comments now span rounds
  39–52.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-52 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Executed branches, stack truth and underflow, signatures and the
P2SH redeem / witness scripts still need fuller execution against
the spent output, which the bundle does not carry; the P2SH /
witness sigop terms remain unchecked (round 44). An undefined
opcode inside a conditional still verifies, because whether that
branch executes depends on stack values this check does not
track. None of this touches the legacy answer: mail issued
outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`:
  `_FIRST_UNDEFINED_OPCODE`, the depth-zero check in
  `_script_sig_limit_violation`, docstring and comment passages.
- Tests: 1 new (every byte 0xBA..0xFF rejecting in the open;
  the boundary forms named, also after balanced conditionals;
  constructor refusing; inside a conditional, in a push payload,
  `OP_NOP10` in the open and change-script shapes still
  verifying). 155 → **156 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` round-52
  passage, test count; `proof-of-concept/README.md` passage and
  count.

## Sources

- Opcode assignments at the top of the space — `OP_NOP10` 0xB9,
  `OP_CHECKSIGADD` 0xBA ("only available in tapscript"),
  0xBB..0xFE unassigned outside tapscript and failing if
  executed there, `OP_INVALIDOPCODE` 0xFF failing if executed
  (script opcode references, consulted 2026-12-13).
- Tapscript scope: its rules, including `OP_CHECKSIGADD` and the
  `OP_SUCCESSx` hooks (0xBB..0xFE among them), apply only to a
  taproot script-path spend's leaf script in the witness, never
  to a `scriptSig` (BIP 342, consulted 2026-12-13).
- This repo's own verifier (round 51) — reproduced against it
  directly (0xBA / 0xBB / 0xFE / 0xFF in the open and 0xBA after
  a balanced conditional, honest branches, all verified as
  included).

## What remains open

Script execution itself (signatures, stack truth and underflow,
executed branches), P2SH/witness sigop terms and redeem/witness
script limits (need spent outputs), other chains' era/activation
rules, Signet block-signing check, public-key identity binding
and revocation (author, recipient server, recipient client),
canonicalization freeze for real mail (MIME/encodings/
encoded-words), algorithm agility for long-term archives,
most-work following, live Signet issuance (environment-blocked:
no synced node, no test coins), short skews under the width cap,
cap constants for non-Bitcoin block intervals, remaining
context-dependent transaction-validity checks (input
existence/value, signatures, BIP 68), SMTP integration,
independent review.

## Resumo em português

Opcodes indefinidos em profundidade zero. Todo byte até
OP_NOP10 (0xB9) é atribuído; acima dele não há significado
legado: 0xBA é OP_CHECKSIGADD, definido só em tapscript,
0xBB..0xFE não são atribuídos fora de tapscript (lá são os
ganchos OP_SUCCESSx) e 0xFF é o opcode inválido. Um scriptSig
nunca é tapscript, então executado cada um falha como opcode
ruim — e fora de qualquer condicional a execução
necessariamente o alcança (argumento da rodada 48). Dentro de
um condicional o mesmo byte pode estar no ramo que nunca
executa e continua verificando, assim como bytes em payload de
push, no scriptPubKey de troco e o OP_NOP10 em aberto.
Reproduzido nesta rodada: âncoras com 0xBA, 0xBB, 0xFE ou 0xFF
em aberto e 0xBA após um condicional balanceado verificavam
como incluídas. Agora cada byte de 0xBA a 0xFF rejeita em
aberto nos dois caminhos (emissão e recibo) nomeando o opcode
indefinido, e o construtor se recusa a modelá-lo. Testes 155 →
**156/156**, demo limpo.
