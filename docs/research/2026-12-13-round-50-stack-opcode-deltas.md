# Research Round 50 — 2026-12-13 — Stack-Opcode Deltas in the Guaranteed Depth

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 49's honest limits recorded the
remainder this round closes: only pushes, `OP_DUP`, `OP_DROP` and
the alt-stack moves priced the guaranteed-depth floor, so every
other stack opcode reset the guarantee — including ones whose net
effect is fixed.

## Fixed net effects, priced instead of reset

Every remaining stack-manipulation opcode changes the combined
main-plus-alt count by a fixed amount whenever it succeeds, and
the floor is conditional on success (an underflow or a bad index
fails execution, invalid anyway). So the floor prices them:

- `OP_3DUP` +3; `OP_2DUP` / `OP_2OVER` +2; `OP_OVER` / `OP_TUCK` /
  `OP_DEPTH` / `OP_SIZE` +1;
- the reorder forms `OP_SWAP` / `OP_2SWAP` / `OP_ROT` / `OP_2ROT`
  change nothing; `OP_PICK` pops its index and pushes a copy, also
  net zero; `OP_IFDUP` duplicates only a nonzero top, so it
  guarantees no decrease (floor unchanged — it may add one, which
  the floor does not claim);
- `OP_NIP` −1; `OP_ROLL` pops its index and moves the element, −1;
  `OP_2DROP` −2.

The floor stays sound, not complete. Growth inside a conditional
may never execute, a depth only a still-unmodelled opcode (the
test's `OP_EQUAL`) completes, and bytes in a push payload or in
the change output's `scriptPubKey` still verify; exactly 1,000
through the same opcodes, including the shrinking forms making
room, still verifies. `OP_IFDUP` on a nonzero top at exactly
1,000 would in fact fail execution, but the floor does not track
stack values, so that shape still verifies — recorded
incompleteness, not a claim.

Reproduced this round against the round-49 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries 999
pushes then `OP_2DUP`, 998 then `OP_3DUP`, 999 then `OP_2OVER`,
1,000 then `OP_OVER`, `OP_TUCK`, `OP_DEPTH` or `OP_SIZE`, and
1,000 pushes then `OP_SWAP` then one more push (the shape round
49 recorded as still verifying) each verified as included — in
blocks whose validation fails on that input.

## What changed

- `_STACK_OPCODE_DELTAS` (opcode → guaranteed net delta) and its
  use in `_script_sig_limit_violation`; comment block, docstrings
  and the intrinsic-validity / constructor comments now span
  rounds 39–50.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the excess. Round 49's test example of an unmodelled
  opcode moved from `OP_SWAP` (now priced) to `OP_EQUAL`.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-50 passage and test
  count; proof-of-concept README passage and count.

## Honest limits

Arithmetic, logic, hash and signature opcodes also have fixed or
bounded net effects (binary forms −1, unary forms 0,
`OP_CHECKSIG` −1, the VERIFY forms −2/−1, `OP_CHECKMULTISIG`
data-dependent) and still reset the guarantee; executed branches,
stack truth and underflow, undefined opcodes, signatures and the
P2SH redeem / witness scripts still need fuller execution against
the spent output, which the bundle does not carry; the P2SH /
witness sigop terms remain unchecked (round 44). None of this
touches the legacy answer: mail issued outside the protocol still
carries nothing in its artifacts showing the operator did not
fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_STACK_OPCODE_DELTAS`, the
  priced branch in `_script_sig_limit_violation`, docstring and
  comment passages.
- Tests: 1 new (each guaranteed excess rejecting named as the
  stack limit — every growth form, reorder/`OP_PICK`/`OP_IFDUP`
  carrying the floor to one more push, shrinking forms priced in;
  constructor refusing; exactly-at-limit, conditional growth,
  unmodelled-opcode depth and change-script shapes still
  verifying), round 49's unmodelled example updated.
  153 → **154 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` round-50
  passage, test count; `proof-of-concept/README.md` passage and
  count.

## Sources

- Opcode values and stack effects for the priced forms —
  `OP_2DROP` 0x6d through `OP_TUCK` 0x7d and `OP_SIZE` 0x82
  (script opcode references, consulted 2026-12-13).
- Stack limit: `MAX_STACK_SIZE` is 1,000 elements on the main and
  alt stacks combined, checked during execution (script execution
  references, consulted 2026-12-13).
- This repo's own verifier (round 49) — the guaranteed-depth floor
  this extends; reproduced against the round-49 code directly
  (999 pushes + `OP_2DUP`, 998 + `OP_3DUP`, 999 + `OP_2OVER`,
  1,000 + `OP_OVER` / `OP_TUCK` / `OP_DEPTH` / `OP_SIZE`, and
  1,000 pushes + `OP_SWAP` + push, honest branches, all verified
  as included).

## What remains open

Script execution itself (signatures, stack truth and underflow,
arithmetic/logic/hash/signature opcode deltas, executed branches,
undefined opcodes), P2SH/witness sigop terms and redeem/witness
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

Deltas dos opcodes de pilha na profundidade garantida. A rodada 49
precificava o piso só com pushes, OP_DUP, OP_DROP e movimentos
para a altstack; todo outro opcode de pilha zerava a garantia,
inclusive os de efeito líquido fixo. Agora o piso precifica todos
os opcodes de manipulação de pilha: OP_3DUP +3, OP_2DUP /
OP_2OVER +2, OP_OVER / OP_TUCK / OP_DEPTH / OP_SIZE +1, as formas
de reordenação, OP_PICK e OP_IFDUP nunca encolhendo o piso,
OP_NIP / OP_ROLL −1 e OP_2DROP −2 — sempre que o opcode tem
sucesso, e falha (underflow, índice ruim) já é inválida de
qualquer forma. O piso continua sólido, não completo: crescimento
dentro de condicional, profundidade que só um opcode ainda não
modelado completa e as mesmas formas no scriptPubKey de troco
continuam verificando, assim como exatamente 1.000 pelos mesmos
opcodes. Reproduzido nesta rodada: âncoras com 999 pushes +
OP_2DUP, 998 + OP_3DUP, 999 + OP_2OVER, 1.000 + OP_OVER /
OP_TUCK / OP_DEPTH / OP_SIZE e 1.000 pushes + OP_SWAP + push
verificavam como incluídas acima do limite. Agora cada uma
rejeita nos dois caminhos (emissão e recibo) nomeando o limite da
pilha, e o construtor se recusa a modelá-la. Testes 153 →
**154/154**, demo limpo.
