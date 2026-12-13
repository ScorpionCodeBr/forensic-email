# Research Round 45 — 2026-12-13 — The Anchor's ScriptSig Must Be Executable

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 39–44 made the anchor transaction
intrinsically valid on paper (outpoints, money, weight, era,
sigops). None of them asked whether its inputs can execute.

## The trap: counted, weighed, and unexecutable

Each input `scriptSig` is executed when the block is validated,
whatever output it spends, so the script execution limits bind
it from its own bytes alone: at most 10,000 bytes
(`MAX_SCRIPT_SIZE`), at most 201 non-push operations
(`MAX_OPS_PER_SCRIPT` — every opcode above `OP_16` counts,
including in branches that never execute), no pushed element
over 520 bytes (`MAX_SCRIPT_ELEMENT_SIZE`, likewise checked
whether or not the branch executes), and no truncated push,
which the interpreter cannot even read. A witness spend only
tightens the form — its `scriptSig` must be empty, or the
single push of the nested witness program — so these limits
are necessary in every form, legacy, nested or native.

The change output's `scriptPubKey` is the opposite case: it is
not executed at creation, so an oversized or op-heavy one is
merely unspendable later and still sits in real blocks. Round
44's legacy sigop term counts output scripts without executing
them, which is exactly why that term applies to outputs and
these limits do not. Applying execution limits to outputs
would over-reject; applying them nowhere under-rejects.

Reproduced this round against the round-44 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries 202
`OP_NOP` (202 non-push operations), one pushing a 521-byte
element, one carrying 10,027 bytes of well-formed pushes, and
one carrying a truncated push each verified as included — in
blocks whose validation fails executing that input.

## What changed

- `_script_sig_limit_violation(script)`: size first, then an
  opcode walk skipping push payloads (direct pushes and
  `OP_PUSHDATA1/2/4`); opcodes above `OP_16` count toward the
  201, pushed elements over 520 bytes and truncated pushes
  (declared length past the script end, or a cut length field)
  are violations.
- `_anchor_tx_intrinsically_valid` applies it to every input
  `scriptSig`, naming the violation. Both anchor paths
  (issuance and receipt, which share the inclusion check)
  inherit it, and `embed_anchor` refuses to construct the
  excess.
- Exactly at each limit still verifies: 201 operations, a
  520-byte push (payload bytes are not operations), a
  10,000-byte `scriptSig`. The same shapes in the change
  `scriptPubKey` still verify, by design.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-45 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

These are necessary conditions, not execution: the verifier
still does not run the script, so a `scriptSig` within the
limits can still fail against the spent output (signatures,
stack truth, disabled opcodes in executed positions, stack
size), and the P2SH redeem and witness scripts — which need
the spent outputs — remain unchecked, as do the P2SH/witness
sigop terms (round 44). Tapscript (BIP 342) relaxes the size
and op limits for the witness script itself; it does not
relax the `scriptSig`, which a Taproot spend must leave empty,
so the limits here stand. The limits are applied as the
current consensus execution rules, like the weight and sigop
caps before them; a pre-limit historical era is not modelled,
and an anchor for issuance is in any case a modern block.
None of this touches the legacy answer: mail issued outside
the protocol still carries nothing in its artifacts showing
the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_MAX_SCRIPT_SIZE`,
  `_MAX_OPS_PER_SCRIPT`, `_MAX_SCRIPT_ELEMENT_SIZE`, `_OP_16`,
  `_script_sig_limit_violation`, the check in
  `_anchor_tx_intrinsically_valid`, docstring and comment
  passages.
- Tests: 1 new (202 `OP_NOP` rejecting with the 201 limit
  named, exactly 201 verifying; 200 `OP_NOP` in an unexecuted
  branch still counting to 202 with `OP_IF`/`OP_ENDIF`; a
  521-byte push rejecting, also unexecuted, exactly 520
  verifying with opcode-shaped payload; exactly 10,000 bytes
  verifying, 10,001 rejecting; a truncated push rejecting;
  the same shapes in the change script verifying; constructor
  refusing the excess). 148 → **149 tests, all passing**;
  demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-45 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Script execution limits (`MAX_SCRIPT_SIZE` 10,000,
  `MAX_OPS_PER_SCRIPT` 201, `MAX_SCRIPT_ELEMENT_SIZE` 520,
  `MAX_STACK_SIZE` 1,000) as consensus constants for legacy
  and SegWit v0 scripts, with Tapscript (BIP 342) relaxing
  the size/op limits for the witness script only (script-
  limitations and consensus-rules references, consulted
  2026-12-13).
- Interpreter behaviour behind the static count: a push over
  520 bytes fails whether or not the branch executes, and an
  opcode above `OP_16` increments the operation counter in
  non-executed branches too (interpreter step semantics,
  consulted 2026-12-13).
- BIP 141 / BIP 144 (SegWit): a witness spend's `scriptSig`
  is empty, or for nested SegWit the single push of the
  witness program — the form only tightens.
- This repo's own verifier (rounds 39–44) — the intrinsic-
  validity discipline this joins; reproduced against the
  round-44 code directly (202 `OP_NOP`, 521-byte push,
  10,027-byte and truncated-push `scriptSig`s, honest
  branches, all verified as included).

## What remains open

Script execution itself (signatures, stack truth, disabled
opcodes, stack size), P2SH/witness sigop terms and redeem/
witness script limits (need spent outputs), other chains'
era/activation rules, Signet block-signing check, public-key
identity binding and revocation (author, recipient server,
recipient client), canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin
block intervals, remaining context-dependent
transaction-validity checks (input existence/value,
signatures, BIP 68), SMTP integration, independent review.

## Resumo em português

O scriptSig da âncora precisa ser executável. Cada scriptSig de
entrada é executado na validação do bloco, qualquer que seja a
saída gasta (um gasto witness só aperta a forma: scriptSig
vazio ou o push único do programa witness aninhado), então os
limites de execução valem a partir dos próprios bytes: no
máximo 10.000 bytes, no máximo 201 operações que não são push
(opcodes acima de OP_16, contados também em ramos não
executados), nenhum elemento empurrado acima de 520 bytes
(também checado fora de execução) e nenhum push truncado, que
o interpretador nem consegue ler. O scriptPubKey da saída de
troco é o caso oposto: não é executado na criação, então as
mesmas formas ali continuam verificando — apenas inexequíveis
depois; o termo legacy de sigops da rodada 44 conta scripts de
saída sem executá-los, e é por isso que ele vale para saídas e
estes limites não. Reproduzido nesta rodada: âncoras com
scriptSig de 202 OP_NOP, um push de 521 bytes, 10.027 bytes de
pushes bem-formados e um push truncado verificavam como
incluídas, embora a validação do bloco falhe executando essa
entrada. Agora o excesso rejeita nos dois caminhos (emissão e
recibo), o construtor se recusa a modelá-lo, e scriptSigs
exatamente no limite continuam verificando. Limite honesto:
são condições necessárias, não execução — assinaturas, verdade
da pilha e os scripts redeem/witness seguem sem checagem.
Testes 148 → **149/149**, demo limpo.
