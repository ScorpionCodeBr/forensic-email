# Research Round 46 — 2026-12-13 — Opcodes That Fail by Presence

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 45 bounded the anchor's `scriptSig`
by size, operation count and element size. It did not ask which
opcodes the interpreter refuses outright.

## The trap: inside the limits, refused on sight

Most opcodes fail only when executed, so their presence in a
`scriptSig` proves nothing without the spent output and the
stack. Two families are different:

- The fifteen opcodes disabled in 2010 — the splice forms
  `OP_CAT`, `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`, the bitwise
  forms `OP_INVERT`, `OP_AND`, `OP_OR`, `OP_XOR`, and the
  multiplication forms `OP_2MUL`, `OP_2DIV`, `OP_MUL`,
  `OP_DIV`, `OP_MOD`, `OP_LSHIFT`, `OP_RSHIFT` — are refused
  by the interpreter before it asks whether the branch
  executes. One inside an unexecuted `OP_IF` branch fails
  exactly as one in the open does.
- `OP_VERIF` and `OP_VERNOTIF` fail the same way: their opcode
  values sit inside the `OP_IF`..`OP_ENDIF` range the
  interpreter always evaluates, so no branch hides them.

The merely reserved forms (`OP_RESERVED`, `OP_VER`,
`OP_RESERVED1`, `OP_RESERVED2`) and `OP_RETURN` are the
opposite case — they fail only when executed — so refusing
them on presence would over-reject a `scriptSig` that parks
them in a branch that never runs. Bytes inside a data push
are not opcodes at all, and the change output's
`scriptPubKey` is not executed at creation (round 45's line),
so the same bytes in either place still verify. A witness
spend only tightens the form — its `scriptSig` must be empty
or the single nested-program push — so the refusal is
necessary in every form, legacy, nested or native. In
Tapscript these byte values are redefined as success
opcodes, but Tapscript is a witness script, never a
`scriptSig`; a Taproot spend's `scriptSig` must be empty, so
the redefinition does not reach here.

Reproduced this round against the round-45 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
`OP_CAT`, one carrying `OP_CAT` inside an unexecuted branch,
one carrying `OP_VERIF`, one carrying `OP_VERNOTIF` inside an
unexecuted branch, and one carrying `OP_LSHIFT` each verified
as included — in blocks whose validation fails on that input.

## What changed

- `_DISABLED_OPCODES` (the fifteen, named) and
  `_ALWAYS_FAILING_OPCODES` (`OP_VERIF`, `OP_VERNOTIF`);
  `_script_sig_limit_violation` refuses either in opcode
  position, naming the opcode, in interpreter order —
  operation count first (round 45), then the disabled
  refusal — and skipping push payloads as before.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the excess.
- Still verifying, by design: reserved forms and `OP_RETURN`
  in an unexecuted branch, `OP_SIZE` / `OP_EQUAL` beside the
  disabled ranges, disabled bytes inside a push payload, and
  the same opcodes in the change `scriptPubKey`.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-46 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Presence is all this round decides. Opcodes that fail only
when executed — reserved forms, `OP_RETURN`, a failing
`OP_VERIFY`, signature checks, stack truth, stack size —
still need execution against the spent output, which the
bundle does not carry, and the P2SH redeem and witness
scripts remain unchecked, as do the P2SH/witness sigop terms
(round 44). The disabled set is applied as the current
consensus rule, like the weight, sigop and execution limits
before it; a pre-2010 historical era is not modelled, and an
anchor for issuance is in any case a modern block. None of
this touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_DISABLED_OPCODES`,
  `_ALWAYS_FAILING_OPCODES`, the refusal in
  `_script_sig_limit_violation`, docstring and comment
  passages.
- Tests: 1 new (all fifteen disabled opcodes rejecting,
  named, in the open and in an unexecuted branch;
  `OP_VERIF` / `OP_VERNOTIF` likewise; constructor refusing;
  reserved forms and `OP_RETURN` unexecuted, `OP_SIZE` /
  `OP_EQUAL`, push-payload bytes and change-script opcodes
  still verifying). 149 → **150 tests, all passing**; demo
  clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-46 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- The fifteen disabled opcodes and the rule that a script
  containing one must abort and fail, splice / bitwise /
  arithmetic tables with opcode values (script opcode
  references, consulted 2026-12-13).
- Interpreter order behind the unexecuted-branch behaviour:
  the disabled refusal happens before the interpreter asks
  whether the branch executes, and `OP_VERIF` / `OP_VERNOTIF`
  are invalid even in an unexecuted branch while
  `OP_RESERVED` / `OP_VER` / `OP_RESERVED1` / `OP_RESERVED2`
  are invalid only when executed (interpreter step semantics
  and opcode references, consulted 2026-12-13).
- BIP 342 (Tapscript): the same byte values are success
  opcodes in a Tapscript witness script, which never reaches
  a `scriptSig` — a Taproot spend's `scriptSig` is empty.
- This repo's own verifier (rounds 39–45) — the intrinsic-
  validity discipline this joins; reproduced against the
  round-45 code directly (`OP_CAT`, unexecuted `OP_CAT`,
  `OP_VERIF`, unexecuted `OP_VERNOTIF`, `OP_LSHIFT`, honest
  branches, all verified as included).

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

Opcodes que falham pela mera presença. As quinze formas
desativadas em 2010 (OP_CAT, OP_SUBSTR, OP_LEFT, OP_RIGHT,
OP_INVERT, OP_AND, OP_OR, OP_XOR, OP_2MUL, OP_2DIV, OP_MUL,
OP_DIV, OP_MOD, OP_LSHIFT, OP_RSHIFT) são recusadas pelo
interpretador antes de ele perguntar se o ramo executa, e
OP_VERIF / OP_VERNOTIF ficam no intervalo OP_IF..OP_ENDIF
sempre avaliado — nenhum ramo não executado esconde qualquer
um deles. As formas meramente reservadas e OP_RETURN são o
caso oposto: só falham quando executadas, então a presença
delas num ramo que nunca roda continua verificando, assim
como bytes desativados dentro do payload de um push (são
dados, não opcodes) e os mesmos opcodes no scriptPubKey de
troco, que não é executado na criação. Reproduzido nesta
rodada: âncoras com scriptSig carregando OP_CAT, OP_CAT num
ramo não executado, OP_VERIF, OP_VERNOTIF num ramo não
executado e OP_LSHIFT verificavam como incluídas, embora a
validação do bloco falhe nessa entrada. Agora cada uma
rejeita nos dois caminhos (emissão e recibo), com o opcode
nomeado, e o construtor se recusa a modelá-la. Limite
honesto: é só presença — assinaturas, verdade da pilha,
tamanho da pilha e os scripts redeem/witness seguem sem
checagem. Testes 149 → **150/150**, demo limpo.
