# Research Round 63 — 2026-12-14 — Timelock Peek Argument

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 54–62 tracked known stack contents
through deterministic forms, decidable branches, known-count
multisig, known hash digests, signature checks that cannot pass
and the NULLDUMMY dummy, but the timelock peeks were still
wholly uncharged — recorded since round 53 as era-dependent.
Part of that era dependence is decidable from context the
verifier already pins.

## The peek reads its argument where it is enforced

`OP_CHECKLOCKTIMEVERIFY` (BIP 65) and `OP_CHECKSEQUENCEVERIFY`
(BIP 112) redefine `OP_NOP2` / `OP_NOP3`. Before activation they
are no-ops that read nothing; where enforced, each peeks at the
top stack element as a script number of at most 5 bytes and
fails execution when:

- the stack is empty;
- the argument is longer than 5 bytes (the script-number
  reader refuses it);
- the argument's value is negative.

All three are decidable from the known contents alone, whatever
transaction fields the argument would then be compared against.
Era is read the round-43/62 way — from the chain the verifier
pinned (`expected_chain`) and the claimed height, never from a
bundle assertion:

- pinned mainnet at or after 388,381: CLTV enforced;
- pinned mainnet at or after 419,328: CSV enforced (in the
  window between, CLTV binds and CSV is still a no-op);
- pinned Signet at every height an anchor can sit at: both
  activation heights are 1 there;
- before activation, unpinned, or on an unmodelled chain: the
  peeks stay no-ops, as they were when the forms were created.

An unknown top element — a signature-check result — stays a
placeholder. The peek pops nothing, so the known contents below
and the argument itself carry on unchanged.

Reproduced this round against the round-62 code, each with an
honest Merkle branch at a modern pinned-mainnet height: an
anchor whose `scriptSig` carries `OP_1NEGATE` under either
peek, either peek on an empty stack, a 6-byte argument under
either, and `OP_1 OP_SHA256 OP_CHECKLOCKTIMEVERIFY` (a known
32-byte argument, round 57) each verified as included — in
blocks whose validation fails on that input. The same gap had
quietly shaped older test fixtures: round 53's still-verifies
list carried both peeks on an empty stack and round 54's a
6-byte peek operand; both now use forms that pass the argument
check (known zero, 5 bytes).

## What changed

- `_anchor_tx_intrinsically_valid` computes `cltv_enforced` /
  `csv_enforced` from the pinned chain and claimed height and
  threads them through `_script_sig_limit_violation` into
  `_known_stack_step`, where an enforced peek on an empty
  stack or a known over-long or negative argument rejects
  named. Activation-height constants sit beside the SegWit
  one; comment block, docstrings and the constructor /
  inclusion comments now span rounds 39–63.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form in an enforced era (its own `chain_name`
  and height are the era source there).
- Older still-verifies fixtures that used an empty-stack peek
  or a 6-byte operand now use a known zero / 5-byte argument.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-63 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Before activation, unpinned and on unmodelled chains the peeks
remain no-ops; an unknown top element remains a placeholder.
What the argument is compared against is still unread: the
transaction's `nLockTime` value and lock type and the input's
sequence finality (CLTV), the transaction version and the
input's sequence value, type and disable flag (CSV), and
relative lock-time satisfaction against the spent output's
confirmation (BIP 68) — transaction and spent-output context
for later slices. P2SH / witness sigop terms and redeem /
witness script limits likewise still need spent outputs. None
of this touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## Sources

- BIP 65, "OP_CHECKLOCKTIMEVERIFY" — redefines NOP2; script
  fails when the stack is empty, the top item is less than 0,
  the lock types differ, the top item exceeds `nLockTime`, or
  the input sequence is `0xffffffff`; the argument is read as
  a script number of up to 5 bytes; not enabled, it is a NOP
  (bitcoin.org/bip/65, consulted 2026-12-14).
- BIP 112, "OP_CHECKSEQUENCEVERIFY" — redefines NOP3; script
  fails when the stack is empty or the top item is less than
  0, then compares against the input sequence under BIP 68
  masking; argument likewise read at up to 5 bytes
  (bitcoin.org/bip/112, consulted 2026-12-14).
- Activation heights 388,381 (BIP 65) and 419,328 (BIPs
  68/112/113) on mainnet, and height 1 for both on Signet —
  the buried-deployment heights in the reference chain
  parameters (consulted 2026-12-14).
- This repo's own verifier (round 62) — reproduced against it
  directly (negative, empty-stack and 6-byte arguments under
  both peeks, honest branches, modern pinned mainnet, all
  verified as included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys, non-strict DER encodings,
branches testing unknown elements, unknown multisig counts,
values after `OP_IFDUP` on an unknown top or `OP_ROLL` with an
unknown index), the timelock comparisons against transaction
fields (nLockTime / version / sequence) and BIP 68 relative
lock-time satisfaction, other era-dependent encoding rules,
P2SH/witness sigop terms and redeem/witness script limits
(need spent outputs), other chains' era/activation rules,
Signet block-signing check, public-key identity binding and
revocation (author, recipient server, recipient client),
canonicalization freeze for real mail (MIME/encodings/
encoded-words), algorithm agility for long-term archives,
most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin
block intervals, remaining context-dependent
transaction-validity checks (input existence/value,
signatures, BIP 68), SMTP integration, independent review.

## Resumo em português

Argumento dos timelocks. `OP_CHECKLOCKTIMEVERIFY` (BIP 65) e
`OP_CHECKSEQUENCEVERIFY` (BIP 112) redefinem NOP2/NOP3: antes
da ativação são no-ops; onde aplicados, cada um lê o topo da
pilha como número de script de no máximo 5 bytes e falha a
execução se a pilha estiver vazia, se o argumento passar de 5
bytes ou se for negativo. É regra de era, lida da cadeia
fixada pelo verificador e da altura alegada: mainnet fixada em
388.381 (CLTV) / 419.328 (CSV) ou depois, Signet fixada em
qualquer altura em que uma âncora pode estar; antes da
ativação, sem fixação ou com topo desconhecido, continuam sem
inspeção. Reproduzido nesta rodada: argumento negativo, pilha
vazia e argumento de 6 bytes sob os dois peeks verificavam
como incluídos em altura moderna da mainnet fixada. Testes
166 → **167/167**, demo limpo.
