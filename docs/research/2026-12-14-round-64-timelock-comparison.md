# Research Round 64 — 2026-12-14 — Timelock Comparison

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 63 read the timelock peeks' argument
(empty stack, over-long, negative) where they are enforced, but
what the argument is compared against stayed unread. Those fields
are in the bundle: the anchor transaction's own `nLockTime`,
version and input sequence. No spent-output context is needed for
the comparison itself.

## The comparison reads fields the bundle carries

Where `OP_CHECKLOCKTIMEVERIFY` (BIP 65) is enforced, a known
argument also fails execution when:

- its lock type differs from `nLockTime`'s — height below
  500,000,000, timestamp at or above;
- it exceeds `nLockTime`;
- this input's sequence is final (`0xffffffff`), which switches
  `nLockTime` off — whatever the argument is, so this binds an
  unknown top element too (every other outcome for that element
  fails earlier or here).

Where `OP_CHECKSEQUENCEVERIFY` (BIPs 68/112) is enforced, a known
argument with the disable flag (`1 << 31`) set checks nothing and
behaves as a NOP. Without it, the peek fails when:

- the transaction version is below 2;
- this input's sequence carries the disable flag;
- the relative lock types (the `1 << 22` type flag) differ;
- the argument masked to type flag plus low 16 bits exceeds the
  sequence masked the same way (unused bits on either side are
  ignored today).

An unknown CSV argument might carry the disable flag, so it stays
a placeholder. Era gating is round 63's, unchanged: pinned mainnet
at or after 388,381 (CLTV) / 419,328 (CSV), pinned Signet at every
height an anchor can sit at; before activation or unpinned, the
peeks remain the NOP2 / NOP3 no-ops they replaced.

Reproduced this round against the round-63 code, each with an
honest Merkle branch at a modern pinned-mainnet height: a CLTV
argument of 1 against `nLockTime` 0, a timestamp argument against
a height `nLockTime` and the mirror form, a zero CLTV argument on
a final sequence (and an unknown argument there), a zero CSV
argument on the builder's default disable-flagged sequence
(`0xfffffffd`), a CSV argument of 5 in a version-1 transaction and
against sequence 3, and both relative-type mismatches each
verified as included — in blocks whose validation fails on that
input. The gap had also shaped older fixtures: round 51's stack
pricing carried both peeks on an argument of 1, round 53's
still-verifies list a zero CSV argument, round 54's a 5-byte CLTV
operand naming a huge timestamp, and round 63's a zero CSV
argument and a 5-byte argument of 1; each now uses a form that
passes the comparison (zero against `nLockTime` 0, a
disable-flagged CSV argument).

## What changed

- `_anchor_tx_intrinsically_valid` threads the parsed version and
  `nLockTime` and each input's sequence through
  `_script_sig_limit_violation` into `_known_stack_step`, where an
  enforced peek now runs the BIP 65 / BIP 112 comparison after
  round 63's argument check and rejects named. BIP 68 flag/mask
  constants sit beside the activation heights; comment block,
  docstrings and the constructor / inclusion comments now span
  rounds 39–64.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form in an enforced era.
- Older fixtures that used a now-failing comparison pass it
  instead (above).
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-64 passage and test
  count; proof-of-concept README passage and count.

## Honest limits

Before activation, unpinned and on unmodelled chains the peeks
remain no-ops; an unknown CSV argument remains a placeholder.
What still needs the spent output is BIP 68 satisfaction itself —
whether the sequence's relative lock has actually elapsed since
that output confirmed (and, for time-type locks, the median-time
of its confirmation) — plus P2SH / witness sigop terms and redeem
/ witness script limits. None of this touches the legacy answer:
mail issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 65, "OP_CHECKLOCKTIMEVERIFY" — script fails when the lock
  types of the top item and `nLockTime` differ, the top item
  exceeds `nLockTime`, or the input sequence is `0xffffffff`;
  values below 500,000,000 are heights, at or above timestamps
  (bitcoin.org/bip/65, consulted 2026-12-14).
- BIP 112, "OP_CHECKSEQUENCEVERIFY" — a top item with the disable
  flag (`1 << 31`) unset fails when the version is below 2, the
  input sequence's disable flag is set, the relative lock types
  differ, or the masked top item exceeds the masked sequence
  (mask: type flag `1 << 22` plus `0x0000ffff`); a set disable
  flag on the argument makes it a NOP (bitcoin.org/bip/112,
  consulted 2026-12-14).
- This repo's own verifier (round 63) — reproduced against it
  directly (the eight forms above, honest branches, modern pinned
  mainnet, all verified as included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys, non-strict DER encodings,
branches testing unknown elements, unknown multisig counts,
values after `OP_IFDUP` on an unknown top or `OP_ROLL` with an
unknown index), BIP 68 relative lock-time satisfaction against
the spent output, other era-dependent encoding rules,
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

Comparação dos timelocks. A rodada 63 lia o argumento; agora a
comparação também é lida, contra campos que o próprio pacote
carrega. Onde o CLTV (BIP 65) é aplicado, um argumento conhecido
falha por tipo de trava diferente do `nLockTime` (altura abaixo
de 500.000.000, timestamp em 500.000.000 ou acima), argumento
além do `nLockTime`, ou sequence do input final (`0xffffffff`) —
este último qualquer que seja o argumento, inclusive topo
desconhecido. Onde o CSV (BIPs 68/112) é aplicado, um argumento
com o flag de desativação (`1 << 31`) não verifica nada; nos
demais casos falham versão abaixo de 2, sequence com flag de
desativação, tipo relativo diferente ou argumento mascarado
(flag de tipo mais os 16 bits baixos) além da sequence
mascarada. Um argumento CSV desconhecido pode carregar o flag,
então continua placeholder; a era é a da rodada 63. Reproduzido
nesta rodada: as oito formas acima verificavam como incluídas em
altura moderna da mainnet fixada. Testes 167 → **168/168**, demo
limpo.
