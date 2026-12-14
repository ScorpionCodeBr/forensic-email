# Research Round 56 — 2026-12-13 — Known Multisig Continuation

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 54's honest limits recorded the
remainder this round closes in part: known values past a
`OP_CHECKMULTISIG` form, where tracking stopped even when both
counts are known.

## Past the multisig form

Round 54 read the known counts to reject out-of-range counts and
forms needing more elements than are there, then stopped: the
contents past the form were treated as undecidable. But with both
counts known, the form's stack effect is exact — it pops
keys + signatures + 3 elements (the keys, the signatures, both
counts and the dummy), the contents below survive untouched, and
the result is a known true when no signatures are required (the
matching loop never runs, so every required signature — none —
matched) and an unknown placeholder otherwise, exactly like
`OP_CHECKSIG`'s result since round 54. The VERIFY form pops the
same count and pushes nothing: if its check fails the script
fails there, and if it passes the known contents below are what
runs next, so a necessary failure after it is necessary either
way. Tracking still stops when either count is unknown, where
the pop count itself is undecidable.

Reproduced this round against the round-55 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
dummy / 0 / 0 `OP_CHECKMULTISIG OP_DROP OP_0 OP_VERIFY`, the same
with `OP_DROP OP_DROP`, a known false below the form then
`OP_DROP OP_VERIFY`, dummy / 0 / 0 `OP_CHECKMULTISIG OP_IF
OP_RETURN OP_ENDIF` (the known true makes the branch decidable),
a 1-of-1 form then `OP_DROP OP_0 OP_VERIFY`, a known false below
a 1-of-1 `OP_CHECKMULTISIGVERIFY` then `OP_VERIFY`, and
dummy / 0 / 0 `OP_CHECKMULTISIGVERIFY OP_0 OP_VERIFY` each
verified as included — in blocks whose validation fails on that
input.

## What changed

- `_known_stack_step`'s CHECKMULTISIG branch now applies the
  exact pop and pushes the known-true / unknown-placeholder
  result (nothing for the VERIFY form) when both counts are
  known and enough elements are there, returning still-known;
  an unknown count returns not-known as before. Comment block,
  docstrings and the constructor / inclusion comments now span
  rounds 39–56.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form. Round 54's test shape that the continuation
  now refutes (dummy / 0 / 0 `OP_CHECKMULTISIG OP_0 OP_VERIFY`
  still verifying) was updated to the unknown-count shape that
  still verifies.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-56 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

An unknown count (hash/signature result in either count
position), signatures themselves and the P2SH redeem / witness
scripts still need fuller execution against the spent output,
which the bundle does not carry; the dummy element's emptiness
and the P2SH / witness sigop terms remain unchecked (rounds 44,
54). None of this touches the legacy answer: mail issued outside
the protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: exact-pop continuation in
  `_known_stack_step`, docstring and comment passages.
- Tests: 1 new (seven known-count continuation failure shapes
  rejecting named, including the exact-depth, contents-below,
  known-true-branch and both VERIFY forms; constructor refusing;
  known true consumed exactly, unknown 1-of-1 result testing an
  unknown branch, unknown key count, push payloads and
  change-script shapes still verifying), round 54's refuted
  shape updated. 159 → **160 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-56 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- `OP_CHECKMULTISIG` stack effect — pops the key count, the
  keys, the signature count, the signatures and one extra dummy
  element (m + n + 3 in all), then pushes true when every
  required signature matched a distinct key in order and false
  otherwise, which with zero required signatures is vacuously
  true (script opcode references, consulted 2026-12-13).
- This repo's own verifier (round 55) — reproduced against it
  directly (dummy / 0 / 0 `OP_CHECKMULTISIG OP_DROP OP_0
  OP_VERIFY`, the same with `OP_DROP OP_DROP`, a known false
  below the form then `OP_DROP OP_VERIFY`, dummy / 0 / 0
  `OP_CHECKMULTISIG OP_IF OP_RETURN OP_ENDIF`, a 1-of-1 form
  then `OP_DROP OP_0 OP_VERIFY`, a known false below a 1-of-1
  `OP_CHECKMULTISIGVERIFY` then `OP_VERIFY`, dummy / 0 / 0
  `OP_CHECKMULTISIGVERIFY OP_0 OP_VERIFY`, honest branches, all
  verified as included).

## What remains open

Script execution itself past the decidable prefix (signatures,
branches testing unknown elements, unknown multisig counts,
values after `OP_IFDUP` on an unknown top or `OP_ROLL` with an
unknown index), era-dependent dummy/timelock rules, P2SH/witness
sigop terms and redeem/witness script limits (need spent
outputs), other chains' era/activation rules, Signet
block-signing check, public-key identity binding and revocation
(author, recipient server, recipient client), canonicalization
freeze for real mail (MIME/encodings/encoded-words), algorithm
agility for long-term archives, most-work following, live Signet
issuance (environment-blocked: no synced node, no test coins),
short skews under the width cap, cap constants for non-Bitcoin
block intervals, remaining context-dependent
transaction-validity checks (input existence/value, signatures,
BIP 68), SMTP integration, independent review.

## Resumo em português

Continuação conhecida após multisig. Com as duas contagens
conhecidas, o efeito de pilha da forma `OP_CHECKMULTISIG` é
exato: ela desempilha chaves + assinaturas + 3 elementos (as
chaves, as assinaturas, as duas contagens e o dummy), o conteúdo
abaixo sobrevive intacto, e o resultado é um verdadeiro conhecido
quando nenhuma assinatura é exigida (o laço de correspondência
nunca roda) e um marcador desconhecido nos demais casos, como o
resultado do `OP_CHECKSIG`. A forma VERIFY desempilha a mesma
quantidade e não empilha nada: se a checagem falha, o script falha
ali; se passa, o conteúdo conhecido abaixo é o que roda em
seguida — uma falha necessária depois dela é necessária de
qualquer jeito. Contagem desconhecida continua encerrando a
decidibilidade, pois a própria quantidade desempilhada é
desconhecida. Reproduzido nesta rodada: âncoras com dummy / 0 / 0
`OP_CHECKMULTISIG OP_DROP OP_0 OP_VERIFY`, o mesmo com `OP_DROP
OP_DROP`, um falso conhecido abaixo da forma seguido de `OP_DROP
OP_VERIFY`, dummy / 0 / 0 `OP_CHECKMULTISIG OP_IF OP_RETURN
OP_ENDIF`, uma forma 1-de-1 seguida de `OP_DROP OP_0 OP_VERIFY`,
um falso conhecido abaixo de um `OP_CHECKMULTISIGVERIFY` 1-de-1
seguido de `OP_VERIFY` e dummy / 0 / 0 `OP_CHECKMULTISIGVERIFY
OP_0 OP_VERIFY` verificavam como incluídas. Testes 159 →
**160/160**, demo limpo.
