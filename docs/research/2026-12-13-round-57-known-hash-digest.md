# Research Round 57 — 2026-12-13 — Known Hash Digest

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 54–56 tracked the known stack
contents through literal pushes, deterministic stack/arithmetic
forms, decidable conditional branches and known-count
`OP_CHECKMULTISIG` forms, but a hash opcode still replaced its
input with an unknown placeholder even when the input was known.

## The digest of a known element is known

`OP_RIPEMD160`, `OP_SHA1`, `OP_SHA256`, `OP_HASH160` and
`OP_HASH256` are deterministic functions of the top element.
When that element is known — a literal push, a computed value,
the contents carried through a conditional or a multisig form —
the digest is known too, because the verifier can simply run
the hash. Treating it as unknown threw away decidable failures:
every digest is 20 or 32 bytes, past the 4-byte script-number
limit, so a numeric opcode, a multisig count or a PICK/ROLL
index reading a digest fails execution necessarily; a branch
testing a digest is decidable; and `OP_EQUALVERIFY` against a
wrong digest, or `OP_SIZE` against the wrong length, fails
necessarily. Only a hash of an unknown element (a signature
result, say) remains a placeholder.

RIPEMD-160 is implemented in pure Python in the PoC, pinned to
the published vectors (empty input →
`9c1185a5c5e9fc54612808977ee8f548b2258d31`), so the verdict does
not depend on whether the platform's crypto library still
offers the algorithm — current OpenSSL builds only expose it
through the legacy provider, which many installations do not
load. A verifier whose answer changes with the host's crypto
configuration would accept an anchor on one machine and reject
it on another; the intrinsic-validity check must be a function
of the bundle alone.

Reproduced this round against the round-56 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
`OP_1 OP_SHA256 OP_1ADD` (likewise `OP_SHA1`, `OP_RIPEMD160`,
`OP_HASH160`, `OP_HASH256`), dummy / 0 / `OP_1 OP_HASH256
OP_CHECKMULTISIG OP_0 OP_VERIFY`, `OP_1 OP_SHA256 OP_IF
OP_RETURN OP_ENDIF`, `OP_1 OP_SHA256 OP_SIZE <31>
OP_EQUALVERIFY`, `OP_1 OP_SHA256 <32 zero bytes>
OP_EQUALVERIFY` and `OP_1 OP_RIPEMD160 <20 zero bytes>
OP_EQUALVERIFY` each verified as included — in blocks whose
validation fails on that input.

## What changed

- `_known_stack_step`'s hash branch now computes the digest
  when the top element is known (`_hash_opcode_digest`, with
  `_ripemd160` in pure Python); a hash of an unknown element
  stays a placeholder. Comment block, docstrings and the
  constructor / inclusion comments now span rounds 39–57.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form. Earlier rounds' test shapes that read a
  hash result as unknown (unknown branch, unknown multisig
  count, unknown conditional depth) were updated to the
  signature-result shapes that still verify.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-57 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

A hash of an unknown element, signatures themselves and the
P2SH redeem / witness scripts still need fuller execution
against the spent output, which the bundle does not carry; the
dummy element's emptiness and the P2SH / witness sigop terms
remain unchecked (rounds 44, 54). None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not fabricate
it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: pure-Python `_ripemd160`,
  `_hash_opcode_digest`, known-digest step in
  `_known_stack_step`, docstring and comment passages.
- Tests: 1 new (ten known-digest failure shapes rejecting
  named, covering all five hash opcodes, the multisig-count,
  known-branch, OP_SIZE and wrong-digest forms; constructor
  refusing; the pinned SHA-256 / RIPEMD-160 / HASH160 digests
  of `0x01` under OP_EQUALVERIFY, OP_SIZE reading 32, the
  nonzero digest under OP_VERIFY, a hash of an unknown
  signature result, push payloads and change-script shapes
  still verifying), earlier rounds' refuted hash-result shapes
  updated to signature-result shapes. 160 → **161 tests, all
  passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-57 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Hash opcode semantics — `OP_RIPEMD160` / `OP_SHA1` /
  `OP_SHA256` replace the top element with its digest,
  `OP_HASH160` is RIPEMD-160 of SHA-256 and `OP_HASH256` is
  SHA-256 of SHA-256; numeric opcodes read operands as script
  numbers limited to 4 bytes (script opcode references,
  consulted 2026-12-13).
- RIPEMD-160 test vectors — empty string and "abc" digests
  from the algorithm's published vector set; the pure-Python
  implementation was also cross-checked against the platform
  library on random inputs of 14 lengths during this round.
- This repo's own verifier (round 56) — reproduced against it
  directly (`OP_1 OP_SHA256 OP_1ADD` and the other shapes
  above, honest branches, all verified as included).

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

Digest de hash conhecido. Os opcodes `OP_RIPEMD160`, `OP_SHA1`,
`OP_SHA256`, `OP_HASH160` e `OP_HASH256` são funções
determinísticas do elemento do topo: quando ele é conhecido, o
digest também é — basta o verificador executar o hash. Todo
digest tem 20 ou 32 bytes, acima do limite de 4 bytes do número
de script, então opcode numérico, contagem de multisig ou índice
de PICK/ROLL lendo um digest falha necessariamente, um ramo que
testa um digest é decidível, e `OP_EQUALVERIFY` contra digest
errado falha necessariamente. Só o hash de elemento desconhecido
continua marcador. O RIPEMD-160 foi implementado em Python puro,
fixado nos vetores publicados, para o veredito não depender de a
biblioteca de criptografia da plataforma ainda oferecê-lo.
Reproduzido nesta rodada: âncoras com `OP_1 OP_SHA256 OP_1ADD`
(idem os outros quatro hashes), dummy / 0 / `OP_1 OP_HASH256
OP_CHECKMULTISIG OP_0 OP_VERIFY`, `OP_1 OP_SHA256 OP_IF
OP_RETURN OP_ENDIF`, `OP_1 OP_SHA256 OP_SIZE <31>
OP_EQUALVERIFY` e digests errados sob `OP_EQUALVERIFY`
verificavam como incluídas. Testes 160 → **161/161**, demo limpo.
