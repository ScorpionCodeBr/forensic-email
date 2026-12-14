# Research Round 74 — 2026-12-14 — CHECKMULTISIGVERIFY Later-Slot Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 65 read strict DER only in the first
required signature of a known-count multisig form, because the
matching loop reaches a later slot only if the previous signature
matched a key, which the bundle cannot show. That reasoning is
exact for the plain form and incomplete for the VERIFY form.

## The VERIFY form decides every slot

BIP 66 encoding-checks every signature to which ECDSA
verification is applied, and a signature that fails the check
fails the whole script immediately; a valid-DER signature that
fails verification can stop the matching loop and skip the
remaining signatures, which then are never encoding-checked.
For a known non-empty non-DER signature in a later slot of a
known-count `OP_CHECKMULTISIGVERIFY`, both branches fail the
script where BIP 66 is enforced (round 65's gate: pinned
mainnet from 363,725, pinned Signet at every height):

- reached — every earlier signature matched a key, so ECDSA
  verification is applied to this slot and the encoding check
  refuses it;
- never reached — an earlier signature failed to match the
  remaining keys, so the form's result is false and the VERIFY
  refuses that false result.

Reproduced this round against the round-73 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 and
3-of-3 `OP_CHECKMULTISIGVERIFY` forms whose last slot carried
a padded-r signature verified as included. The same form
inside a hash-matching nested P2WSH witnessScript verified
too, through round 72's execution reading.

Boundaries kept deliberate. The plain `OP_CHECKMULTISIG` form
keeps round 65's first-slot reading: its false result can be
negated (`OP_NOT OP_VERIFY` can succeed exactly when the
earlier signature fails and the later slot is never checked,
BIP 66's own example), so a later non-DER slot there still
verifies. Before activation and unpinned, the lax parser may
still read the encoding and the form stays a placeholder. The
empty signature stays exempt and a known false. A strict-DER
later slot, and the form inside a necessarily unexecuted
branch, still verify.

One adjacent form stays open deliberately: plain
`OP_CHECKMULTISIG` immediately followed by `OP_VERIFY` has
the same either-way structure, but this reading tracks stack
contents, not opcode adjacency across conditional structure,
so it is recorded as open rather than guessed.

## What changed

- `_known_stack_step`: in a known-count
  `OP_CHECKMULTISIGVERIFY`, every required signature slot is
  strict-DER-checked where `dersig_enforced`; the plain form
  still checks only the first slot. Both anchor paths inherit
  it (scriptSig, and the nested P2WSH witnessScript through
  round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-74 passage and
  test count; proof-of-concept README passage and count.
- Tests 177 → **178/178**, demo clean.

## Honest limits

The plain form's later slots, plain `OP_CHECKMULTISIG` followed
by `OP_VERIFY`, and any multisig whose counts are unknown stay
unread for encoding; the era gate is unchanged, so unpinned
and pre-activation forms stay placeholders. None of this
touches the legacy answer: mail issued outside the protocol
still carries nothing in its artifacts showing the operator
did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately, while a valid-DER signature failing
  verification can stop execution and skip further signatures
  (bitcoin.org/bip/66, consulted 2026-12-14). Its examples
  include the plain-form later-slot case succeeding under
  OP_NOT when the earlier signature fails.
- This repo's own verifier (round 73) — reproduced against it
  directly (the forms above, honest branches, all verified as
  included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys under any non-constant
sighash, branches testing unknown elements, unknown multisig
counts, values after `OP_IFDUP` on an unknown top or `OP_ROLL`
with an unknown index, non-DER signatures in later slots of
the plain multisig form and in plain `OP_CHECKMULTISIG`
followed by `OP_VERIFY`), witness contents and the sigop term
of the native form, the legacy P2SH redeem sigop term,
version-specific witness rules (including any later version's
length/contents/era/sigop rules), non-canonical push encoding
of a nested program, BIP 68 relative lock-time satisfaction
against the spent output, redeem/witness script limits that
need spent outputs, other chains' era/activation rules, Signet
block-signing check, public-key identity binding and
revocation (author, recipient server, recipient client),
canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures under a real sighash,
BIP 68), SMTP integration, independent review.

## Resumo em português

DER estrito em slots posteriores do CHECKMULTISIGVERIFY
(BIP 66). A rodada 65 lia só a primeira assinatura exigida de
uma forma multisig de contagens conhecidas, porque o laço de
casamento só alcança um slot posterior se a assinatura
anterior casou com uma chave. Na forma VERIFY isso é decidível
mesmo assim: uma assinatura conhecida, não vazia e não-DER num
slot posterior ou é alcançada — e a checagem de codificação do
BIP 66 a recusa — ou nunca é alcançada porque uma anterior não
casou, restando o resultado falso que o VERIFY recusa.
Reproduzido nesta rodada: formas VERIFY 2-de-2 e 3-de-3 com o
último slot padded-r verificavam como incluídas a 900.030
pinado, inclusive dentro de um witnessScript P2WSH aninhado.
Agora rejeitam nos dois caminhos de âncora onde o BIP 66 é
imposto; a forma simples (resultado falso negável), a forma
antes da ativação e a forma sem pin continuam verificando.
Testes 177 → **178/178**, demo limpo.
