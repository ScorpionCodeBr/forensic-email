# Research Round 68 — 2026-12-14 — Nested Version-0 Program Length (BIP 141)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 67 read the witness field's form and
accepted a nested (P2SH) witness program of any length 2–40 bytes.
This round reads the one length rule BIP 141 actually imposes.

## The version-0 lengths

BIP 141 defines the witness program generically (version byte,
then a direct push of 2–40 bytes), then narrows version 0: a
20-byte program is P2WPKH, a 32-byte program is P2WSH, and "if
the version byte is 0, but the witness program is neither 20 nor
32 bytes, the script must fail." Versions 1–16 carry no such
length rule in BIP 141 (reserved for future extensions; later
rules for a specific version need their own era reading).

Where the program sits decides whether the verifier can judge
it. In the native form the program is the spent output's
scriptPubKey, which the bundle does not carry, so nothing is
judged. In the P2SH form the program is the redeemScript, pushed
in the anchor's own scriptSig — in hand. So a non-empty witness
beside a push of a version-0 program of, say, 21 bytes is a spend
no consensus node accepts, decidable from the anchor bytes alone.

Reproduced this round against the round-67 code, each with an
honest Merkle branch at a modern pinned-mainnet height: nested
version-0 programs of 2, 19, 21, 31, 33 and 40 bytes each
verified as included — round 67's own test even listed the
2-byte version-0 program among the shapes that still verify.

## What changed

- `_witness_form_violation` now also refuses a non-empty witness
  beside a push of a version-0 witness program whose length is
  neither 20 nor 32 bytes. Both anchor paths (issuance and
  receipt, which share the inclusion check) inherit it, and
  `embed_anchor` refuses to construct the form. A PUSHDATA1
  encoding of the same push is read the same way.
- Round 67's test corrected: its shortest-program case is now a
  version-1 program (the version-0 2-byte case moved to this
  round's rejecting set).
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-68 passage and
  test count; proof-of-concept README passage and count.
- Tests 171 → **172/172**, demo clean.

## Honest limits

The native form stays unjudged: an empty scriptSig exposes no
program, so a native version-0 program of a forbidden length
cannot be seen from the anchor bytes. An empty witness beside
the same push also still verifies — without a witness the push
need not be a redeemScript at all; it may simply feed the spent
scriptPubKey. Nested future versions (1–16) at lengths version 0
forbids still verify: BIP 141 imposes no length rule on them,
and any later version-specific rule (and its activation era)
is a separate reading this round does not guess at. The witness
contents themselves (item counts, the P2WPKH signature/pubkey
pair, the P2WSH witnessScript hash) still need the spent output
or the program hash to judge and stay unread. None of this
touches the legacy answer: mail issued outside the protocol
still carries nothing in its artifacts showing the operator did
not fabricate it.

## Sources

- BIP 141 (Segregated Witness, consensus layer): a version-0
  witness program of 20 bytes is P2WPKH, of 32 bytes P2WSH, and
  "if the version byte is 0, but the witness program is neither
  20 nor 32 bytes, the script must fail"; versions 1 to 16 are
  reserved for future extensions with no further interpretation
  (bitcoin.org/bip/141, consulted 2026-12-14).
- This repo's own verifier (round 67) — reproduced against it
  directly (the lengths above, honest branches, all verified as
  included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys under any non-constant
sighash, branches testing unknown elements, unknown multisig
counts, values after `OP_IFDUP` on an unknown top or `OP_ROLL`
with an unknown index, non-DER signatures in later multisig
slots), witness contents and version-specific witness rules
(including any later version's length/era rules and the native
form's unseen program), non-canonical push encoding of a nested
program, BIP 68 relative lock-time satisfaction against the
spent output, P2SH/witness sigop terms and redeem/witness
script limits (need spent outputs), other chains' era/activation
rules, Signet block-signing check, public-key identity binding
and revocation (author, recipient server, recipient client),
canonicalization freeze for real mail (MIME/encodings/
encoded-words), algorithm agility for long-term archives,
most-work following, live Signet issuance (environment-blocked:
no synced node, no test coins), short skews under the width cap,
cap constants for non-Bitcoin block intervals, remaining
context-dependent transaction-validity checks (input
existence/value, signatures under a real sighash, BIP 68), SMTP
integration, independent review.

## Resumo em português

Comprimento do programa de versão 0 aninhado (BIP 141). A rodada
67 lia a forma do campo witness e aceitava programa aninhado
(P2SH) de qualquer comprimento entre 2 e 40 bytes. O BIP 141
estreita a versão 0: 20 bytes é P2WPKH, 32 bytes é P2WSH, e
qualquer outro comprimento precisa falhar. Na forma aninhada o
programa está no scriptSig da própria âncora, então o
comprimento é decidível dos bytes; na forma nativa o programa é
o scriptPubKey do output gasto, que o pacote não carrega, e
nada é julgado. Reproduzido nesta rodada: programas de versão 0
aninhados com 2, 19, 21, 31, 33 e 40 bytes verificavam como
incluídos. Agora rejeitam nos dois caminhos de âncora; versões
futuras aninhadas nesses comprimentos, a forma nativa e uma
testemunha vazia ao lado do mesmo push continuam verificando.
Testes 171 → **172/172**, demo limpo.
