# Research Round 69 — 2026-12-14 — Nested Version-0 Witness Contents (BIP 141)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 67–68 read the witness field's form
and the nested program's version-0 length. This round reads the
witness contents BIP 141 binds to that program.

## The contents bound to the program

BIP 141 interprets a version-0 witness program by length. At 20
bytes (P2WPKH) "the witness must consist of exactly 2 items
(≤ 520 bytes each). The first one a signature, and the second
one a public key. The HASH160 of the public key must match the
20-byte witness program." At 32 bytes (P2WSH) the witness is an
input stack followed by a serialized `witnessScript`
(≤ 10,000 bytes; the preceding stack items ≤ 520 bytes each),
and "SHA256 of the `witnessScript` must match the 32-byte
witness program."

Where the program sits decides whether the verifier can judge
the contents. In the native form the program is the spent
output's scriptPubKey, which the bundle does not carry, so
nothing is judged. In the P2SH form the program is the
redeemScript, pushed in the anchor's own scriptSig — in hand,
beside the witness itself. So a nested P2WPKH spend whose
witness has 1 or 3 items, or whose public key hashes to
something other than the program, and a nested P2WSH spend
whose witnessScript hashes to something other than the
program, are spends no consensus node accepts, decidable from
the anchor bytes alone.

Reproduced this round against the round-68 code, each with an
honest Merkle branch at a modern pinned-mainnet height: a
1-item and a 3-item P2WPKH witness, a public key whose HASH160
misses the program, and a witnessScript whose SHA256 misses
its program each verified as included — rounds 67–68's own
tests even listed a 1-item witness beside a nested version-0
program among the shapes that still verify.

## What changed

- `_witness_form_violation` now also refuses, beside a push of
  a nested version-0 program: a P2WPKH witness that is not
  exactly 2 items, has an item over 520 bytes, or whose second
  item's HASH160 misses the program; and a P2WSH witness whose
  last item is over 10,000 bytes, has a preceding stack item
  over 520 bytes, or whose last item's SHA256 misses the
  program. Both anchor paths (issuance and receipt, which share
  the inclusion check) inherit it, and `embed_anchor` refuses
  to construct the forms.
- Rounds 67–68's tests corrected: their still-verify nested
  version-0 cases beside an arbitrary 1-item witness moved to
  this round's matching-contents forms (the version-0 length
  cases now use future versions where the witness contents
  carry no rule).
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-69 passage and
  test count; proof-of-concept README passage and count.
- Tests 172 → **173/173**, demo clean.

## Honest limits

The native form stays unjudged: an empty scriptSig exposes no
program, so native witness contents cannot be matched against
anything from the anchor bytes. An empty witness beside the
same push also still verifies — without a witness the push
need not be a redeemScript at all. Nested future versions
(1–16) with any witness still verify: BIP 141 imposes no
contents rule on them, and any later version-specific rule
(and its activation era) is a separate reading. Within a
matching P2WPKH witness, the signature and the public key's
own validity stay unread — the signature's sighash needs the
spent output, which the bundle does not carry; within a
matching P2WSH witness, the witnessScript's execution against
its stack likewise stays unread. None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not
fabricate it.

## Sources

- BIP 141 (Segregated Witness, consensus layer): a 20-byte
  version-0 program is P2WPKH — the witness must consist of
  exactly 2 items (≤ 520 bytes each), signature and public
  key, and the HASH160 of the public key must match the
  program; a 32-byte program is P2WSH — the witness is an
  input stack (≤ 520 bytes per item) followed by a
  `witnessScript` (≤ 10,000 bytes) whose SHA256 must match
  the program (bitcoin.org/bip/141, consulted 2026-12-14).
- This repo's own verifier (round 68) — reproduced against it
  directly (the forms above, honest branches, all verified as
  included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys under any non-constant
sighash, branches testing unknown elements, unknown multisig
counts, values after `OP_IFDUP` on an unknown top or `OP_ROLL`
with an unknown index, non-DER signatures in later multisig
slots), witness contents of the native form and
version-specific witness rules (including any later version's
length/contents/era rules), the P2WPKH signature and public-key
validity and the P2WSH witnessScript execution inside a
matching nested witness, non-canonical push encoding of a
nested program, BIP 68 relative lock-time satisfaction against
the spent output, P2SH/witness sigop terms and redeem/witness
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

Conteúdo da testemunha de versão 0 aninhada (BIP 141). As
rodadas 67–68 liam a forma do campo witness e o comprimento
da versão 0 do programa aninhado, mas nunca o conteúdo que o
BIP 141 vincula a esse programa: no P2WPKH (20 bytes), a
testemunha precisa ter exatamente 2 itens (no máximo 520
bytes cada), assinatura e chave pública, com o HASH160 da
chave batendo com o programa; no P2WSH (32 bytes), o último
item é o witnessScript (no máximo 10.000 bytes) cujo SHA256
precisa bater com o programa, com os itens anteriores da
pilha tendo no máximo 520 bytes cada. Na forma aninhada o
programa está no scriptSig da própria âncora, ao lado da
testemunha, então tudo isso é decidível dos bytes; na forma
nativa o programa é o scriptPubKey do output gasto, que o
pacote não carrega, e nada é julgado. Reproduzido nesta
rodada: testemunha P2WPKH com 1 e com 3 itens, chave pública
cujo HASH160 não bate com o programa e witnessScript cujo
SHA256 não bate verificavam como incluídos. Agora rejeitam
nos dois caminhos de âncora; conteúdo que bate, versões
futuras aninhadas com qualquer testemunha, a forma nativa e
uma testemunha vazia ao lado do mesmo push continuam
verificando. Testes 172 → **173/173**, demo limpo.
