# Research Round 70 — 2026-12-14 — Nested P2WPKH Impossible CHECKSIG (BIP 141)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 69 matched the nested version-0
witness contents to the program by hash. This round reads the
check BIP 141 runs next inside a nested P2WPKH witness.

## The check after the hash

For a 20-byte version-0 program, BIP 141 requires exactly 2
witness items, the HASH160 of the second (the public key)
matching the program — and then: "the signature is verified
against the public key with CHECKSIG operation. The verification
must result in a single TRUE on the stack."

That check has era-free impossible forms, already read elsewhere
in this verifier. A signature that cannot verify from its own
bytes (round 61: empty, under 9 bytes, or strict-DER with a zero
or out-of-range scalar) and a public key naming no curve point
(rounds 58–60: malformed encoding, off-curve, or a hybrid header
whose parity disagrees with its written-out y) make CHECKSIG
false whatever the sighash is — and the sighash is the only part
that needs the spent output the bundle does not carry. Round 69
stopped at the hash, so a program built from the HASH160 of a
key that names no point, or an empty signature beside a real
key, passed.

Reproduced this round against the round-69 code, each with an
honest Merkle branch at a modern pinned-mainnet height: an empty
signature, a 1-byte signature, a malformed key, an off-curve
x = 0 key and a parity-mismatched hybrid key — each key's
HASH160 as the nested program — verified as included. Round
69's own still-verify list even carried the empty signature.

One tempting extension is not consensus and was not taken:
compressed-only public keys in version-0 witness programs is
relay policy (BIP 143, "Restrictions on public key type": "As a
default policy, only compressed public keys are accepted in
P2WPKH and P2WSH... Transactions that break this rule will not
be relayed or mined by default"), preparation for a possible
future soft fork — not a block-validity rule. An uncompressed
or parity-matching hybrid key naming a real point therefore
still verifies here, pinned by test.

## What changed

- `_witness_form_violation` now also refuses, beside a push of
  a nested 20-byte version-0 program whose HASH160 check
  passes: a first witness item that is a signature that cannot
  verify in any era, and a second item that is no public key
  naming a curve point. Both anchor paths (issuance and
  receipt, which share the inclusion check) inherit it, and
  `embed_anchor` refuses to construct the forms.
- Round 69's test corrected: its still-verify empty-signature
  case beside a nested P2WPKH program moved to this round's
  rejecting forms.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-70 passage and
  test count; proof-of-concept README passage and count.
- Tests 173 → **174/174**, demo clean.

## Honest limits

A plausible signature still verifies unread: whether it actually
verifies needs the BIP 143 sighash, which reads the spent
output's value and scriptPubKey. A non-strict-DER signature of
plausible length also stays unread here — its BIP 66 reading
needs the verifier-pinned era plumbed into the witness check
(round 65's gate), a separate step. The native form stays
unjudged: an empty scriptSig exposes no program, so neither the
hash match nor this check can be tied to anything from the
anchor bytes. Inside a matching nested P2WSH witness, the
witnessScript's execution against its stack likewise stays
unread. None of this touches the legacy answer: mail issued
outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

## Sources

- BIP 141 (Segregated Witness, consensus layer): a 20-byte
  version-0 program is P2WPKH — exactly 2 witness items,
  signature and public key, HASH160 of the public key matching
  the program, then "the signature is verified against the
  public key with CHECKSIG operation. The verification must
  result in a single TRUE on the stack" (bitcoin.org/bip/141,
  consulted 2026-12-14).
- BIP 143 (Transaction Signature Verification for Version 0
  Witness Program), "Restrictions on public key type":
  compressed-only keys in P2WPKH/P2WSH are default relay
  policy, not consensus — quoted via the search result
  reproducing the BIP text (consulted 2026-12-14).
- This repo's own verifier (round 69) — reproduced against it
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
length/contents/era rules), the BIP 66 strict-DER reading of a
nested P2WPKH signature and the witnessScript execution inside
a matching nested P2WSH witness, non-canonical push encoding of
a nested program, BIP 68 relative lock-time satisfaction
against the spent output, P2SH/witness sigop terms and
redeem/witness script limits (need spent outputs), other
chains' era/activation rules, Signet block-signing check,
public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real
mail (MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures under a real sighash,
BIP 68), SMTP integration, independent review.

## Resumo em português

CHECKSIG impossível no P2WPKH aninhado (BIP 141). A rodada 69
conferia o conteúdo da testemunha contra o programa pelo hash,
mas o BIP 141 então verifica o primeiro item como assinatura
contra o segundo como chave pública com CHECKSIG, e o resultado
precisa ser um único TRUE. Uma assinatura que não pode verificar
a partir dos próprios bytes (vazia, com menos de 9 bytes, ou com
escalar zero ou fora do intervalo) ou uma chave que não nomeia
nenhum ponto da curva (malformada, fora da curva, ou híbrida com
paridade incompatível) torna essa verificação falsa em qualquer
era, qualquer que seja o sighash — e um programa montado a
partir do HASH160 de uma chave assim passava. Reproduzido nesta
rodada: assinatura vazia, assinatura de 1 byte, chave malformada,
chave fora da curva com x = 0 e chave híbrida com paridade
incompatível verificavam como incluídos. Agora rejeitam nos dois
caminhos de âncora. Uma extensão tentadora não foi adotada:
chaves só comprimidas em programas de versão 0 é política de
retransmissão (BIP 143), não consenso, então uma chave não
comprimida ou híbrida com paridade compatível nomeando um ponto
real continua verificando. Testes 173 → **174/174**, demo limpo.
