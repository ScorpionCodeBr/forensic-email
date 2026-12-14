# Research Round 71 — 2026-12-14 — Nested P2WPKH Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 70 read the era-free impossible forms
inside a nested P2WPKH witness and left one form unread: a
non-strict-DER signature of plausible length, whose BIP 66
reading needs the verifier-pinned era. This round plumbs that era
in.

## The encoding check before the sighash

BIP 66 requires strict DER encoding for "every signature passed
to OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, or
OP_CHECKMULTISIGVERIFY, to which ECDSA verification is applied",
and a signature failing `IsValidSignatureEncoding` makes "the
entire script evaluate to false immediately". BIP 141's nested
P2WPKH rule verifies the first witness item against the second
"with CHECKSIG operation" and requires "a single TRUE on the
stack" — that is an ECDSA verification BIP 66 covers, and its
encoding check runs before any sighash is read, so it needs
neither the spent output nor its value. The era gate already
exists in this verifier (round 65: mainnet from 363,725, Signet
at every height, unpinned unread); it simply was not threaded
into the witness check. On mainnet the gate is in fact implied
by the form itself — a witness program can only validly appear
at or after SegWit activation (481,824), long past BIP 66's
363,725 — but the reading stays era-gated for consistency with
rounds 62/65 and for chains whose activation order the verifier
does not pin.

Reproduced this round against the round-70 code, each with an
honest Merkle branch at pinned mainnet height 900,030: a 71-byte
non-DER signature, a non-minimal encoding (null-padded r) and a
negative-integer encoding beside a nested P2WPKH program
verified as included. Rounds 69–70's own fixtures even used the
71-byte non-DER form as their still-verify signature; those
fixtures now carry a strict-DER plausible signature.

Two tempting extensions are not consensus and were not taken:
the sighash flag byte is outside BIP 66's encoding check ("that
flag falls outside of the DER specification, and is unaffected
by this proposal"), and low-s is relay policy. A strict-DER
signature with a SIGHASH_SINGLE|ANYONECANPAY flag or a high s
therefore still verifies here, pinned by test.

## What changed

- `_witness_form_violation` takes `dersig_enforced` (round 65's
  gate, computed from the verifier-pinned chain and claimed
  height) and now also refuses, beside a push of a nested
  20-byte version-0 program whose hash and era-free checks pass:
  a non-empty first witness item that is not strict DER, where
  the rule is enforced. Both anchor paths (issuance and receipt,
  which share the inclusion check) inherit it, and
  `embed_anchor` refuses to construct the form.
- Rounds 69–70 tests corrected: their still-verify signature is
  now strict DER.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-71 passage and
  test count; proof-of-concept README passage and count.
- Tests 174 → **175/175**, demo clean.

## Honest limits

Unpinned, the encoding stays unread: without a pinned chain and
height the verifier does not know the era, the same stance as
rounds 62/65 — even though on mainnet the witness form itself
implies a post-BIP-66 height, an unpinned bundle might claim
another chain. A strict-DER plausible signature still verifies
unread: whether it actually verifies needs the BIP 143 sighash,
which reads the spent output's value and scriptPubKey. The
native form stays unjudged (no program exposed), and inside a
matching nested P2WSH witness the witnessScript's execution
against its stack — including any CHECKSIG signatures in it and
their BIP 66 reading — stays unread. None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not fabricate
it.

## Sources

- BIP 66 (Strict DER signatures): every signature to which ECDSA
  verification is applied must be strict DER; failing
  `IsValidSignatureEncoding` (9–73 bytes including the sighash
  flag, which itself is unaffected) makes the script evaluate to
  false immediately; activated at mainnet block 363,725
  (bipexplorer.com/bip/66, consulted 2026-12-14).
- BIP 141 (Segregated Witness, consensus layer): a 20-byte
  version-0 program is P2WPKH — exactly 2 witness items,
  HASH160 of the public key matching the program, then "the
  signature is verified against the public key with CHECKSIG
  operation. The verification must result in a single TRUE on
  the stack" (bitcoin.org/bip/141, consulted 2026-12-14).
- This repo's own verifier (round 70) — reproduced against it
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
length/contents/era rules), the witnessScript execution inside
a matching nested P2WSH witness (including its signatures' BIP
66 reading), non-canonical push encoding of a nested program,
BIP 68 relative lock-time satisfaction against the spent
output, P2SH/witness sigop terms and redeem/witness script
limits (need spent outputs), other chains' era/activation
rules, Signet block-signing check, public-key identity binding
and revocation (author, recipient server, recipient client),
canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures under a real sighash,
BIP 68), SMTP integration, independent review.

## Resumo em português

DER estrito no P2WPKH aninhado (BIP 66). A rodada 70 lia as
formas impossíveis em qualquer era dentro da testemunha P2WPKH
aninhada, mas deixava sem leitura uma assinatura não DER-estrita
de comprimento plausível, porque a leitura do BIP 66 precisa da
era pinada pelo verificador. Essa era já existia no verificador
(rodada 65: mainnet a partir de 363.725, Signet em toda altura,
sem pinagem sem leitura); só não chegava à checagem de
testemunha. O BIP 66 cobre toda assinatura à qual a verificação
ECDSA é aplicada, e o CHECKSIG do P2WPKH do BIP 141 é uma delas,
com a checagem de codificação antes de qualquer sighash — sem
precisar da saída gasta. Reproduzido nesta rodada: assinatura
não DER de 71 bytes, codificação não mínima e codificação com
inteiro negativo verificavam como incluídos a 900.030 pinado
(os fixtures das rodadas 69–70 usavam a forma de 71 bytes como
assinatura que ainda verifica; agora usam DER estrito). Agora
rejeitam nos dois caminhos de âncora onde a regra é imposta.
Duas extensões tentadoras não foram adotadas: o byte da flag de
sighash está fora da checagem do BIP 66 e s baixo é política de
retransmissão, não consenso, então uma assinatura DER-estrita
com qualquer flag ou s alto continua verificando. Testes 174 →
**175/175**, demo limpo.
