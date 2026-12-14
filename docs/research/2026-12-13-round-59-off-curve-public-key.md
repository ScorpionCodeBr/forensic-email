# Research Round 59 — 2026-12-13 — Off-Curve Public Key

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 58 read a signature check that
cannot pass (empty signature, malformed key encoding) as a
known false, but a well-formed encoding that names no point
on the curve still left an unknown placeholder.

## A key naming no point cannot verify

The accepted encodings are only shapes. A 33-byte compressed
key names a point only when its x is below the field prime
`p = 2^256 - 2^32 - 977` and `x^3 + 7` is a quadratic residue
modulo `p` — x = 0 is not one, since 7 has no square root
modulo `p`. A 65-byte uncompressed/hybrid key names a point
only when both coordinates are below `p` and
`y^2 = x^3 + 7 (mod p)`. Outside those conditions there is no
point, so no signature verifies against the key, whatever
transaction is being signed and whatever output is spent, in
any era: the encoding flags only ever refuse the shape, and
point parsing fails the verification itself, so the
known-false reading is sound in every era, exactly as in
round 58. The hybrid form stays possible when its coordinates
do name a point, because eras without the strict-encoding
flag accept it.

So `OP_CHECKSIG` against a known off-curve key leaves a known
false, `OP_CHECKSIGVERIFY` on one fails necessarily, and a
known-count multisig form counts an off-curve key as one that
cannot match. Only a key naming a real point remains a
placeholder: deciding its check needs the spent output and
the transaction, which the bundle does not carry.

Reproduced this round against the round-58 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
`OP_1` against a compressed x = 0 key under
`OP_CHECKSIGVERIFY` (the round-58 test suite itself used that
key as its undecidable shape), and a 1-of-1 multisig form with
that key under `OP_VERIFY`, each verified as included — in
blocks whose validation fails on that input.

## What changed

- `_pubkey_form_possible` now also checks the point: the
  compressed x must be below the field prime with
  `x^3 + 7` a quadratic residue (Legendre symbol via modular
  exponentiation, pure Python, so the verdict does not depend
  on a platform crypto library), and the uncompressed/hybrid
  coordinates must be below the prime and satisfy the curve
  equation. The checksig and multisig branches inherit it
  unchanged; the rejection reason now reads "malformed or
  off-curve". Comment block, docstrings and the constructor /
  inclusion comments now span rounds 39–59.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form. Earlier rounds' test shapes that read a
  signature result as unknown signed against the x = 0 key;
  they now sign against the curve generator's coordinates
  (a real point), which still verifies.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-59 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

A non-empty signature against a key naming a real point,
malformed DER encodings and out-of-range `r`/`s` values
(whose refusal is era-flag-dependent), the hybrid header's
y-parity agreement, the dummy element's emptiness and the
P2SH / witness sigop terms remain unchecked (rounds 44, 54).
None of this touches the legacy answer: mail issued outside
the protocol still carries nothing in its artifacts showing
the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_SECP256K1_FIELD_PRIME`,
  point check in `_pubkey_form_possible`, docstring and
  comment passages.
- Tests: 1 new (nine off-curve failure shapes rejecting
  named, covering the compressed x = 0 and x = p forms, the
  uncompressed zero pair and y = p forms, the decidable-ELSE
  form and the multisig 1-of-1 / too-few-possible-keys
  forms; constructor refusing; a non-empty signature against
  compressed, uncompressed and hybrid real-point keys, the
  known false negated, a 1-of-2 form with one possibly-
  matching key, push payloads and change-script shapes still
  verifying), earlier rounds' x = 0 signature-result shapes
  updated to the generator point. 162 → **163 tests, all
  passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-59 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Curve and field — the secp256k1 curve `y^2 = x^3 + 7` over
  the field modulo `p = 2^256 - 2^32 - 977`, and the generator
  coordinates used as the real-point test key (SEC 2
  recommended parameters, consulted 2026-12-13).
- Public-key encodings — a key whose encoding a flag refuses
  is a script error where strict encoding applies and a
  failed verification otherwise; a key naming no curve point
  fails point parsing and therefore verification in every era
  (interpreter encoding-check references, consulted
  2026-12-13).
- This repo's own verifier (round 58) — reproduced against it
  directly (`OP_1` against a compressed x = 0 key under
  `OP_CHECKSIGVERIFY` and the multisig form above, honest
  branches, both verified as included).

## What remains open

Script execution itself past the decidable prefix (non-empty
signatures against real-point keys, malformed DER / out-of-
range `r`/`s`, branches testing unknown elements, unknown
multisig counts, values after `OP_IFDUP` on an unknown top or
`OP_ROLL` with an unknown index), era-dependent dummy/
timelock/encoding rules, P2SH/witness sigop terms and
redeem/witness script limits (need spent outputs), other
chains' era/activation rules, Signet block-signing check,
public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real
mail (MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin
block intervals, remaining context-dependent
transaction-validity checks (input existence/value,
signatures, BIP 68), SMTP integration, independent review.

## Resumo em português

Chave pública fora da curva. As codificações aceitas são só
formas: uma chave comprimida de 33 bytes só nomeia um ponto
quando seu x está abaixo do primo do corpo
`p = 2^256 - 2^32 - 977` e `x^3 + 7` é resíduo quadrático
módulo `p` — x = 0 não é, pois 7 não tem raiz quadrada módulo
`p` — e uma chave não comprimida/híbrida de 65 bytes só
nomeia um ponto quando ambas as coordenadas estão abaixo de
`p` e `y^2 = x^3 + 7 (mod p)`. Fora disso não há ponto, e
nenhuma assinatura verifica contra a chave em era alguma.
Então `OP_CHECKSIG` deixa um falso conhecido,
`OP_CHECKSIGVERIFY` falha necessariamente, e uma forma
multisig de contagens conhecidas conta a chave fora da curva
como uma que não pode corresponder. Só a chave que nomeia um
ponto real continua marcador. Reproduzido nesta rodada:
`OP_1` contra uma chave comprimida x = 0 sob
`OP_CHECKSIGVERIFY` e uma forma multisig 1-de-1 com essa
chave sob `OP_VERIFY` verificavam como incluídas. Testes
162 → **163/163**, demo limpo.
