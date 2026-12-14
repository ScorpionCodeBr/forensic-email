# Research Round 60 — 2026-12-13 — Parity-Mismatched Hybrid Key

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 59 read a well-formed encoding that
names no point on the curve as a known false, but a hybrid key
whose header parity disagrees with its own y coordinate still
left an unknown placeholder; round 59's honest-limits list named
exactly that gap.

## A header that contradicts its own y cannot verify

The hybrid forms write the point out in full and redundantly
promise its y parity in the header: `0x06` promises an even y,
`0x07` an odd one. When the promise disagrees with the y bytes
that follow, the encoding is internally inconsistent, and point
parsing refuses it — so no signature verifies against the key,
whatever transaction is being signed and whatever output is
spent, in any era. Eras whose strict-encoding flag refuses the
hybrid shape outright fail the script there instead, which only
strengthens the rejection, exactly as in rounds 58–59. A hybrid
key whose parity agrees stays possible, because eras without
that flag accept it.

So `OP_CHECKSIG` against a known parity-mismatched hybrid key
leaves a known false, `OP_CHECKSIGVERIFY` on one fails
necessarily, and a known-count multisig form counts it as a key
that cannot match. Only a key that parses to a real point
remains a placeholder: deciding its check needs the spent
output and the transaction, which the bundle does not carry.

Reproduced this round against the round-59 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
`OP_1` against a `0x07` header over the generator's even y
under `OP_CHECKSIGVERIFY`, and a 1-of-1 multisig form with that
key under `OP_VERIFY`, each verified as included — in blocks
whose validation fails on that input.

## What changed

- `_pubkey_form_possible` now also checks the hybrid header's
  parity against the y coordinate (the low bit of `0x06`/`0x07`
  against the low bit of y). The checksig and multisig branches
  inherit it unchanged; the rejection reason now reads
  "malformed, off-curve or parity-mismatched hybrid". Comment
  block, docstrings and the constructor / inclusion comments
  now span rounds 39–60.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-60 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

A non-empty signature against a key naming a real point,
malformed DER encodings and out-of-range `r`/`s` values
(whose refusal is era-flag-dependent), the dummy element's
emptiness and the P2SH / witness sigop terms remain unchecked
(rounds 44, 54). None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: parity check in
  `_pubkey_form_possible`, reason wording, docstring and
  comment passages.
- Tests: 1 new (six parity-mismatch failure shapes rejecting
  named, covering both mismatch directions, the decidable-ELSE
  form and the multisig 1-of-1 / too-few-possible-keys forms;
  constructor refusing; a non-empty signature against hybrid
  keys whose parity agrees, even and odd, the known false
  negated, a 1-of-2 form with one possibly-matching key, push
  payloads and change-script shapes still verifying).
  163 → **164 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-60 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Hybrid encodings — the `0x06`/`0x07` headers promise an even
  / odd y redundantly beside the full coordinates, a parity bit
  that must agree with the y written out (SEC 1 point-encoding
  references, consulted 2026-12-13).
- Public-key parsing — a key whose encoding a flag refuses is a
  script error where strict encoding applies and a failed
  verification otherwise; a hybrid key whose header parity
  disagrees with its y fails point parsing and therefore
  verification in every era (interpreter encoding-check
  references, consulted 2026-12-13).
- This repo's own verifier (round 59) — reproduced against it
  directly (`OP_1` against a `0x07` header over the generator's
  even y under `OP_CHECKSIGVERIFY` and the multisig form above,
  honest branches, both verified as included).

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

Chave híbrida com paridade trocada. As formas híbridas escrevem
o ponto por extenso e prometem redundantemente a paridade do y
no cabeçalho: `0x06` promete y par, `0x07` promete y ímpar.
Quando a promessa discorda dos bytes do y que vêm em seguida, a
codificação é internamente inconsistente e a leitura do ponto a
recusa — então nenhuma assinatura verifica contra a chave, em
era alguma; eras cujo flag de codificação estrita recusa a
forma híbrida falham o script ali, o que só reforça a rejeição.
Então `OP_CHECKSIG` deixa um falso conhecido,
`OP_CHECKSIGVERIFY` falha necessariamente, e uma forma
multisig de contagens conhecidas conta a chave como uma que não
pode corresponder. Só a chave cuja paridade concorda continua
marcador. Reproduzido nesta rodada: `OP_1` contra um cabeçalho
`0x07` sobre o y par do gerador sob `OP_CHECKSIGVERIFY` e uma
forma multisig 1-de-1 com essa chave sob `OP_VERIFY`
verificavam como incluídas. Testes 163 → **164/164**, demo
limpo.
