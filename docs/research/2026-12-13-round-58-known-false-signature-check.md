# Research Round 58 — 2026-12-13 — Known-False Signature Check

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 54–57 tracked the known stack
contents through literal pushes, deterministic forms, decidable
branches, known-count multisig forms and known hash digests, but
a signature check still always left an unknown placeholder.

## A check that cannot pass is a known false

Some signature checks are decidable from the anchor's own bytes,
without the spent output or the transaction being signed. An
empty signature never verifies. Neither does any signature
against a public key that is neither a 33-byte compressed form
(`0x02`/`0x03` header) nor a 65-byte uncompressed/hybrid form
(`0x04`/`0x06`/`0x07` header): there is no key there to verify
against. In eras whose strict-encoding flag refuses such a key
outright, the script fails at the check instead of receiving a
false — which only strengthens a rejection built on the false,
so the known-false reading is sound in every era. The hybrid
form stays possible, because eras without that flag accept it.

So `OP_CHECKSIG` on a known empty signature or a known
malformed key leaves a known false, `OP_CHECKSIGVERIFY` on one
fails necessarily, and a known-count multisig form requiring
signatures is a known false (its VERIFY form fails) when a
required signature is known empty — an empty signature matches
no key — or when fewer keys could possibly match than
signatures are required, counting unknown keys as possible.
Only a non-empty signature against a well-formed key remains a
placeholder: deciding it needs the spent output and the
transaction, which the bundle does not carry.

Reproduced this round against the round-57 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries an
empty signature and a well-formed key under
`OP_CHECKSIGVERIFY`, the same under `OP_CHECKSIG OP_VERIFY`,
`OP_1 OP_1 OP_CHECKSIG OP_VERIFY` (a one-byte "key"), and
1-of-1 multisig forms with an empty signature or a malformed
key under `OP_VERIFY` each verified as included — in blocks
whose validation fails on that input.

## What changed

- `_known_stack_step`'s signature branch now reads the known
  signature and key (`_checksig_known_false`,
  `_pubkey_form_possible`): a check that cannot pass leaves a
  known false, and the VERIFY forms reject named. The multisig
  branch applies the same reading to its required signatures
  and keys. Comment block, docstrings and the constructor /
  inclusion comments now span rounds 39–58.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form. Earlier rounds' test shapes that read a
  signature result as unknown used a malformed one-byte key;
  they were updated to sign against a well-formed key, which
  still verifies, as were the fixed-effect and multisig
  continuation shapes whose malformed keys this round made
  decidable.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-58 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

A non-empty signature against a well-formed key, malformed DER
encodings and out-of-range `r`/`s` values (whose refusal is
era-flag-dependent), the dummy element's emptiness and the
P2SH / witness sigop terms remain unchecked (rounds 44, 54).
None of this touches the legacy answer: mail issued outside
the protocol still carries nothing in its artifacts showing
the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_pubkey_form_possible`,
  `_checksig_known_false`, known-false signature and multisig
  steps in `_known_stack_step`, docstring and comment passages.
- Tests: 1 new (eleven known-false failure shapes rejecting
  named, covering the empty-signature, malformed-key, hybrid
  and decidable-ELSE forms and the multisig empty-signature /
  too-few-possible-keys forms; constructor refusing; a
  non-empty signature against well-formed and hybrid keys, the
  known false negated, a 1-of-2 form with one possibly-matching
  key, push payloads and change-script shapes still
  verifying), earlier rounds' malformed-key signature-result
  shapes updated to well-formed keys. 161 → **162 tests, all
  passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-58 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Signature-check semantics — `OP_CHECKSIG` pushes true if the
  signature verifies against the public key and false
  otherwise, `OP_CHECKSIGVERIFY` fails the script when the
  check does not pass, and `OP_CHECKMULTISIG` returns 1 only
  when every required signature matches a distinct remaining
  key (script opcode references, consulted 2026-12-13).
- Empty signatures — a failing signature check is the one
  whose signature is the empty byte array; the NULLFAIL rule
  is built on exactly that reading, requiring a false-returning
  `OP_CHECKSIG` to carry an empty signature and a
  false-returning `OP_CHECKMULTISIG` to carry only empty
  signatures (BIP 146, consulted 2026-12-13).
- Public-key encodings — a key a flag refuses (neither
  compressed nor uncompressed form) is a script error where
  strict encoding applies and a failed verification otherwise;
  either way it never verifies (interpreter encoding-check
  references, consulted 2026-12-13).
- This repo's own verifier (round 57) — reproduced against it
  directly (empty signature under `OP_CHECKSIGVERIFY` and the
  other shapes above, honest branches, all verified as
  included).

## What remains open

Script execution itself past the decidable prefix (non-empty
signatures against well-formed keys, branches testing unknown
elements, unknown multisig counts, values after `OP_IFDUP` on
an unknown top or `OP_ROLL` with an unknown index),
era-dependent dummy/timelock/encoding rules, P2SH/witness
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

Verificação de assinatura com falso conhecido. Algumas
verificações são decidíveis pelos próprios bytes da âncora:
uma assinatura vazia nunca verifica, e nenhuma assinatura
verifica contra uma chave pública que não seja a forma
comprimida de 33 bytes (`0x02`/`0x03`) nem a forma não
comprimida/híbrida de 65 bytes (`0x04`/`0x06`/`0x07`) — nas
eras em que a regra de codificação estrita recusa essa chave,
o script falha ali em vez de receber um falso, o que só
reforça a rejeição. Então `OP_CHECKSIG` deixa um falso
conhecido, `OP_CHECKSIGVERIFY` falha necessariamente, e uma
forma multisig de contagens conhecidas é um falso conhecido
quando uma assinatura exigida é vazia ou há chaves
possivelmente correspondentes de menos. Só a assinatura não
vazia contra chave bem-formada continua marcador.
Reproduzido nesta rodada: assinatura vazia sob
`OP_CHECKSIGVERIFY` e sob `OP_CHECKSIG OP_VERIFY`,
`OP_1 OP_1 OP_CHECKSIG OP_VERIFY` e formas multisig 1-de-1
com assinatura vazia ou chave malformada sob `OP_VERIFY`
verificavam como incluídas. Testes 161 → **162/162**, demo
limpo.
