# Research Round 61 — 2026-12-13 — Impossible Signature

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 58–60 read a check against an empty
signature or an impossible public key as a known false, but a
non-empty signature against a well-formed key still left an
unknown placeholder, whatever its own bytes said; round 60's
honest-limits list named malformed DER encodings and out-of-range
`r`/`s` values as that gap. Part of it is decidable era-free.

## A signature that cannot verify from its own bytes

The last byte of a signature element is the sighash flag, so the
DER form before it must carry two integers, `r` and `s`, each at
least one nonzero byte under any parsing: a sequence tag and
length, two integer tags and lengths, and the two values make 8
bytes, 9 with the flag. A known signature shorter than 9 bytes —
the empty form of round 58 and the sighash-only form included —
either does not parse under any era's parser or names a zero
scalar, and ECDSA verification requires both scalars in
`[1, n - 1]`, where `n` is the curve order.

The same range check decides the strict-DER case. Strict DER is
the one encoding every era parses identically (the strict-encoding
rule only ever refuses other encodings), so a strict-DER signature
whose `r` or `s` is zero, or at or past `n`, names scalars the
verification equation itself rejects, whatever transaction is
signed and whatever key it is checked against.

What stays undecidable is everything era-dependent around that
core: a non-strict encoding (excessive padding, a negative
integer, garbage at the end, an overly long length descriptor)
may still parse under the lax parser or a pre-strict era, and a
high `s` verifies in eras without the low-s rule. Those remain
placeholders, exactly as a possible signature does.

So `OP_CHECKSIG` on a known impossible signature leaves a known
false, `OP_CHECKSIGVERIFY` on one fails necessarily, and a
known-count multisig form requiring one is a known false: every
required signature must match a key, and this one can match none.

Reproduced this round against the round-60 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries `OP_1`
as the signature against a well-formed key under
`OP_CHECKSIGVERIFY`, a strict-DER `r = 0` signature against the
same key, and a 1-of-1 multisig form requiring the `OP_1`
signature, each verified as included — in blocks whose validation
fails on that input. The same gap had quietly shaped older test
fixtures: several still-verifies shapes in rounds 51–60 used `OP_1`
as their "undecidable" signature against a well-formed key, and
now use a possible one (strict-DER `r = s = 1`) instead.

## What changed

- `_signature_form_possible` decides a known signature element:
  unknown counts as possible, shorter than 9 bytes cannot verify,
  strict-DER with `r` or `s` outside `[1, n - 1]` cannot verify,
  anything else stays possible. `_checksig_known_false` and the
  known-count multisig branch now read it (the multisig reason
  now says "a required signature that cannot verify"). Comment
  block, docstrings and the constructor / inclusion comments now
  span rounds 39–61.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form.
- Older still-verifies fixtures that used `OP_1` as an undecidable
  signature now push a possible strict-DER `r = s = 1` signature.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-61 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

A possible signature against a key naming a real point, non-strict
DER encodings and a high `s` (era-flag-dependent), the dummy
element's emptiness and the P2SH / witness sigop terms remain
unchecked (rounds 44, 54). None of this touches the legacy answer:
mail issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `_signature_form_possible`
  and the curve-order constant, `_checksig_known_false` and the
  multisig branch reading it, reason wording, docstring and
  comment passages.
- Tests: 1 new (eleven impossible-signature failure shapes
  rejecting named, covering the sighash-only and 8-byte forms,
  `r`/`s` zero and at the curve order, the decidable-ELSE form
  and the multisig 1-of-1 / 2-of-2 forms; constructor refusing;
  a possible signature, a high `s`, padded and negative-integer
  non-strict encodings, the known false negated, a 1-of-2 form,
  push payloads and change-script shapes still verifying), plus
  the older fixture updates above. 164 → **165 tests, all
  passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`
  round-61 passage, test count; `proof-of-concept/README.md`
  passage and count.

## Sources

- Strict DER signatures (BIP 66) — the signature format
  `0x30 [total-length] 0x02 [R-length] [R] 0x02 [S-length] [S]
  [sighash]`, minimum size 9 bytes including the sighash flag,
  minimal positive integer encoding; the strict-encoding check
  is not called for a zero-length signature, the deliberately
  invalid encoding (bitcoin.org/bip/66, consulted 2026-12-13).
- Lax DER parsing — the parser the interpreter falls back to
  supports an arbitrary subset of format violations, including
  negative integers, excessive padding, garbage at the end and
  overly long length descriptors, which is why non-strict
  encodings stay undecidable here; a scalar at or past the curve
  order overflows its compact form and is overwritten with an
  invalid signature (interpreter signature-parsing references,
  consulted 2026-12-13).
- ECDSA verification (SEC 1 §4.1.4) — the verifier checks that
  `r` and `s` are both in `[1, n - 1]` before the verification
  equation (consulted 2026-12-13).
- This repo's own verifier (round 60) — reproduced against it
  directly (`OP_1` as the signature against a well-formed key
  under `OP_CHECKSIGVERIFY`, strict-DER `r = 0`, and the multisig
  form above, honest branches, all verified as included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys, non-strict DER encodings,
branches testing unknown elements, unknown multisig counts,
values after `OP_IFDUP` on an unknown top or `OP_ROLL` with an
unknown index), era-dependent dummy/timelock/encoding rules,
P2SH/witness sigop terms and redeem/witness script limits (need
spent outputs), other chains' era/activation rules, Signet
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

Assinatura impossível. O último byte do elemento de assinatura é a
flag de sighash, então a forma DER antes dela precisa carregar dois
inteiros, `r` e `s`, cada um com pelo menos um byte diferente de
zero: uma assinatura conhecida com menos de 9 bytes ou não é lida
pelo parser de era alguma ou nomeia um escalar zero, e a
verificação ECDSA exige os dois escalares em `[1, n - 1]`. O mesmo
intervalo decide o caso DER estrito, a codificação que toda era lê
da mesma forma: `r` ou `s` zero, ou na ordem da curva ou acima
dela, falha na própria verificação, qualquer que seja a transação
ou a chave. Codificação não estrita continua indecidível, porque o
parser lax e as eras pré-estritas aceitam parte delas, e um `s`
alto verifica nas eras sem a regra do `s` baixo. Então
`OP_CHECKSIG` deixa um falso conhecido, `OP_CHECKSIGVERIFY` falha
necessariamente, e uma forma multisig de contagens conhecidas que
exige tal assinatura é um falso conhecido. Reproduzido nesta
rodada: `OP_1` como assinatura contra chave bem-formada sob
`OP_CHECKSIGVERIFY`, DER estrito com `r = 0` e uma forma multisig
1-de-1 exigindo a assinatura `OP_1` verificavam como incluídas.
Testes 164 → **165/165**, demo limpo.
