# Research Round 66 — 2026-12-14 — SIGHASH_SINGLE Bug (Known Sighash)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 58–65 decided signature checks from
the signature and key bytes alone, and left a possible signature
against a real-point key as a placeholder because the sighash
reads the spent output. One legacy sighash does not: it is a
constant.

## The hash that is known without the spent output

Legacy `SIGHASH_SINGLE` (flag `0x03`, or `0x83` with
ANYONECANPAY) commits an input to the output of the same index.
When the input index has no corresponding output, the original
implementation returned the constant hash `1` instead of a digest
of the transaction — an error return that became consensus and
must be followed. Neither the spent output, the scriptCode, nor
any other transaction field enters that verification, and the
anchor transaction itself carries both numbers that decide
whether the case applies: this input's index and its output
count.

So where the index reaches the output count, a known strict-DER
SIGHASH_SINGLE signature against a known real-point key is
decidable exactly: ECDSA against z = 1 either verifies — a known
true that `OP_NOT` cannot revive — or it does not, rounds
58–61's known false. The check opcode can only be executing in a
legacy spend in the first place (a witness spend has an empty
scriptSig, a P2SH scriptSig is push-only), so the legacy sighash
is the one that applies, and every other spend type fails the
script anyway. In a known-count multisig form there, a required
such signature that matches no key — every key known, so none is
left it could match — is a known false. Any other flag, an input
with a corresponding output, a non-strict encoding the lax
parser might read differently, and an unknown signature or key
stay placeholders.

Reproduced this round against the round-65 code, each with an
honest Merkle branch: a three-input, two-output anchor whose
third input carries a strict-DER r = s = 1 SIGHASH_SINGLE
signature against the generator key under `OP_CHECKSIGVERIFY`,
the same under `OP_CHECKSIG OP_VERIFY`, and the same as the
required signature of a 1-of-1 multisig form each verified as
included — in blocks whose validation fails on that input,
because the signature does not verify against hash 1. The known
true direction is pinned by a signature over hash 1 for private
key 1 (nonce 1: r = Gx, s = 1 + r), which now verifies under
`OP_CHECKSIGVERIFY` and rejects when negated.

## What changed

- `_is_single_bug_signature` names the decidable form (known,
  strict DER, flag `0x03`/`0x83`, scalars in `[1, n − 1]`);
  `_pubkey_point` recovers the affine point (compressed y by the
  square root x³ + 7 with the header's parity);
  `_scalar_mul` is a Jacobian ladder with mixed addition (one
  field inversion, at the end), checked against the generator,
  2G and (n − 1)G = −G; `_single_bug_signature_result` runs the
  ECDSA equation at z = 1. `_anchor_tx_intrinsically_valid`
  threads `sighash_single_bug` (input index ≥ output count) per
  input through `_script_sig_limit_violation` into
  `_known_stack_step`, where the check decides exactly and the
  multisig form reads a required signature matching no known
  key as a known false. Comment block and docstrings now span
  rounds 39–66.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-66 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Only the constant-hash case is decided. Every other sighash
still reads the spent output (or, for SegWit v0, its amount and
scriptCode), so a possible signature against a real-point key
otherwise stays a placeholder; a multisig form is read only as a
known false, never as a known true past the zero-signature case,
because matching order against undecidable signatures is not
modelled. The pure-Python ladder is not constant-time and costs
tens of milliseconds per decided check — acceptable for a
verifier-side PoC that holds no secret, not a production
implementation. None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- The SIGHASH_SINGLE definition and its missing-output case —
  sign the hash `000…001` when no output shares the input's
  index, "probably an unintentional C++ism, but it's consensus
  so we have to follow it" (docs.rs, sapio-bitcoin sighash
  module, consulted 2026-12-14).
- The same trap described for legacy inputs: a signer using
  SIGHASH_SINGLE on an input with no matching output signs the
  value 1 instead of a real digest, breaking the security
  scheme because the signature can be reused; SegWit v0 keeps
  committing to the spent coin and its amount (coindaro.com,
  "Bitcoin Script and transactions", consulted 2026-12-14).
- This repo's own verifier (round 65) — reproduced against it
  directly (the forms above, honest branches, all verified as
  included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys under any non-constant
sighash, branches testing unknown elements, unknown multisig
counts, values after `OP_IFDUP` on an unknown top or `OP_ROLL`
with an unknown index, non-DER signatures in later multisig
slots), BIP 68 relative lock-time satisfaction against the spent
output, P2SH/witness sigop terms and redeem/witness script
limits (need spent outputs), other chains' era/activation rules,
Signet block-signing check, public-key identity binding and
revocation (author, recipient server, recipient client),
canonicalization freeze for real mail (MIME/encodings/
encoded-words), algorithm agility for long-term archives,
most-work following, live Signet issuance (environment-blocked:
no synced node, no test coins), short skews under the width cap,
cap constants for non-Bitcoin block intervals, remaining
context-dependent transaction-validity checks (input
existence/value, signatures under a real sighash, BIP 68), SMTP
integration, independent review.

## Resumo em português

Bug do SIGHASH_SINGLE (sighash conhecido). As rodadas 58–65
deixavam uma assinatura possível contra chave de ponto real como
placeholder, porque o sighash lê o output gasto. Um sighash
legado não lê: o SIGHASH_SINGLE (0x03, ou 0x83 com ANYONECANPAY)
numa entrada cujo índice não tem output correspondente assina o
hash constante 1 — retorno de erro original que virou consenso.
A própria transação-âncora carrega os dois números (índice da
entrada, contagem de saídas), de modo que, onde o índice alcança
as saídas, uma assinatura conhecida em DER estrito contra chave
conhecida de ponto real decide exatamente: ECDSA contra z = 1
verifica (verdadeiro conhecido, que `OP_NOT` não revive) ou não
verifica (falso conhecido). O opcode de verificação só pode estar
executando num gasto legado — scriptSig de witness é vazio, o de
P2SH é só pushes —, logo o sighash legado é o que vale. Num
multisig de contagens conhecidas ali, uma assinatura exigida
dessas que não casa com nenhuma chave conhecida é falso
conhecido. Qualquer outra flag, entrada com output
correspondente, codificação não estrita e assinatura ou chave
desconhecida continuam placeholders. Reproduzido nesta rodada:
âncora de três entradas e duas saídas com a forma na terceira
entrada verificava como incluída. Testes 169 → **170/170**, demo
limpo.
