# Research Round 67 — 2026-12-14 — Witness Form (BIP 141)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 39–66 read the anchor transaction's
inputs, outputs, scriptSigs and signature checks, but never the
witness field itself: an input's witness list was parsed, weighed,
and otherwise unread.

## The two homes of a non-empty witness

BIP 141 gives a non-empty witness exactly two homes. A native
witness program (the spent scriptPubKey is a version byte plus a
2–40 byte program push) requires the scriptSig to be exactly
empty. A P2SH witness program requires the scriptSig to be exactly
a push of the redeemScript, and that redeemScript must itself be a
witness program. And a non-witness-program input must be
associated with an empty witness field. So an input carrying a
non-empty witness beside any other scriptSig — an `OP_1`, two
pushes, a single push of something that is not a witness program,
the program bytes unpushed — spends no output type at all:
whatever the spent output is, validation fails, with no
spent-output context needed. The claimed height does not matter
either: a block containing the SegWit serialization at all sits
past activation (round 43 already rejects it before mainnet
481,824 pinned), where BIP 141's forms apply, so the check binds
pinned and unpinned alike.

Reproduced this round against the round-66 code, each with an
honest Merkle branch at a modern pinned-mainnet height: a witness
beside an `OP_1` scriptSig, beside two pushes, and beside a
single push of a non-program each verified as included — in
blocks no consensus node accepts.

## What changed

- `_is_witness_program` names the program shape (version byte
  `OP_0`/`OP_1`..`OP_16`, direct push of 2–40 bytes, nothing
  else); `_single_push_payload` reads a scriptSig that is exactly
  one data push; `_witness_form_violation` refuses a non-empty
  witness whose scriptSig is neither empty nor such a push of a
  program. `_anchor_tx_intrinsically_valid` reads it per input,
  so both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it and `embed_anchor` refuses to
  construct the form. A witness field holding one empty item is
  still non-empty and is read the same way.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-67 passage and
  test count; proof-of-concept README passage and count.
- Tests 170 → **171/171**, demo clean.

## Honest limits

Any single-push encoding of the program payload is accepted —
direct, `OP_PUSHDATA1/2/4` — because the BIP text says "exactly a
push" without pinning the encoding, and this round does not guess
past its source; whether a non-canonical push encoding also fails
is left unjudged. The witness contents stay unread: item count,
item sizes and the version-specific rules (a v0 program's exact
item counts, a future version's anyone-can-spend reading) all need
the spent output to judge, so a well-formed witness beside an
empty or program-push scriptSig still verifies. None of this
touches the legacy answer: mail issued outside the protocol still
carries nothing in its artifacts showing the operator did not
fabricate it.

## Sources

- BIP 141 (Segregated Witness, consensus layer): a
  non-witness-program txin must be associated with an empty
  witness field; the native case requires the scriptSig exactly
  empty; the P2SH case requires the scriptSig exactly a push of
  the redeemScript, itself a witness program of a version byte
  (`OP_0`/`OP_1`..`OP_16`) plus a direct push of 2–40 bytes
  (bitcoin.org/bip/141, consulted 2026-12-14).
- This repo's own verifier (round 66) — reproduced against it
  directly (the forms above, honest branches, all verified as
  included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys under any non-constant
sighash, branches testing unknown elements, unknown multisig
counts, values after `OP_IFDUP` on an unknown top or `OP_ROLL`
with an unknown index, non-DER signatures in later multisig
slots), witness contents and version-specific witness rules,
non-canonical push encoding of a nested program, BIP 68 relative
lock-time satisfaction against the spent output, P2SH/witness
sigop terms and redeem/witness script limits (need spent
outputs), other chains' era/activation rules, Signet
block-signing check, public-key identity binding and revocation
(author, recipient server, recipient client), canonicalization
freeze for real mail (MIME/encodings/encoded-words), algorithm
agility for long-term archives, most-work following, live Signet
issuance (environment-blocked: no synced node, no test coins),
short skews under the width cap, cap constants for non-Bitcoin
block intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures under a real sighash,
BIP 68), SMTP integration, independent review.

## Resumo em português

Forma da testemunha (BIP 141). As rodadas 39–66 liam entradas,
saídas, scriptSigs e verificações de assinatura da transação-
âncora, mas nunca o campo witness. O BIP 141 dá a uma testemunha
não vazia exatamente dois lares: witness program nativo
(scriptSig exatamente vazio) e witness program P2SH (scriptSig
exatamente um push de um witness program — byte de versão
OP_0/OP_1..OP_16, depois push direto de 2–40 bytes); uma entrada
que não é witness program carrega o campo vazio. Logo, testemunha
ao lado de qualquer outro scriptSig (um OP_1, dois pushes, um
push de algo que não é programa) não é tipo de gasto nenhum e
rejeita nos dois caminhos de âncora, fixado ou não. Qualquer
codificação de push único do programa é aceita; o push não
canônico fica sem julgamento, e o conteúdo da testemunha continua
sem leitura (precisa do output gasto). Reproduzido nesta rodada:
as formas acima verificavam como incluídas. Testes 170 →
**171/171**, demo limpo.
