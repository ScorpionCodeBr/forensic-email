# Research Round 73 — 2026-12-14 — Nested Witness Sigop Cost (BIP 141)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 44 counted only the legacy term of
the block sigop budget, on the ground that the P2SH/witness
terms read the spent outputs. Rounds 67–72 exposed one of those
terms: the nested witness form.

## The nested form forces the witness term

A non-empty witness beside a scriptSig push of a version-0
witness program can only be a P2SH witness spend — any other
spend must carry an empty witness (round 67) — so BIP 141's
witness sigop charge is decidable from the anchor's own bytes:
1 sigop per P2WPKH input, and for P2WSH the accurate count of
the hash-matching witnessScript (CHECKSIG counts 1;
CHECKMULTISIG counts the number of the immediately preceding
OP_1..OP_16 opcode, otherwise 20), each at cost 1 against the
80,000 whole-block cap, added to round 44's legacy term at
cost 4. The count is over the script as written, unexecuted
branches included, exactly as the legacy count reads output
scripts that are never executed at creation.

Reproduced this round against the round-72 code, with honest
Merkle branches at pinned mainnet height 900,030: 21 inputs
each carrying a hash-matching witnessScript of 199
OP_CHECKMULTISIG inside an unexecuted branch (201 non-push
operations, so round 72's execution reading passes it;
199 × 20 = 3,980 sigops per input, 83,580 in all) verified as
included, although that term alone passes the whole-block cap
before the coinbase or any other transaction is counted. The
accurate form reproduced too: 51 inputs of 99 OP_16
OP_CHECKMULTISIG pairs (80,784 accurate sigops) verified.

Boundaries kept deliberate. The native form exposes no program,
so its witness term stays unread; a nested future version
carries no such term here; an empty witness beside the same
push may spend a non-P2SH output, so no witness term is forced
and none is charged; a hash-mismatched witnessScript is round
69's rejection, not a sigop charge. Exactly at the cap still
verifies (20 heavy inputs plus 100 legacy CHECKSIG in the
change script = 80,000), one unit past it rejects, and a
nested P2WPKH input counts exactly 1. The accurate count is
pinned against the legacy flat 20: 41 inputs of 99 OP_16
OP_CHECKMULTISIG pairs (64,944 accurate) verify where a flat
count (81,180) would reject.

## What changed

- `_accurate_sigop_count`: the P2SH-redeem / witnessScript
  reading — CHECKSIG forms 1, CHECKMULTISIG forms the
  preceding OP_1..OP_16 number or 20, push payloads never
  opcodes, a truncated push ends the count.
- `_nested_witness_sigop_count`: the forced term per input —
  1 for a nested 20-byte version-0 program with a non-empty
  witness, the accurate count for a nested 32-byte program
  whose witnessScript hash matches, zero otherwise.
- The intrinsic sigop check now floors the block cost at
  4 × legacy + nested witness; both anchor paths inherit it
  and `embed_anchor` refuses to construct the excess.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-73 passage and
  test count; proof-of-concept README passage and count.
- Tests 176 → **177/177**, demo clean.

## Honest limits

The native witness term, the legacy P2SH redeem term (the
spent output is not in hand, so a push-only scriptSig may or
may not reveal a redeemScript), and any future version's
sigop rules stay unread; the floor is a floor, not the block's
actual cost. None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 141 (Segregated Witness, consensus layer), Sigops: the
  per-block limit is quadrupled to 80,000; sigops in the
  pubkey script, signature script and P2SH check script count
  4 times; each P2WPKH input counts as 1 sigop; opcodes within
  a P2WSH witnessScript count as previously within the P2SH
  redeemScript — CHECKSIG 1, CHECKMULTISIG 1 to 16 when
  preceded by OP_1 to OP_16, otherwise 20 — for both native
  and P2SH witness programs (bitcoin.org/bip/141, consulted
  2026-12-14).
- This repo's own verifier (round 72) — reproduced against it
  directly (the forms above, honest branches, all verified as
  included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys under any non-constant
sighash, branches testing unknown elements, unknown multisig
counts, values after `OP_IFDUP` on an unknown top or `OP_ROLL`
with an unknown index, non-DER signatures in later multisig
slots), witness contents and the sigop term of the native
form, the legacy P2SH redeem sigop term, version-specific
witness rules (including any later version's
length/contents/era/sigop rules), non-canonical push encoding
of a nested program, BIP 68 relative lock-time satisfaction
against the spent output, redeem/witness script limits that
need spent outputs, other chains' era/activation rules, Signet
block-signing check, public-key identity binding and
revocation (author, recipient server, recipient client),
canonicalization freeze for real mail
(MIME/encodings/encoded-words), algorithm agility for long-term
archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures under a real sighash,
BIP 68), SMTP integration, independent review.

## Resumo em português

Custo de sigops witness aninhado (BIP 141). A rodada 44 contou
só o termo legado do orçamento de sigops do bloco, porque os
termos P2SH/witness leem as saídas gastas. Mas a forma aninhada
expõe um deles: testemunha não vazia ao lado de um programa
versão 0 empurrado só pode ser gasto witness P2SH, então a
cobrança do BIP 141 é decidível dos próprios bytes da âncora —
1 sigop por entrada P2WPKH, a contagem precisa do
witnessScript P2WSH cujo hash casa (CHECKSIG 1; CHECKMULTISIG
o número do OP_1..OP_16 precedente, senão 20), a custo 1
contra o teto de 80.000 do bloco inteiro, somada ao termo
legado a custo 4. Reproduzido nesta rodada: 21 entradas com
199 CHECKMULTISIG num ramo não executado (3.980 sigops cada,
83.580 no total) verificavam como incluídas a 900.030 pinado.
Agora rejeitam nos dois caminhos de âncora; exatamente no teto
continua verificando, e a forma nativa, versões futuras
aninhadas e testemunha vazia ao lado do mesmo push seguem sem
leitura, onde nenhum termo witness é forçado. Testes 176 →
**177/177**, demo limpo.
