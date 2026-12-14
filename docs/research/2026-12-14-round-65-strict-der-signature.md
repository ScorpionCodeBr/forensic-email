# Research Round 65 — 2026-12-14 — Strict-DER Signature (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 61 read a known signature that cannot
verify from its own bytes as a known false, and left non-strict
encodings as placeholders because the lax parser might still read
them. That is only true before BIP 66. Where BIP 66 is enforced,
the encoding itself is a consensus rule, and a non-strict
signature is not a false result the script can recover from — it
is a script error.

## A script error is not a known false

BIP 66 requires every non-empty signature a check actually
reaches to pass `IsValidSignatureEncoding` — 9..73 bytes
including the sighash flag, exact DER structure, minimal
positive r and s. Failure evaluates the whole script false
immediately. That differs from round 61's known false, which
`OP_NOT` legitimately recovers: `OP_1 <key> OP_CHECKSIG OP_NOT
OP_VERIFY` is a valid script shape before BIP 66 and an invalid
one after it, although the signature "cannot verify" in both
eras. The empty signature is exempt by design (the deliberately
invalid form) and stays a known false; a strict-DER r = 0 passes
the encoding check — the scalar range is not part of it — and
stays round 61's known false.

Era is read the round-43/62 way, from the verifier-pinned chain
and the claimed height: pinned mainnet at or after 363,725
(BIP 90's buried height for BIP 66), pinned Signet at every
height an anchor can sit at. Before activation, unpinned, or on
an unmodelled chain, a non-strict encoding stays a placeholder
(or round 61's known false when too short).

In a known-count multisig form only the first required signature
is decidable this way. The matching loop encoding-checks each
signature when it reaches it, and it reaches a later slot only
if the previous signature matched a key — which the bundle
cannot show, since the sighash reads the spent output. A non-DER
signature in a later slot may therefore never be checked and
stays a placeholder; BIP 66 itself notes that a failed check
"potentially skips further signatures".

Reproduced this round against the round-64 code, each with an
honest Merkle branch at a modern pinned-mainnet height: a
one-byte signature under `OP_CHECKSIG` recovered by `OP_NOT
OP_VERIFY`, a padded-r signature and a negative-r signature
under `OP_CHECKSIGVERIFY`, the padded form recovered by
`OP_NOT`, the padded form against a malformed key (encoding is
checked before the key is read), and the padded form as the
first required signature of a 1-of-1 multisig form each verified
as included — in blocks whose validation fails on that input.
The gap had also shaped older fixtures: rounds 51/53/55 used a
one-byte signature as an unknown-result placeholder, round 54 a
one-byte required multisig signature, rounds 58–60 one-byte
signatures against malformed/off-curve/parity-mismatched keys,
and round 61 still verified padded/negative encodings at a
modern height; each now uses a form that passes the encoding
check (strict-DER r = s = 1, or the empty signature), and round
61's short-signature fixtures now name the BIP 66 refusal.

## What changed

- `_strict_der_signature` implements `IsValidSignatureEncoding`
  exactly; `_anchor_tx_intrinsically_valid` reads
  `dersig_enforced` from the pinned chain and claimed height
  and threads it through `_script_sig_limit_violation` into
  `_known_stack_step`, where an enforced check on a known
  non-empty non-DER signature — and a known-count multisig form
  whose first required signature is one — rejects named.
  Comment block, docstrings and the constructor / inclusion
  comments now span rounds 39–65.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form in an enforced era.
- Older fixtures that used a now-refused encoding pass it
  instead (above).
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-65 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Before activation, unpinned and on unmodelled chains the lax
parser's readings stand; a non-DER signature in a later
multisig slot, an unknown signature, and possible signatures
against real-point keys remain placeholders, because matching
and the sighash need the spent output. Other era-dependent
encoding rules that are policy rather than consensus (low-s,
strict public-key encoding, minimal pushes) are deliberately
not read: a block may contain them. None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not fabricate
it.

## Sources

- BIP 66, "Strict DER signatures" — every signature passed to
  the check opcodes to which ECDSA verification is applied must
  be strict DER; one failing `IsValidSignatureEncoding`
  evaluates the entire script false immediately, the check is
  not called for a zero-length signature, and a failed
  verification potentially skips further signatures
  (bitcoin.org/bip/66, consulted 2026-12-14).
- BIP 90, "Buried Deployments" — BIP 66 enforcement height on
  mainnet is 363,725 (consulted 2026-12-14).
- This repo's own verifier (round 64) — reproduced against it
  directly (the forms above, honest branches, modern pinned
  mainnet, all verified as included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys, branches testing unknown
elements, unknown multisig counts, values after `OP_IFDUP` on
an unknown top or `OP_ROLL` with an unknown index, non-DER
signatures in later multisig slots), BIP 68 relative lock-time
satisfaction against the spent output, P2SH/witness sigop terms
and redeem/witness script limits (need spent outputs), other
chains' era/activation rules, Signet block-signing check,
public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real
mail (MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals, remaining context-dependent transaction-validity
checks (input existence/value, signatures, BIP 68), SMTP
integration, independent review.

## Resumo em português

DER estrito (BIP 66). A rodada 61 lia uma assinatura conhecida
que não pode verificar como falso conhecido, recuperável por
`OP_NOT`, e deixava codificações não estritas como placeholders.
Onde o BIP 66 é aplicado, a codificação é regra de consenso:
assinatura conhecida, não vazia e fora do DER estrito
(9–73 bytes, estrutura DER exata, r e s mínimos positivos) é
erro de script, não falso recuperável. A assinatura vazia é
isenta e continua falso conhecido; r = 0 em DER estrito passa
na codificação e continua falso da rodada 61. Era lida da
cadeia fixada pelo verificador e da altura alegada: mainnet
fixada em 363.725 ou acima, Signet fixada em toda altura de
âncora; antes da ativação ou sem fixação, a forma não estrita
continua placeholder. Num multisig de contagens conhecidas, só
a primeira assinatura exigida é decidível — o laço de casamento
só alcança um slot posterior se a anterior casou com uma chave,
o que o pacote não mostra. Reproduzido nesta rodada: as formas
acima verificavam como incluídas em altura moderna da mainnet
fixada. Testes 168 → **169/169**, demo limpo.
