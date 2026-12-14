# Research Round 62 — 2026-12-14 — NULLDUMMY Dummy Element

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 54–61 tracked known stack contents
through deterministic forms, decidable branches, known-count
multisig, known hash digests and signature checks that cannot
pass, but the dummy element a `OP_CHECKMULTISIG` form pops was
still uninspected — recorded since round 54 as era-dependent.
Part of that era dependence is decidable from context the
verifier already pins.

## The dummy must be empty where BIP 147 binds

`OP_CHECKMULTISIG` and `OP_CHECKMULTISIGVERIFY` consume one
extra stack element, the dummy, which originally was not
inspected in any manner. BIP 147 (NULLDUMMY, deployed with
SegWit) requires that element to be the empty byte array;
anything else makes the script fail immediately, whatever the
signatures and keys do.

That is an era rule, so it is read the round-43 way — from the
chain the verifier pinned (`expected_chain`) and the claimed
height, never from a bundle assertion:

- pinned mainnet at or after SegWit activation (height
  481,824): enforced;
- pinned Signet at every height: SegWit rules bind there from
  genesis, and BIP 325 requires a BIP 141 witness commitment
  in every block;
- before activation, unpinned, or on an unmodelled chain: the
  dummy stays uninspected, as it was when the form was created.

Within an enforced era the check still needs the known-contents
tracking: both counts known (so which element is the dummy is
decidable) and the dummy itself known. An unknown dummy — a
signature-check result — and a form whose counts are unknown
stay placeholders.

Reproduced this round against the round-61 code, each with an
honest Merkle branch: an anchor whose `scriptSig` carries
`OP_1` as the dummy of a 0-of-0 `OP_CHECKMULTISIG` form
verified as included at a modern pinned-mainnet height and on
pinned Signet — in blocks whose validation fails on that
input. The same gap had quietly shaped older test fixtures:
two still-verifies shapes in rounds 49–50 used 1,000 `OP_1`
pushes under a multisig form (dummy `OP_1`) and now use an
empty dummy with known zero counts instead.

## What changed

- `_anchor_tx_intrinsically_valid` computes
  `nulldummy_enforced` from the pinned chain and claimed
  height and threads it through
  `_script_sig_limit_violation` into `_known_stack_step`,
  where a known-count multisig form with a known non-empty
  dummy rejects named. Comment block, docstrings and the
  constructor / inclusion comments now span rounds 39–62.
- Both anchor paths (issuance and receipt, which share the
  inclusion check) inherit it, and `embed_anchor` refuses to
  construct the form in an enforced era (its own `chain_name`
  and height are the era source there).
- Older still-verifies fixtures that used an `OP_1` dummy now
  push an empty dummy.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-62 passage and
  test count; proof-of-concept README passage and count.

## Honest limits

Before activation, unpinned and on unmodelled chains the dummy
remains uninspected; an unknown dummy or unknown counts remain
placeholders; the timelock peeks (CLTV/CSV negative arguments
and friends) remain era-dependent and unchecked, as do P2SH /
witness sigop terms and redeem/witness script limits (need
spent outputs). None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 147, "Dealing with dummy stack element malleability" —
  the dummy element is not inspected in any manner under the
  original rules; NULLDUMMY requires it to be the empty byte
  array, anything else makes the script evaluate to false
  immediately; applies to pre-segregated scripts and
  pay-to-witness-script-hash (bitcoin.org/bip/147, consulted
  2026-12-14).
- SegWit activation carrying BIP 147 at mainnet height
  481,824 (BIPs 141/143/144/147) — the activation height this
  repo already pins since round 43 (consulted 2026-12-14).
- BIP 325, "Signet" — Signet requires a BIP 141 commitment in
  every block's coinbase, the basis for reading SegWit-era
  rules as binding there from genesis (bitcoin.org/bip/325,
  consulted 2026-12-14).
- This repo's own verifier (round 61) — reproduced against it
  directly (`OP_1` dummy, 0-of-0 form, honest branch, modern
  pinned mainnet and pinned Signet, both verified as
  included).

## What remains open

Script execution itself past the decidable prefix (possible
signatures against real-point keys, non-strict DER encodings,
branches testing unknown elements, unknown multisig counts,
values after `OP_IFDUP` on an unknown top or `OP_ROLL` with an
unknown index), era-dependent timelock/encoding rules,
P2SH/witness sigop terms and redeem/witness script limits
(need spent outputs), other chains' era/activation rules,
Signet block-signing check, public-key identity binding and
revocation (author, recipient server, recipient client),
canonicalization freeze for real mail (MIME/encodings/
encoded-words), algorithm agility for long-term archives,
most-work following, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin
block intervals, remaining context-dependent
transaction-validity checks (input existence/value,
signatures, BIP 68), SMTP integration, independent review.

## Resumo em português

Dummy do NULLDUMMY. O elemento dummy que uma forma
`OP_CHECKMULTISIG` consome precisa ser o array de bytes vazio
onde a regra NULLDUMMY (BIP 147, implantada com o SegWit) é
aplicada; qualquer outra coisa falha a execução
imediatamente. É regra de era, lida da cadeia fixada pelo
verificador e da altura alegada: mainnet fixada na ativação do
SegWit (481.824) ou depois, Signet fixada em qualquer altura;
antes da ativação, sem fixação, dummy desconhecido ou
contagens desconhecidas continuam sem inspeção. Reproduzido
nesta rodada: `OP_1` como dummy de uma forma 0-de-0 verificava
como incluído em altura moderna da mainnet fixada e na Signet
fixada. Testes 165 → **166/166**, demo limpo.
