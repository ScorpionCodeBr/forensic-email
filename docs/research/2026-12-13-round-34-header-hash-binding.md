# Research Round 34 — 2026-12-13 — The Hash That Committed to Nothing

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 20–33 hardened the header list, the
anchor, the signatures and the content hash; this round audits
whether a header's stated hash commits to the fields read from it.

## The trap: edit one field, keep every hash

`verify_header_chain` checked that heights ascend, that each
`prev_hash` equals the previous header's stated `hash`, and that
stamps satisfy BIP 113. It never recomputed a header's hash from
its `prev_hash`, height, time and Merkle root — that binding was
checked only inside `verify_header_pow`, i.e. only when the
verifier had configured a proof-of-work ceiling. Reproduced this
round against the round-33 code: take an honest old header list,
fabricate content today, sign it, batch it, build the anchor
transaction, and edit **only** the anchor header's `merkle_root`
field to the transaction tree containing that anchor. Every hash
field stays untouched, so linkage holds and a verifier checkpoint
at the tip still matches. The bundle verified as issuance inside
the old `[F, A]`, `checkpoint_checked=True`. The same edit applied
to a time field would move the window endpoints the same way.

That is the round-18 rule one layer down again: time and Merkle
root are quantities the verdict reads from the headers, they are
checkable against the header hash, and they were read at face
value. A checkpoint proves continuity of stated hashes; without
hash binding it proves nothing about the fields beside them.

## What changed

- `verify_header_chain` binds every relied-on header: a header
  carrying `header_bytes` must match those 80 bytes field for
  field (`hash`, `prev_hash`, `merkle_root`, `time`), with or
  without a PoW ceiling; a header without them is the simulated
  form and its `hash` must equal
  `_header_hash(prev_hash, height, time, merkle_root)`. There is
  no third form where hash, time and root are independent
  assertions. Out-of-range height/time rejects instead of raising
  in the hash formula (round 21).
- The relied-on range must be covered **through**
  `through_height`, not merely from `from_height` (a truncated
  tail previously passed the chain check and failed later, if at
  all, with a less precise reason), and the first relied-on
  header must link to an immediately preceding supplied header
  when one exists.
- `restamp_block` and `embed_anchor` drop `header_bytes` from
  every header they re-chain: a restamped or re-mined
  counterfactual is not the real 80-byte header it may have
  carried, and keeping the bytes would claim a binding the fields
  no longer satisfy. The skew measurements are unchanged in
  outcome — their counterfactuals now present honestly as
  simulated-form headers past the skew start.
- The test vector loader now carries `header_bytes` for the
  frozen real windows (it omitted them, so real headers were
  being read in the simulated form — exactly the ambiguity this
  round removes).
- Spec: HASH_TIME_BINDING.md / .pt-BR.md and the PoC README carry
  the round-34 passage and the new test count.

## Honest limits

Hash binding is not proof-of-work and not chain identity: a
wholly fabricated, self-consistent simulated list still passes
this check, as it always has — that is what the PoW ceiling
(round 22), the checkpoint (round 24) and the verifier's own
header source are for, and unpinned identity is still reported
unchecked. What changed is that those pins now bind the fields
the verdict reads: a checkpoint or a real header's bytes can no
longer be paired with edited times or Merkle roots. The legacy
answer stands untouched: none of this says anything about mail
issued outside the protocol, where nothing in the artifacts
shows the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: hash binding, through-range
  coverage and predecessor link in `verify_header_chain`;
  `header_bytes` dropped on re-chaining in `restamp_block` /
  `embed_anchor`.
- Tests: 1 new (one-field Merkle-root forgery with matching
  checkpoint rejects; time-only and hash-only edits reject;
  mismatched `header_bytes` reject without a PoW ceiling;
  truncated relied-on range rejects; honest bundle still
  passes), vector loader carries `header_bytes`, three older
  assertions accept the new, earlier rejection reason.
  136 → **137 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` round-34
  passage and test count; `proof-of-concept/README.md` passage
  and count.

## Sources

- This repo's own verifier (`verify_header_chain`,
  `verify_header_pow`, rounds 20–24) and the round-18 rule that
  checkable bundle fields must be checked; reproduced against
  the round-33 code directly (forged bundle verified with
  `checkpoint_checked=True`). No new external source was needed:
  a block hash committing to its header fields is the definition
  the spec already assumed.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real
mail (MIME/encodings/encoded-words), algorithm agility for
long-term archives, most-work following and retarget
validation, Signet block-signing check, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin
block intervals, SMTP integration, independent review.

## Resumo em português

O hash que não comprometia nada. O verificador checava a ligação
entre hashes declarados, mas nunca recalculava o hash de um
cabeçalho a partir dos seus campos sem um teto de prova de
trabalho configurado — reproduzido nesta rodada, editar só o
campo da raiz de Merkle do cabeçalho âncora, com todos os hashes
intactos e o checkpoint do verificador ainda conferindo, fazia
conteúdo fabricado hoje verificar como emissão numa janela
antiga. Agora cabeçalho com seus 80 bytes precisa conferir com
eles campo a campo, o hash simulado precisa recalcular de
prev_hash/altura/tempo/raiz, o intervalo usado precisa estar
coberto até o fim, e re-carimbar ou embutir descarta
`header_bytes` de cabeçalhos contrafactuais. Limite honesto:
ligação de hash não é prova de trabalho nem identidade de
cadeia — uma lista simulada inteiramente fabricada continua
passando nesta checagem, e é para isso que servem o teto de
prova de trabalho, o checkpoint e a fonte própria de cabeçalhos
do verificador. Testes 136 → **137/137**, demo limpo.
