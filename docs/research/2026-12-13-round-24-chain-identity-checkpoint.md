# Research Round 24 — 2026-12-13 — Chain Identity, Pinned Not Asserted

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 20–23 checked the supplied headers as
one chain, for proof-of-work under a verifier ceiling, and the
anchor transaction for real. None of them checked *which* chain
the list is.

## The trap: consistent, worked, anchored — and invented

Every check so far is a property a fabricator can satisfy alone:
internal consistency (round 20), no junk entries (21), work under
a ceiling if the fabricator actually mines at that difficulty
(22), a real OP_RETURN anchor transaction included in its block
(23). Identity is different in kind: it is a relation between the
supplied list and a chain the verifier already knows. The PoC's
verifier API had no way to express that relation, and the result
did not even report it unchecked — unlike `header_pow_checked`
and `anchor_real_tx_checked`, identity was silent. Reproduced
before fixing: a wholly fabricated, self-consistent chain set at
2010-06-01, freshness and anchor records both relabelled with a
different chain's name, verified as issued inside its window.
The chain name was checked only against itself (freshness vs
anchor), so relabelling both records together was free. This is
the §8.5 residue rounds 18–19 named — "which chain the supplied
headers belong to" — left as verifier-source discipline with no
mechanism in the verifier itself. A verifier reading headers
from its own node gets identity for free; a verifier handed a
list (the bundle-carries-headers deployment, an SPV client
syncing from peers) must demand it explicitly, and now can.

## What the verifier can pin

- `checkpoint=(height, block_hash)` from the verifier's own
  source: its node's known block, a hardcoded checkpoint, an
  independently fetched header. The supplied headers must cover
  the whole span between the checkpoint and the relied-on range
  (`h_F − 10` .. `h_A + K_A`) as one consecutive, linked,
  BIP 113-valid chain, and the header at the checkpoint height
  must hash to the checkpoint hash. The checkpoint may sit
  before the relied-on range (continuity forward to the window),
  inside it, or after it (a known tip: the relied-on headers are
  then proven ancestors of a block the verifier trusts). A
  checkpoint the list does not reach, a gap between checkpoint
  and relied-on headers, or a different hash at the checkpoint
  height all reject. Configuring a checkpoint but supplying no
  headers rejects too — identity demanded, not proven.
- `expected_chain="bitcoin"` pins the name both records must
  carry, from verifier configuration, not from the bundle.
- Without either, verification still works for the simulated
  measurements, but the result reports `checkpoint_checked` and
  `chain_name_checked` as False — the round-22/23 discipline:
  unchecked is stated, never assumed, so a downstream reader can
  tell a pinned verification from an unpinned one.
- Nonsense configuration raises (round 21): a malformed
  checkpoint or expected chain is the verifier's own error, and
  silently ignoring it would read as identity checked.
- Same discipline, one line: `require_real_anchor_tx=True`
  combined with `require_anchor_inclusion=False` now raises.
  Before, the production setting was silently ignored on exactly
  the path where the anchor is unchecked.

## Honest limits, unchanged in kind

A checkpoint proves continuity with one known block. It does not
prove most-work: a minority fork that shares the checkpoint
block and then diverges at the same difficulty still passes the
checkpoint check (proof-of-work under the round-22 ceiling
bounds its cost, not its existence) — most-work remains the
verifier's header source following the heaviest chain, and the
retarget schedule and Signet's block-signing rule remain
unchecked. Nor does pinning help a verifier whose checkpoint
itself came from the attacker; the checkpoint must come from
the verifier's own source, which is a deployment requirement
the API can now express but not enforce. No live anchor has
been broadcast: Signet issuance still needs a synced node and
test coins. And the legacy question stands untouched: nothing
here shows a legacy email said to be from 2010 was not
fabricated by the server operator — the issuance form only
binds content issued through the protocol, inside its window,
on the chain the verifier pinned.

## What changed

- `proof-of-concept/merkle_demo.py`: `_normalize_checkpoint`;
  `verify_issuance_window(..., checkpoint=..., expected_chain=...)`
  and pass-through in `verify_issued_message`, with
  `checkpoint_checked` / `chain_name_checked` in the result;
  contradictory `require_real_anchor_tx` + inclusion opt-out
  raises; demo gains the fabricated relabelled chain (verifies
  unpinned with identity reported unchecked, rejects pinned,
  honest bundle passes pinned).
- Tests: 4 new (fabricated chain verifies unpinned / rejects
  under checkpoint and under expected name, honest passes
  pinned; checkpoint before/inside/after the relied-on range,
  hex form, uncovered checkpoint both directions, gap between
  checkpoint and relied-on headers, wrong hash; both-records
  relabel, checkpoint without headers, nonsense configuration
  raises; end-to-end pinning and the contradictory-config
  raise). 116 → **120 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: §7
  round-24 sentence and test count, §8.5 identity clause
  updated. `proof-of-concept/README.md`: round-24 sentence,
  test count.
- No external sources: everything is constructed and checked in
  the PoC.

## What remains open

Real author signature (HMAC stand-in), most-work following and
retarget validation from the verifier's own source, Signet
block-signing check, live Signet issuance (environment-blocked:
no synced node, no faucet coins), short skews under the width
cap, cap constants for non-Bitcoin block intervals.

## Resumo em português

As rodadas 20–23 checaram os cabeçalhos fornecidos como uma
cadeia, a prova de trabalho sob um teto do verificador e a
transação âncora real. Nenhuma checava *qual* cadeia a lista é —
e toda checagem anterior é uma propriedade que um fabricador
satisfaz sozinho. Identidade é de outra natureza: uma relação
entre a lista fornecida e uma cadeia que o verificador já
conhece, e a API do verificador não tinha como expressá-la, nem
relatava a identidade como não checada. Reproduzido antes da
correção: uma cadeia inteiramente fabricada e autoconsistente,
situada em 2010-06-01, com os registros de frescor e âncora
reetiquetados com o nome de outra cadeia, verificava como
emitida dentro da janela — o nome da cadeia só era checado
contra si mesmo. Agora o verificador pode fixar a identidade:
`checkpoint=(altura, hash)` da sua própria fonte, com a lista
obrigada a cobrir todo o trecho entre o checkpoint e o
intervalo utilizado como uma cadeia consecutiva e ligada, com
o hash do checkpoint na sua altura (o checkpoint pode ficar
antes, dentro ou depois do intervalo — um tip conhecido prova
que os cabeçalhos utilizados são ancestrais de um bloco
confiável); e `expected_chain` fixa o nome que os dois
registros precisam carregar. Sem fixação, a verificação ainda
funciona para as medições simuladas, mas o resultado relata
`checkpoint_checked` / `chain_name_checked` como falsos —
não checado declarado, nunca presumido. Configuração sem
sentido levanta erro, e `require_real_anchor_tx=True` combinado
com o opt-out de inclusão agora também levanta, em vez de ser
ignorado em silêncio. Limites honestos: checkpoint prova
continuidade com um bloco conhecido, não maior trabalho — um
fork minoritário que compartilha o checkpoint ainda passa;
maior trabalho, reajuste e assinatura de bloco da Signet
continuam sem checagem, e nenhuma âncora ao vivo foi
transmitida. Testes 116 → **120/120**, demo limpo.
