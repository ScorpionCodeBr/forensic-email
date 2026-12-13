# Research Round 23 — 2026-12-13 — The Anchor Transaction, Parsed for Real

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 19 required the anchor transaction's
inclusion proof, but the transaction itself was a tagged stand-in
byte string. This round parses a real raw Bitcoin transaction.

## The trap: R somewhere in the bytes is not a commitment

A naive production check — "the anchor transaction contains R" —
accepts decoys. R can sit in the scriptSig or the witness while
the OP_RETURN output carries something else; a second OP_RETURN
output makes the commitment ambiguous; a non-minimal push
(OP_PUSHDATA1) or a payload split over two pushes is a form no
other verifier is obliged to read the same way; a nonzero-value
OP_RETURN is not the standard data-carrier output; and a coinbase
transaction's OP_RETURN space belongs to the miner (the witness
commitment lives there). The rule adopted is exact: **exactly one
OP_RETURN output, value zero, script exactly
`OP_RETURN <direct push of 32 bytes>`**, and that payload must
equal R. Anything else rejects — the commitment must be
unambiguous to every verifier, not merely findable.

## What the parser requires

`parse_bitcoin_transaction` is strict, because the bundle is
untrusted input at this layer too (round 21):

- Legacy and SegWit (BIP 144 marker/flag, flag must be 1)
  serializations; version 1 or 2; at least one input and one
  output; canonical varints only; no truncated fields; no
  trailing bytes; output values inside the money range
  (0..21M BTC in satoshis); a SegWit serialization carrying no
  witness rejects; size capped at 4 MB (a block is at most 4 MWU).
- The **txid is over the stripped serialization**. A SegWit
  anchor's wtxid — the hash of the full bytes — does not verify
  against the header's transaction Merkle root, and the test
  pins that: claiming the wtxid rejects. This is the same
  "fields must match the worked bytes" discipline as round 22's
  header check, one layer down.
- The stated inclusion **index must be the position the Merkle
  branch describes** (bit *i* of the index says whether the
  sibling at level *i* is on the left). Before this round the
  index was carried but never checked — a bundle could claim the
  coinbase slot (index 0) for an anchor that sits elsewhere.
- `require_real_anchor_tx=True` is the production setting: the
  simulated stand-in rejects, and the result reports
  `anchor_real_tx_checked` so the distinction is never silent.
  Without it the stand-in still verifies, for the simulated
  chain's measurements — the same pattern as
  `require_anchor_inclusion=False` and an unset `pow_max_target`.
  A production verifier sets all three.
- `build_op_return_anchor_transaction` builds the unsigned legacy
  form (OP_RETURN first, optional change); signing is the
  wallet's job, and a SegWit input would move the signature into
  the witness without changing the txid or the output.
- The parser is pinned against a fixed public vector: the genesis
  coinbase parses exactly, its txid reproduces
  `4a5e1e4b…eda33b`, and a coinbase is never an anchor.

## Honest limits, unchanged in kind

Parsing proves the transaction *carries* R in the canonical place
and that its txid sits in block h_A. It does not prove the
transaction was validly signed or that its inputs existed —
inclusion in a block the verifier accepts is what proves the
network took it, which is why chain identity, most-work, the
retarget schedule and Signet's block-signing rule remain the
verifier's own source/checkpoint (§8.4). No live anchor has been
broadcast: Signet issuance still needs a synced node and test
coins. And the legacy question stands untouched: nothing here
shows a legacy email said to be from 2010 was not fabricated by
the server operator — the issuance form only binds content
issued through the protocol, inside its window.

## What changed

- `proof-of-concept/merkle_demo.py`: `parse_bitcoin_transaction`,
  `anchor_transaction_root`, `build_op_return_anchor_transaction`;
  `embed_anchor(..., tx_bytes=...)` mines a real transaction;
  `verify_anchor_inclusion(..., require_real_tx=...)` and
  `verify_issued_message(..., require_real_anchor_tx=...)` with
  `anchor_real_tx_checked` in the result; inclusion index checked
  against the branch; demo gains the real OP_RETURN anchor, the
  stand-in rejected under the production setting, and the
  scriptSig decoy.
- Tests: 4 new (genesis coinbase vector; real legacy + SegWit
  anchor end to end, wtxid claim and index lie rejected, stand-in
  rejected under the production setting; decoys and ambiguity —
  scriptSig R, two OP_RETURNs, non-minimal/split pushes, nonzero
  value, OP_RETURN not first, coinbase; malformed bytes —
  trailing, truncated, non-canonical varint, bad SegWit flag,
  empty witness, version 3, length overrun, zero outputs,
  out-of-range values — reject, never crash). 112 → **116 tests,
  all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: §7
  round-23 sentence and test count, §8.5 anchor-transaction
  wording (the PT-BR §8.5 PoW clause also brought up to round
  22). `proof-of-concept/README.md`: round-23 sentence, test
  count.
- No external sources: the genesis coinbase is a fixed public
  vector reproduced in the test; everything else is constructed
  and checked in the PoC.

## What remains open

Real author signature (HMAC stand-in), most-work/chain identity
and retarget validation from the verifier's own source, Signet
block-signing check, live Signet issuance (environment-blocked:
no synced node, no faucet coins), short skews under the width
cap, cap constants for non-Bitcoin block intervals.

## Resumo em português

A rodada 19 exigiu a prova de inclusão da transação âncora, mas a
transação em si era um substituto marcado. Esta rodada analisa uma
transação real bruta — com a armadilha declarada: `R` em algum
lugar dos bytes não é compromisso. `R` pode estar no scriptSig ou
no witness enquanto a saída OP_RETURN carrega outra coisa; uma
segunda saída OP_RETURN torna o compromisso ambíguo; push não
mínimo ou dividido, valor diferente de zero e transação coinbase
(o espaço OP_RETURN dela é do minerador) também não contam. A
regra adotada é exata: exatamente uma saída OP_RETURN, valor zero,
script exatamente `OP_RETURN <push-32 R>`, e esse conteúdo precisa
igualar `R`. O analisador é rigoroso porque o pacote é entrada não
confiável também nesta camada: serializações legada e SegWit,
varints canônicos, sem bytes sobrando, valores dentro do limite
monetário, e o txid sobre a serialização sem witness — o wtxid de
uma âncora SegWit não verifica contra a raiz de Merkle do
cabeçalho, e o teste fixa isso. O índice de inclusão declarado
precisa ser a posição que o ramo de Merkle descreve (antes ele era
carregado e nunca checado; dava para declarar o lugar da
coinbase). `require_real_anchor_tx=True` é a configuração de
produção: o substituto simulado rejeita e o resultado relata
`anchor_real_tx_checked`. O analisador está fixado contra o vetor
público da coinbase do bloco gênese. Limites honestos: analisar
prova que a transação carrega `R` no lugar canônico e que o txid
está no bloco h_A; não prova assinatura válida nem existência das
entradas — é a inclusão num bloco aceito que prova que a rede a
aceitou, por isso identidade da cadeia, maior trabalho, reajuste
e assinatura de bloco da Signet continuam sendo a
fonte/checkpoint do próprio verificador. Nenhuma âncora ao vivo
foi transmitida. Testes 112 → **116/116**, demo limpo.
