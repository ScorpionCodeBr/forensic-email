# Research Round 30 — 2026-12-13 — The Receipt's Clock Was Never Checked

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 29 composed the bundle verdict; this
round closes the time claim that verdict still waved through on
the delivery side.

## The trap: a signed clock assertion read as a bounded fact

Round 26 stated the limit plainly: `claimed_received_at` is the
recipient's clock assertion — signing it does not make it true;
only anchoring `receipt_hash` bounds when the signed receipt
existed. But nothing in the bundle verdict anchored it, or even
read it. Reproduced this round against the round-29 verifier: a
receipt signed at any later date, claiming receipt inside
`[F, A]`, verified as "issuance and delivery verified inside
[F, A]" with no anchor presented at all — and so did receipts
claiming receipt in 2010 and a decade in the future. The verdict
wording compounded it: delivery can honestly happen after `A`,
so "delivery verified inside [F, A]" was never a claim the
artifacts supported, anchored or not. This is the legacy-email
question one layer down: the server operator who fabricates a
delivery story years later needs no forgery — a genuine key, a
backdated clock assertion, and a verdict that does not say what
it checked.

## What changed

- A presented receipt that claims a receipt time must anchor it.
  `verify_issued_bundle` takes `receipt_proof` + `receipt_anchor`
  (both or neither; half an anchor rejects), placing
  `receipt_hash` — signed payload plus signature bytes, so the
  anchor binds the signed form, not a payload a later key could
  re-sign — in a batch anchored after `h_F` on the same chain
  (the receipt commits to a leaf that commits to `B_F`, so an
  anchor at or before `h_F` is impossible for an honest receipt),
  with the anchor transaction's inclusion checked against the
  headers and `require_real_anchor_tx` honoured as on the
  issuance anchor.
- The receipt anchor reads headers past the issuance range, so
  those headers stop being unchecked tail: the header chain
  (round 20) and, when configured, proof-of-work (round 22) are
  checked through `h_R + K_A`. Reproduced in tests: a broken
  link in that tail previously read by nothing now rejects.
- The claimed receipt time must lie between the claimed send
  time and the confirmation-delayed receipt-anchor bound
  (median-time-past at `h_R + K_A`, the same delayed reading as
  `A`, so one low stamp cannot false-reject). Anchoring does
  not launder an impossible claim: anchored receipts claiming
  2010 or a future decade still reject, on the time bound.
- An unanchored receipt claiming no time still verifies — as a
  signed status statement, reported `receipt_anchor_checked=
  False`, `receipt_claimed_time_checked=False`, with the reason
  saying exactly that. The verdict no longer reads as delivery
  inside `[F, A]` in any form.
- Demo: the backdated unanchored receipt prints its rejection;
  the honest anchored receipt verifies with its bound stated.

## Honest limits

Anchoring bounds when the signed receipt existed, not when
delivery happened: a recipient can sign late and claim an
earlier receipt time anywhere back to the claimed send time,
and the anchor cannot refute it — it only caps how late the
signing can be pushed while keeping the claim. Narrowing that
gap is a deployment parameter (how promptly receipts must be
anchored), not something the artifacts decide. The lower bound
is the claimed send time, itself only window-bounded. Identity
binding of the pinned keys, and whether the pinned role key
really is the client's, remain deployment. And the legacy
answer stands untouched: for mail issued outside the protocol,
nothing in the artifacts shows the operator did not fabricate
it — receipt included.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `receipt_proof` /
  `receipt_anchor` in `verify_issued_bundle`, new result fields
  (`receipt_anchor_checked`, `receipt_claimed_time_checked`,
  `receipt_anchor_height`), verdict wording; demo lines.
- Tests: 1 new (unanchored claimed times reject at plausible and
  absurd values; anchored impossible claims reject on the bound;
  honest anchored receipt verifies with fields stated; half an
  anchor, the message's own proof and a relabelled anchor chain
  reject; broken header link in the receipt tail rejects), plus
  the round-29 pinned-receipt test now asserts the unanchored
  signed-statement reporting. 132 → **133 tests, all passing**;
  demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: round-30
  passage and test count. `proof-of-concept/README.md`: round-30
  passage and test count.

## Sources

- The round-26 receipt design in this repo (`receipt_hash` as
  the anchoring leaf, claimed time as clock assertion) and the
  round-19/20/22 anchor-inclusion, header-chain and
  proof-of-work checks, composed onto the receipt anchor; no
  new external source was needed — the finding is about this
  codebase's own verdict surface, reproduced against it
  directly.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), a published maximum receipt-anchor
delay (how promptly a claimed receipt time must be anchored to
count), canonicalization freeze for real mail, algorithm
agility for long-term archives, most-work following and
retarget validation, Signet block-signing check, live Signet
issuance (environment-blocked: no synced node, no test coins),
short skews under the width cap, cap constants for non-Bitcoin
block intervals, SMTP integration, independent review.

## Resumo em português

O relógio do recibo nunca era checado. A rodada 26 já dizia:
`claimed_received_at` é afirmação de relógio do assinante, e só
ancorar `receipt_hash` limita quando o recibo assinado existia —
mas o veredito de pacote da rodada 29 nem lia o campo.
Reproduzido nesta rodada: recibo assinado em qualquer data
posterior alegando recebimento dentro de [F, A], em 2010 ou uma
década no futuro verificava como "emissão e entrega verificadas
dentro de [F, A]" sem âncora alguma. Agora recibo que alega
tempo de recebimento precisa ancorá-lo (`receipt_proof` +
`receipt_anchor`, lote ancorado depois de h_F na mesma cadeia,
inclusão checada, cadeia de cabeçalhos e prova de trabalho
configurada checadas até h_R + K_A — cabeçalhos além da faixa de
emissão eram cauda não checada), e o tempo alegado precisa estar
entre o envio alegado e o limite com atraso de confirmação da
âncora; ancorar não lava alegação impossível. Recibo não
ancorado sem tempo alegado verifica como declaração de status
assinada, relatada como tal, e o veredito não lê mais como
entrega dentro de [F, A]. Limite honesto: a âncora limita quando
o recibo assinado existia, não quando a entrega ocorreu.
Testes 132 → **133/133**, demo limpo.
