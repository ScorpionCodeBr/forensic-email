# Research Round 31 — 2026-12-13 — A Bound a Year Wide Is Not a Bound

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 30 required a claimed receipt time to
be anchored; this round caps how late that anchor may be.

## The trap: promptness was never part of the claim

Round 30 closed the unanchored claimed time, and its honest-limits
section named the residue plainly: anchoring bounds when the
signed receipt existed, not when delivery happened, and narrowing
the gap is a deployment parameter — "how promptly receipts must be
anchored". But the verifier enforced no promptness at all, so the
residue was not narrow; it was unbounded. Reproduced this round
against the round-30 verifier on a simulated chain of about a
year of blocks: a receipt signed and anchored roughly a year
after sending, claiming receipt ten minutes after the claimed
send, verified as "issuance verified inside [F, A]; delivery
receipt anchored, claimed receipt time bounded by its anchor".
Every word was true and the verdict was worthless for the time
claim — the signer, honest or fabricating at someone's behest a
year later, kept the whole year as backdating room, and nothing
in the result said so. This is the issuance form's own lesson
applied one pillar over: `G_max` exists because an anchor that
may follow freshness by any gap proves no window; a receipt
anchor that may follow the claimed receipt by any delay proves
no receipt time.

## What changed

- A published maximum receipt-anchor delay `D_max`, enforced in
  `verify_issued_bundle` as `max_receipt_anchor_delay_seconds`
  (reference `RECEIPT_ANCHOR_DELAY_MAX_REFERENCE` = 7 days). A
  claimed receipt time counts only if the confirmation-delayed
  anchor bound (median-time-past at `h_R + K_A`, the round-30
  bound) minus the claimed time is at most `D_max`. Past the cap
  the bundle rejects — the same fail-closed treatment as an
  unanchored claimed time, not ok-with-a-flag (the round-18
  trap: downstream readers treat verification as binary).
- The reference value is a deployment parameter, stated as such,
  not a theorem. A server receipt enters the next anchoring batch
  (reference period 10 minutes, Tier-3 cap 60 minutes,
  ARCHITECTURE.md §5.1/§5.7) and normally anchors within hours;
  a client receipt may wait for a device to come back online;
  fee-market congestion may defer anchoring for days (§5.7). Seven
  days absorbs those honest delays and the up-to-7200 s a
  maximum-future stamp can inflate the bound, while cutting the
  backdating room from unbounded to a stated week. A deployment
  that anchors server receipts promptly should publish a much
  tighter cap; the verifier's published value is its own
  configuration, and nothing in the bundle can widen it.
- The measured delay is reported
  (`receipt_anchor_delay_seconds`,
  `receipt_anchor_delay_cap_checked`) on pass and on cap
  rejection, so the backdating room a passing claim actually
  kept is a number in the verdict, not implied to be zero.
- The cap is on anchor delay after the *claimed receipt*, not on
  delivery delay after sending: a genuinely late delivery
  anchored promptly after its claimed receipt still verifies
  (tested). A receipt claiming no time is unaffected and may
  anchor whenever, as a signed status statement (round 30).
- A malformed cap (negative, string, float, bool, `None`) is
  verifier configuration error and raises, like a malformed
  pinned key; it never silently disables the check.
- Demo: the honest anchored receipt under a published 1-hour cap
  prints its rejection with the measured 7200 s delay.

## Honest limits

Inside `D_max` the claimed time is still the signer's assertion:
a recipient can sign up to a week late (reference cap) and claim
receipt anywhere back to the claimed send time, and the anchor
cannot refute it. The cap bounds that room and the verdict
reports how much of it was used; it does not make the claimed
time true. The measured delay reads the bound from
median-time-past, so miner stamp skew moves it: maximum-future
stamps inflate the delay (false-rejection pressure the 7-day
reference absorbs), and a sustained minimum-legal low skew
depresses the bound and understates the delay, returning some
backdating room the cap was meant to remove — the same residual
family as §8.5, bounded here only by how long a majority keeps
stamping low. Identity binding of the pinned keys remains
deployment. And the legacy answer stands untouched: for mail
issued outside the protocol, nothing in the artifacts shows the
operator did not fabricate it — receipt, claimed time and all.

## What changed, by file

- `proof-of-concept/merkle_demo.py`:
  `RECEIPT_ANCHOR_DELAY_MAX_REFERENCE`,
  `max_receipt_anchor_delay_seconds` in `verify_issued_bundle`,
  new result fields (`receipt_anchor_delay_seconds`,
  `receipt_anchor_delay_cap_checked`), cap rejection with the
  measured delay in the reason; demo line.
- Tests: 1 new (delay exactly at the cap verifies, one second
  past rejects with the delay reported; late delivery anchored
  promptly verifies under the reference cap; malformed caps
  raise; on a 1300-block chain a receipt anchored ~7.6 days
  after its claimed receipt rejects under the reference cap and
  verifies under a verifier-published 30-day cap). 133 →
  **134 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: round-31
  passage and test count. `proof-of-concept/README.md`: round-31
  passage and test count.

## Sources

- This repo's round-30 receipt anchoring and its stated residue,
  the `G_max` maximum-gap rule (§8.3) whose promptness logic this
  mirrors on the receipt side, and the batching/congestion
  parameters in ARCHITECTURE.md §5.1 and §5.7 that size the
  reference cap; no new external source was needed — the finding
  is about this codebase's own verdict surface, reproduced
  against it directly (a year-late anchor verifying as bounded).

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), a tighter published `D_max` for
server receipts specifically (the reference week is sized for
client receipts and congestion), canonicalization freeze for
real mail, algorithm agility for long-term archives, most-work
following and retarget validation, Signet block-signing check,
live Signet issuance (environment-blocked: no synced node, no
test coins), short skews under the width cap, cap constants for
non-Bitcoin block intervals, SMTP integration, independent
review.

## Resumo em português

Um limite de um ano não é limite. A rodada 30 exigiu âncora para
o tempo de recebimento alegado, mas não limitou atraso algum:
reproduzido nesta rodada, um recibo assinado e ancorado cerca de
um ano depois do envio, alegando recebimento dez minutos após o
envio alegado, verificava como "tempo de recebimento alegado
limitado pela sua âncora" — verdade, com um ano de espaço de
retrodatação dentro. É a lição do `G_max` um pilar ao lado:
âncora que pode seguir o frescor por qualquer intervalo não
prova janela; âncora de recibo que pode seguir o recebimento
alegado por qualquer atraso não prova tempo de recebimento.
Agora vale um atraso máximo publicado `D_max`
(`max_receipt_anchor_delay_seconds`, referência 7 dias — recibo
de servidor normalmente ancora em horas, recibo de cliente pode
esperar o aparelho, congestionamento pode adiar por dias):
além do teto o pacote rejeita, e o atraso medido é relatado
(`receipt_anchor_delay_seconds`). O teto é sobre o atraso da
âncora após o recebimento alegado, não sobre a entrega após o
envio; recibo sem tempo alegado pode ancorar quando for. Limite
honesto: dentro do `D_max` o tempo continua sendo afirmação do
assinante — o teto limita o espaço e o veredito declara quanto
dele foi usado. Testes 133 → **134/134**, demo limpo.
