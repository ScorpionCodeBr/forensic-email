# Research Round 32 — 2026-12-13 — A Week Sized for a Device, Given to a Server

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 31 capped the receipt-anchor delay
`D_max`; this round makes that cap role-aware, closing the
"tighter published `D_max` for server receipts" item round 31
left open.

## The trap: one cap, two signers with nothing in common

Round 31's reference `D_max` of 7 days was sized, explicitly, for
the slowest honest signer: a client receipt may wait for a device
to come back online, and congestion may defer anchoring for days.
But the cap applied to every receipt alike, so a server receipt —
signed by always-on infrastructure that enters the next anchoring
batch (reference period 10 minutes, Tier-3 cap 60 minutes,
ARCHITECTURE.md §5.1/§5.7) and normally anchors within hours —
inherited the whole week. Reproduced this round against the
round-31 verifier: a server receipt anchored about 3 days after
its claimed receipt (measured delay 258600 s) verified by default
as "claimed receipt time bounded by its anchor". A server
operator fabricating a receipt at someone's behest days later,
claiming receipt minutes after sending, was inside the published
cap — the backdating room round 31 meant to bound was still a
week wide exactly for the signer with the least excuse and,
in the legacy-email threat model, the most opportunity: the
operator is the party whose fabrication the design exists to
constrain. Round 27 already signed the signer role precisely so
server and client claims could not be confused; round 31 then
priced their promptness as if they were the same signer.

## What changed

- A tighter published sub-cap for server receipts,
  `max_server_receipt_anchor_delay_seconds` (reference
  `SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE` = 24 hours),
  enforced in `verify_issued_bundle` when the verifier-pinned
  expected signer role is `server` — the role the receipt was
  just checked against, never a role read from the bundle at
  face value. Past it the bundle rejects, fail-closed as in
  round 31.
- The reference value is a deployment parameter, sized from the
  honest server path: batch period at most 60 minutes (Tier-3
  cap), the confirmation-delayed bound adds `K_A` confirmations
  and the median-time-past lag (about an hour each), and
  maximum-future stamps can inflate the measured delay by up to
  7200 s — an honest server delay measures in hours. Twenty-four
  hours absorbs a full day of congestion or outage retry while
  cutting the server signer's backdating room sevenfold, from a
  week to a day. A deployment anchoring server receipts in the
  reference 10-minute batch should publish far tighter; nothing
  in the bundle can widen the verifier's published values.
- Cap hierarchy, stated rather than implied: the generic
  `max_receipt_anchor_delay_seconds` remains the overall ceiling
  and the server cap is a tighter sub-cap; the effective cap is
  the smaller of the two. Widening the generic cap alone never
  widens a server receipt (the round-31 test that credited a
  ~7.6-day server delay by publishing a 30-day generic cap now
  publishes both caps wider — crediting a server delay past the
  generic ceiling is a deliberate, two-value decision). Widening
  the server sub-cap alone accepts only up to the generic
  ceiling.
- The effective cap is reported
  (`receipt_anchor_delay_cap_seconds`) alongside the measured
  delay, on pass and on rejection, and the rejection reason
  names the signer role — the room a passing claim kept, and
  which published value bounded it, are numbers in the verdict.
- Client receipts are unchanged (7-day reference), a receipt
  claiming no time is unaffected, and a malformed server cap
  (negative, string, float, bool, `None`) is verifier
  configuration error and raises, like the generic cap.
- Demo: the honest server receipt line now prints its measured
  delay against the 24-hour server cap, next to the 7-day client
  reference.

## Honest limits

Inside 24 hours the claimed receipt time is still the server
signer's assertion: an operator can sign up to a day late
(reference cap) and claim receipt anywhere back to the claimed
send time, and the anchor cannot refute it. The sub-cap bounds
that room and the verdict reports how much of it was used; it
does not make the claimed time true, and it does not touch the
deeper question of whether the pinned server key belongs to the
recipient's server at all — identity binding and revocation
remain deployment. The measured delay still reads the bound from
median-time-past, so the round-31 skew residuals stand:
maximum-future stamps inflate the delay (false-rejection
pressure the 24-hour reference absorbs) and a sustained
minimum-legal low skew depresses the bound and returns some
backdating room. And the legacy answer stands untouched: for
mail issued outside the protocol, nothing in the artifacts shows
the operator did not fabricate it — receipt, claimed time and
all. What this round removes is only the unearned week: inside
the protocol, the operator's own receipt now has to be anchored
within a published day of the receipt it claims, or the claimed
time is not credited.

## What changed, by file

- `proof-of-concept/merkle_demo.py`:
  `SERVER_RECEIPT_ANCHOR_DELAY_MAX_REFERENCE`,
  `max_server_receipt_anchor_delay_seconds` in
  `verify_issued_bundle`, new result field
  `receipt_anchor_delay_cap_seconds`, role-aware effective cap
  and rejection reason; demo line.
- Tests: 1 new (server receipt anchored ~3 days after its
  claimed receipt rejects by default with the effective cap
  reported, the same delay as a client receipt verifies;
  widening only the generic cap still rejects, widening only the
  server sub-cap accepts up to the generic ceiling, both wider
  accepts past it; boundary at the server cap; a tighter
  generic cap still binds a server receipt; malformed server
  caps raise) and the round-31 widening case updated to publish
  both caps. 134 → **135 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: round-32
  passage and test count. `proof-of-concept/README.md`: round-32
  passage and test count.

## Sources

- This repo's round-27 signer role, round-31 `D_max` and its
  stated open item (a tighter server cap), and the batching
  parameters in ARCHITECTURE.md §5.1 and §5.7 that size the
  24-hour reference; no new external source was needed — the
  finding is about this codebase's own verdict surface,
  reproduced against it directly (a 3-day-late server anchor
  verifying under a cap sized for an offline device).

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), canonicalization freeze for real
mail, algorithm agility for long-term archives, most-work
following and retarget validation, Signet block-signing check,
live Signet issuance (environment-blocked: no synced node, no
test coins), short skews under the width cap, cap constants for
non-Bitcoin block intervals, SMTP integration, independent
review.

## Resumo em português

Uma semana dimensionada para um aparelho, entregue a um servidor.
O `D_max` de referência da rodada 31 (7 dias) foi dimensionado
para o assinante honesto mais lento — um recibo de cliente
esperando o aparelho voltar — mas valia para todo recibo: um
recibo de servidor, assinado por infraestrutura sempre ligada que
entra no próximo lote e ancora em horas, herdava a semana
inteira. Reproduzido nesta rodada: um recibo de servidor
ancorado cerca de 3 dias após o recebimento alegado (atraso
medido de 258600 s) verificava por padrão — justamente o
operador, a parte cuja fabricação o desenho existe para
constranger, mantinha uma semana de espaço de retrodatação.
Agora um recibo de servidor também fica sob um sub-teto
publicado mais apertado
(`max_server_receipt_anchor_delay_seconds`, referência 24 horas:
lote de no máximo 60 minutos, confirmações e mediana somam
cerca de uma hora cada, carimbos no futuro máximo inflam até
7200 s — o atraso honesto de servidor se mede em horas, e 24
horas absorvem um dia de congestionamento). O teto genérico
continua sendo o teto geral e o efetivo é o menor dos dois,
relatado em `receipt_anchor_delay_cap_seconds`: ampliar só o
teto genérico nunca amplia um recibo de servidor. Limite
honesto: dentro das 24 horas o tempo continua sendo afirmação do
assinante — o sub-teto limita o espaço e o veredito declara
quanto dele foi usado. Testes 134 → **135/135**, demo limpo.
