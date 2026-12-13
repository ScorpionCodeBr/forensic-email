# Research Round 26 — 2026-12-13 — The Delivery Receipt Is Real Now

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 25 made the author signature real
Ed25519 and named the delivery receipt as next in line: it was
still an HMAC stand-in. Looking closer, it was worse than the
author signature had been — there was no receipt verifier at all.
The demo hashed the receipt into the batch and nothing ever
checked it.

## The trap: a symmetric receipt forges the fact it attests

A delivery receipt is precisely the artifact a sender — or a
server operator acting at someone's behest — would fabricate:
proof that a message arrived when it did not. Under HMAC, whoever
holds the key to verify a receipt holds the key to mint one, and
nothing in the artifact distinguishes the two (reproduced this
round: a forged receipt for a never-delivered message verifies
under the shared key). That is the thesis's core attack applied
to Pillar C: the party whose claim the receipt is meant to check
could produce the check itself. As with the author signature,
asymmetric signing is what makes verification a public act.

Three further gaps in the old form, each a transplant or
downgrade waiting to happen:

- **No status.** The whitepaper requires a signed non-delivery
  receipt, but the stand-in could not express one — and a receipt
  with no signed status invites flipping a bounce into a delivery.
- **Bound to `H` alone.** A receipt over the message hash could be
  transplanted onto a different author signature over the same
  `H`, attesting delivery of an authored form the recipient never
  saw. The receipt must name the signature-bound author leaf.
- **No time, and no rule for time.** The old receipt carried no
  timestamp at all. A recipient-clock timestamp is an assertion,
  not a fact: signing it does not make it true. Only anchoring
  the receipt bounds when the signed receipt existed.

## What changed

- Real Ed25519 delivery receipt (version 2) in
  `proof-of-concept/merkle_demo.py`, reusing round 25's strict
  verifier: `recipient_keypair`, `delivery_receipt_ed25519`,
  `verify_delivery_receipt`, `receipt_hash`. The demo's batch now
  issues and verifies real receipts and shows the sender-side
  forgery attempt (signing with the recipient's public key as a
  seed) rejecting.
- **Canonical binary payload**, not JSON: domain-separated
  (`FE-RECEIPT-2`), status as one byte (`delivered` /
  `non-delivered`), fixed-width `H`, author leaf and recipient
  public key, length-prefixed recipient string (no field-boundary
  ambiguity), and `claimed_received_at` as a presence byte plus
  8-byte big-endian Unix time. One encoding, identical for every
  verifier, decades later.
- **The verifier pins the key.** `expected_public_key` is required
  and must come from the verifier's own source; the key inside
  the receipt is only checked against it. A receipt carrying its
  own key proves nothing about whose key it is — an attacker
  minting a keypair and signing a receipt naming the real
  recipient rejects (tested). Optional `expected_digest` /
  `expected_author_leaf` / `expected_recipient` /
  `expected_status` bindings stop transplant onto another
  message, author signature, recipient or status.
- **No downgrade.** Version-1 HMAC receipts reject outright; the
  legacy constructor remains, labelled, for the old measurements.
  Malformed receipts (extra/missing fields, uppercase hex,
  boolean version or claimed time, unknown status) reject with
  `False`, never raise (round-21 discipline).
- **`receipt_hash`** anchors payload plus signature bytes, so the
  anchor proves the *signed* receipt existed by the anchor time —
  the round-3 argument applied to Pillar C. A receipt minted
  later over the same fields is a different leaf and binds to no
  earlier anchor.

## Honest limits

A valid receipt proves the holder of the recipient key signed
that status over that authored form — not that a human read the
message, not that the key belongs to the named recipient
(identity binding and revocation remain deployment problems), and
not that `claimed_received_at` is true. Whether the signing key
is the recipient's server or the recipient's client changes what
"delivery" means, and the format does not yet distinguish them.
The pure-Python signer is not constant-time (round 25). And the
legacy answer stands untouched: for mail issued outside the
protocol, nothing in the artifacts shows the operator did not
fabricate it — a receipt scheme only helps mail that actually
ran the protocol.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: §4 rewritten (Ed25519
  receipt, strict verifier, anchoring leaf, legacy HMAC labelled);
  demo wired to it with the receipt-forgery line; module docstring
  updated.
- Tests: 4 new (delivered + non-delivered verify, status/time/
  recipient tamper rejects; verifier-cannot-forge vs HMAC contrast
  and version-1 downgrade rejects; transplant onto another author
  leaf/message/recipient/status and self-signed-key rejects;
  malformed shapes reject and the anchoring leaf binds the
  signature). 124 → **128 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: §7
  round-26 passage and test count. `WHITEPAPER.md` /
  `WHITEPAPER.pt-BR.md`: Pillar C design bullet now states the
  leaf/status binding, the asserted-time limit, the asymmetry
  requirement and key pinning. `proof-of-concept/README.md`:
  round-26 passage, limitation line rewritten, test count.

## Sources

- RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*
  (the round-25 implementation, reused unchanged).
- RFC 8098 (MDN) and RFC 3464 (DSN), already cited in the
  whitepaper as the receipt formats this design builds on.

## What remains open

Public-key identity binding and revocation (author and recipient),
server-vs-client receipt key distinction, algorithm agility for
long-term archives, most-work following and retarget validation,
Signet block-signing check, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals, SMTP integration, independent review.

## Resumo em português

Até esta rodada o recibo de entrega era um substituto HMAC — e
pior que a assinatura do autor tinha sido: não existia verificador
de recibo algum; a demo incluía o hash do recibo no lote e nada o
conferia. A falha de simetria aqui é mais grave: o recibo de
entrega é exatamente o artefato que um remetente — ou um operador
de servidor agindo a pedido de alguém — fabricaria, a prova de que
uma mensagem chegou quando não chegou, e sob HMAC quem detém a
chave para verificar detém a chave para cunhar (reproduzido nesta
rodada). Agora o recibo é Ed25519 real (versão 2), reutilizando o
verificador estrito da rodada 25, com carga binária canônica com
separação de domínio vinculando o estado (`delivered` /
`non-delivered` — um retorno assinado não pode ser virado em
entrega), o hash `H`, a folha do autor vinculada à assinatura
(sem transplante para outra assinatura sobre o mesmo `H`), o
destinatário e sua chave pública. O verificador fixa a chave a
partir da própria fonte — um recibo que carrega a própria chave
nada prova sobre de quem ela é, e a chave autoassinada de um
atacante nomeando o destinatário real rejeita. Recibos HMAC da
versão 1 rejeitam como rebaixamento. `claimed_received_at` é a
afirmação do relógio do destinatário; só ancorar o `receipt_hash`
(carga mais assinatura) limita quando o recibo assinado existia.
Limites honestos: o recibo prova que o detentor da chave assinou
aquele estado sobre aquela forma autoral — não que um humano leu,
não que a chave pertence ao destinatário nomeado, não que o tempo
afirmado é verdadeiro; e a resposta sobre o e-mail legado segue
intacta. Testes 124 → **128/128**, demo limpo.
