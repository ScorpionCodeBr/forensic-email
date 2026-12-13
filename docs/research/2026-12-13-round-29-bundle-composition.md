# Research Round 29 — 2026-12-13 — Every Check Existed; No Verdict Composed Them

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 25–28 made the author signature and
the delivery receipt real, role-signed and domain-separated. This
round closes the composition gap those rounds left: no function
verified a claimed message end to end.

## The trap: any anchored leaf "verifies as issuance"

`verify_issued_message` — documented until this round as the
"full issuance verification" — takes the leaf as given. It checks
that the leaf sits in the anchored batch and that the claimed
time lies in `[F, A]`, but nothing in it recomputes `H` from the
claimed content or checks the author signature. Reproduced this
round: a batch of purely random leaves — no content, no author,
no signature anywhere — verified as "issuance verified inside
[F, A]", and so did a leaf signed by an attacker's key. The
demo's own §8 flow never verified the author signature either:
it signed, bound the leaf, and read the window. Each pillar was
sound; the bundle verdict was whatever the caller remembered to
check first. That is the composition form of the trap every
recent round closed one layer down: an artifact (here, a verdict)
that does not say what it attests is read as attesting the most —
a server operator presenting any anchored leaf from any batch,
with a freshness record and a claimed time inside the window,
holds a "verified issuance" for a message that may never have
existed, with no forgery at all.

## What changed

- `verify_issued_bundle` composes the verdict fail-closed. It
  recomputes `H` from body, covered headers, attachments, the
  published 32-byte salt and `B_F` (canonical hex only, read from
  the freshness record); verifies the author signature under an
  author public key the verifier pins from its own source — a key
  carried in the bundle would prove nothing about whose key it
  is, the round-26 receipt lesson applied to Pillar A; derives
  the signature-bound leaf itself; and only then reads the
  anchored-leaf/window layer, with anchor inclusion always
  required. The measurement-only `require_anchor_inclusion=False`
  escape hatch (fictional anchors on the frozen real-header
  windows) is deliberately not exposed on the bundle path.
- Delivery is claimed only when a receipt is presented, and then
  it must be pinned whole: recipient public key, expected
  recipient and expected signer role are all required, and the
  receipt is checked against this message's `H` and author leaf.
  Dropping any pin rejects the bundle even when issuance verified
  and the receipt is genuine. Without a receipt the result
  reports `receipt_checked=False` — issuance verified, delivery
  not claimed — never a silent pass.
- Malformed bundle fields (non-string body, non-string header
  values, non-bytes attachments, a salt that is not 32 bytes, a
  non-canonical freshness hash) reject with a reason, never raise
  (round-21 discipline); a malformed pinned key or unknown
  expected status/role is verifier configuration and raises.
- `verify_issued_message` is now documented as what it is — the
  leaf/window layer beneath the bundle verifier, and the
  measurement path — not the full verdict.
- Demo: the honest §8 bundle verifies through the composed path,
  and the same proof and anchor presented with fabricated content
  print their rejection.

## Honest limits

Composition does not bind the pinned keys to people: which author
key belongs to the claimed sender, and which recipient key/role
belongs to the claimed recipient, remain deployment (identity
binding and revocation, still open). Canonicalization is still
the minimal demo form, so "the claimed content" means the content
under that canonicalization, not yet a frozen mail standard. The
receipt, when checked, is verified as a signed statement; whether
its anchoring leaf sits in a batch (bounding when the signed
receipt existed) is not part of this verdict. And the legacy
answer stands untouched: for mail issued outside the protocol,
nothing in the artifacts shows the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `verify_issued_bundle`;
  `verify_issued_message` docstring corrected; demo lines.
- Tests: 2 new (honest bundle verifies with author checked and
  delivery unclaimed; fabricated content, altered headers, wrong
  salt, attacker signature and wrong pinned author key all reject
  under the same honest proof/anchor; malformed fields reject
  without raising, malformed pinned key raises; receipt verifies
  only pinned whole, dropping any pin fails closed, server
  receipt does not satisfy client/recipient/status expectations).
  130 → **132 tests, all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: round-29
  passage and test count. `proof-of-concept/README.md`: round-29
  passage and test count.

## Sources

- The round-26 pinned-key discipline and round-21 malformed-input
  discipline in this repo, applied to composition; no new external
  source was needed this round — the finding is about this
  codebase's own verdict surface, reproduced against it directly.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), receipt anchoring inside the bundle
verdict, canonicalization freeze for real mail, algorithm agility
for long-term archives, most-work following and retarget
validation, Signet block-signing check, live Signet issuance
(environment-blocked: no synced node, no test coins), short skews
under the width cap, cap constants for non-Bitcoin block
intervals, SMTP integration, independent review.

## Resumo em português

Cada checagem existia; nenhum veredito as compunha.
`verify_issued_message` recebe a folha como dada: reproduzido
nesta rodada, um lote de folhas puramente aleatórias — sem
conteúdo, sem autor, sem assinatura — verificava como "emissão
verificada dentro de [F, A]", e o mesmo valia para uma folha
assinada pela chave de um atacante, porque nada recalculava `H` a
partir do conteúdo alegado nem checava a assinatura do autor (o
próprio fluxo §8 da demonstração nunca a verificava). Agora
`verify_issued_bundle` compõe o veredito falhando fechado:
recalcula `H` de corpo, cabeçalhos cobertos, anexos, sal de 32
bytes e `B_F`; verifica a assinatura do autor sob chave fixada
pelo verificador (chave carregada no pacote nada prova sobre de
quem ela é); deriva ele mesmo a folha vinculada à assinatura; e
só então lê a janela, com inclusão da âncora sempre exigida e sem
expor a válvula de medição. Recibo apresentado precisa estar
fixado por inteiro (chave do destinatário, destinatário, papel do
assinante) ou o pacote rejeita; sem recibo, a entrega é relatada
como não checada. Limite honesto: fixar chaves não as vincula a
pessoas — identidade e revogação seguem implantação. Testes
130 → **132/132**, demo limpo.
