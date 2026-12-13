# Research Round 27 — 2026-12-13 — A Server Receipt Is Not a Client Receipt

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 26 made the delivery receipt real
Ed25519 and named the server-vs-client key distinction as open:
"whether the signing key is the recipient's server or the
recipient's client changes what 'delivery' means, and the format
does not yet distinguish them." This round closes that format gap.

## The trap: claim inflation with no forgery at all

The whitepaper's Pillar C has two strengths. A receipt signed by
the recipient's **server** proves the server accepted the message.
A receipt signed by the recipient's **client** — the strongest
mode — proves it reached the recipient's device. The version-2
receipt did not say which key holder had signed (reproduced this
round: the field list has no role, and the receipt verifies
identically under either interpretation). So the weaker artifact
could be presented, years later, as the stronger one — no key
compromised, no signature forged, just an unlabelled artifact and
a favourable reading. That is the same family as the legacy-email
problem the thesis starts from: an artifact that does not pin
down what it attests will be read as attesting the most.

Two design points matter as much as the field itself:

- **No default.** `signer_role` is a required keyword in the
  constructor. A default of `"client"` would manufacture the
  strong claim; a default of `"server"` would silently weaken
  genuine client receipts. Which key holder signed is part of the
  claim, so the issuer must say it.
- **The role is an assertion, not a fact.** Signing `"client"`
  does not make the signer the client — the server key holder
  could assert it at issuance. The signed byte only stops
  *relabelling* a genuine server receipt afterwards. What stops
  the issuance-time lie is the verifier pinning the (public key,
  role) **pair** from its own source (`expected_signer_role`
  alongside the already-required `expected_public_key`), exactly
  as round 26 required pinning the key itself. Deployment must
  therefore use distinct keys per role: one key used for both
  collapses the distinction the field exists to make.

## What changed

- Receipt **version 3** in `proof-of-concept/merkle_demo.py`:
  `signer_role` (`server` / `client`) as a signed byte in the
  canonical payload (`FE-RECEIPT-3` domain), required keyword in
  `delivery_receipt_ed25519`, checked in `verify_delivery_receipt`
  via optional `expected_signer_role`. A verifier that wants the
  strongest mode must pass `"client"`; a genuine server receipt
  does not satisfy it, and a relabelled one breaks the signature.
- **No downgrade.** Role-less version-2 receipts now reject
  alongside version-1 HMAC receipts; unknown roles neither
  construct nor verify; malformed shapes still reject with
  `False`, never raise.
- `receipt_hash` moves to the `FE-RECEIPT-LEAF-3` domain, so the
  anchoring leaf binds the role with the rest of the signed
  payload.
- Demo: batch receipts are issued and verified as server
  receipts, and the relabel-as-client attempt prints its
  rejection next to the round-25/26 forgery lines.

## Honest limits

A valid client receipt proves the holder of the pinned client key
signed that status — not that a human read the message, not that
the key belongs to the named recipient (identity binding and
revocation remain deployment problems, now for two keys per
recipient), and not that the role assertion is true unless the
verifier pinned the (key, role) pair itself. Key custody is now
load-bearing in a new place: if the server can use the client key
(e.g. a hosted client), the distinction is theatre, and the
format cannot detect that. The pure-Python signer is not
constant-time (round 25). And the legacy answer stands untouched:
for mail issued outside the protocol, nothing in the artifacts
shows the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: §4 signer role (version 3,
  payload, constructor, verifier, anchoring leaf, downgrade
  rule); demo wired with the relabel-rejection line.
- Tests: 1 new (server receipt verifies as server only,
  relabelled client claim rejects, untouched server receipt
  fails a client-requiring verifier, genuine client receipt
  verifies as client only, omitted/unknown role never constructs
  or verifies) plus malformed-list additions (version 2, unknown
  role, missing role). 128 → **129 tests, all passing**; demo
  clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: round-27
  passage and test count. `WHITEPAPER.md` / `WHITEPAPER.pt-BR.md`:
  Pillar C bullet now requires the signed role, (key, role)
  pinning and distinct keys per role. `proof-of-concept/README.md`:
  round-27 passage, limitation line, test count.

## Sources

- RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*
  (the round-25 implementation, reused unchanged).
- RFC 8098 (MDN) and RFC 3464 (DSN), already cited in the
  whitepaper: their disposition/status reports likewise do not
  distinguish server acceptance from client receipt in a signed
  form — the gap this round closes for this design.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), algorithm agility for long-term
archives, most-work following and retarget validation, Signet
block-signing check, live Signet issuance (environment-blocked:
no synced node, no test coins), short skews under the width cap,
cap constants for non-Bitcoin block intervals, SMTP integration,
independent review.

## Resumo em português

O Pilar C tem duas forças: recibo assinado pelo **servidor** do
destinatário prova que o servidor aceitou a mensagem; recibo
assinado pelo **cliente** — o modo mais forte — prova que ela
chegou ao aparelho do destinatário. O recibo da versão 2 não dizia
qual detentor de chave havia assinado (reproduzido nesta rodada),
de modo que o artefato mais fraco podia ser apresentado como o
mais forte sem falsificação alguma: inflação da alegação sobre um
artefato sem rótulo. Agora o papel (`signer_role`: `server` /
`client`) é um byte assinado na carga canônica (recibo versão 3),
obrigatório e sem padrão no construtor — um padrão fabricaria a
alegação forte ou enfraqueceria recibos genuínos de cliente. O
papel assinado impede reetiquetar um recibo de servidor como de
cliente após a emissão, e um verificador que exige o modo mais
forte (`expected_signer_role="client"`) rejeita até o recibo de
servidor intacto. Limite honesto: o papel é a afirmação do
assinante — só o verificador fixando o par (chave pública, papel)
a partir da própria fonte impede o detentor da chave do servidor
de afirmar "client" na emissão, e a implantação precisa de chaves
distintas por papel (se o servidor pode usar a chave do cliente, a
distinção é teatro e o formato não detecta). Recibos da versão 2,
sem papel, rejeitam como rebaixamento. Testes 128 → **129/129**,
demo limpo.
