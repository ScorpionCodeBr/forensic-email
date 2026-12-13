# Research Round 33 — 2026-12-13 — One Forged Field That Meant Three

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 25–32 hardened who signed what and
when it was anchored; this round audits what the signed hash
actually commits to, the canonicalization underneath every §8
claim.

## The trap: a header name that contains whole headers

`covered_headers` lowercased each name and joined
`name:value` lines with `\n`, without validating the name.
Reproduced this round against the round-32 code: the single
forged field

```
{"From:a@example.org\nsubject:approved\nto": "b@example.org"}
```

canonicalized byte-identically to the three real fields
`From`/`Subject`/`To`, and `message_hash` returned the same `H`
for both sets. So an author signature (and leaf, and anchor)
over the forged set verified, through the round-29 bundle
verifier, as covering From/Subject/To headers the author never
covered as such. In real mail a field name cannot contain `:`
or a newline — but the bundle is a data structure a presenter
controls, and the verifier accepted the name, hashed it, and
let the presenter choose afterwards which header set the hash
"meant". That is the round-18/21 trap one layer down: a field
the verifier could check (is this a field name at all?) was
read at face value, and the encoding was not injective, so one
artifact meant two claims.

Two smaller non-injectivities rode along: sorting was
case-sensitive, so `{"B": "1", "a": "2"}` and
`{"b": "1", "A": "2"}` — the same header set — hashed
differently (the same message hashing two ways depending on
the casing a presenter kept); and case-variant duplicates
`{"From": x, "from": y}` emitted two `from:` lines whose
meaning no reader could settle. The FE1 hash input itself
asked a NUL separator byte — which body/header content may
itself contain — to be a field boundary, and left the
attachment count and freshness presence implicit in lengths a
presenter also controls.

## What changed

- `covered_headers` validates: a name must be an RFC 5322
  field name (printable ASCII except `:`); duplicates under
  case-insensitive comparison raise; values must be strings
  free of control characters other than tab (folding
  whitespace still collapses to one space); sorting is by the
  lowercased name; each name/value is length-prefixed in the
  canonical bytes, so no value can forge a following field
  even if a future caller relaxes the character rules.
- `message_hash` is FE2: domain tag `FE2`, every field
  length-prefixed, attachment count and freshness presence
  explicit, a non-32-byte freshness hash refused. FE1 hashes
  do not verify under FE2 and there is no legacy form, as
  with the receipt/author upgrades (rounds 26–28): accepting
  both encodings would keep the ambiguous one alive for
  exactly the bundles an attacker presents.
- `canonical_body` treats lone CR as a line ending, so
  `"a\rb"` and `"a\r\nb"` no longer hash two ways.
- `verify_issued_bundle` turns the new `ValueError` into a
  malformed-bundle rejection with the reason — never a crash
  (round 21), never a hash.
- Spec: ARCHITECTURE.md §2.2/§2.4 now state the name rule,
  the case-insensitive sort/dedupe and the FE2 framing;
  HASH_TIME_BINDING.md / .pt-BR.md and the PoC README carry
  the round-33 passage and the new test count. (The EN
  HASH_TIME_BINDING also carried the round-32 passage twice;
  the duplicate is removed.)

## Honest limits

This closes injectivity of the PoC's own encoding, not
canonicalization for real mail: MIME structure, transfer
encodings, encoded-words, internationalized headers, and
which headers are covered remain the deployment freeze
(ARCHITECTURE.md §2, IMPLEMENTATION.md), and two real-world
presentations of the same message can still canonicalize
differently there — a false-rejection risk, not a forgery
one. Whitespace collapsing in values still identifies values
that differ only in folding, by design. And the legacy answer
stands untouched: none of this says anything about mail
issued outside the protocol, where nothing in the artifacts
shows the operator did not fabricate it. What changed is
narrower and load-bearing for §8: inside the protocol, the
hash the author signed and the anchor bound now commits to
exactly one presented header set.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: `covered_headers`
  validation + length-prefixed canonical bytes, FE2
  `message_hash`, lone-CR body normalization, malformed-bundle
  handling in `verify_issued_bundle`.
- Tests: 1 new (forged-name set, case-variant duplicates,
  space/colon/empty names, control character and non-string
  values all raise; the bundle verifier rejects the forged
  set as malformed; same set under different casing/order is
  one hash; attachment/freshness presence changes `H`;
  lone-CR equals CRLF; short freshness hash refused).
  135 → **136 tests, all passing**; demo clean.
- `ARCHITECTURE.md` §2.2/§2.4; `HASH_TIME_BINDING.md` /
  `HASH_TIME_BINDING.pt-BR.md` round-33 passage (EN duplicate
  round-32 passage removed) and test count;
  `proof-of-concept/README.md` passage and count.

## Sources

- This repo's own canonicalization (`covered_headers`,
  `message_hash`, ARCHITECTURE.md §2) and the round-18/21
  rule that checkable bundle fields must be checked;
  reproduced against the round-32 code directly (identical
  `H` for the forged and real header sets). RFC 5322 §2.2
  field-name grammar (`ftext`: printable ASCII except `:`).
  No new external source was needed beyond the field-name
  grammar the spec already implicitly assumed.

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

Um campo forjado que significava três. A canonização FE1
passava os nomes dos cabeçalhos cobertos para minúsculas e os
juntava sem validar: um único campo cujo nome embutia linhas
inteiras `nome:valor` tinha hash idêntico ao dos campos reais
From/Subject/To — reproduzido nesta rodada, uma assinatura do
autor sobre o conjunto forjado verificava como cobrindo
cabeçalhos que ele nunca cobriu como tais. A ordenação ainda
era sensível a maiúsculas (o mesmo conjunto com caixa
diferente tinha hash diferente) e duplicatas por caixa
emitiam duas linhas para um campo. Agora o nome precisa ser
nome de campo RFC 5322, duplicatas insensíveis a caixa e
caracteres de controle nos valores rejeitam como malformados,
a ordenação é insensível a caixa, cada nome/valor leva
comprimento prefixado e a entrada do hash é FE2 — cada campo
com comprimento, contagem de anexos e presença do frescor
explícitas, sem forma legada FE1. Limite honesto: isto fecha
a injetividade da codificação da própria PoC, não a
canonização para e-mail real (MIME, codificações,
encoded-words continuam sendo o congelamento de implantação).
Testes 135 → **136/136**, demo limpo.
