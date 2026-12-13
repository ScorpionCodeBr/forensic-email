# Research Round 25 — 2026-12-13 — The Author Signature Is Real Now

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 18–24 hardened everything the
verifier reads from the bundle and the chain. One element of the
bundle was still a stand-in, and it was the one that says *who*.

## The trap: symmetric verification is forgeable verification

Until this round the author signature was HMAC with a device key,
labelled a stand-in for Ed25519. The label was honest; the
consequence deserves stating plainly, because it is the thesis's
core attack one layer down. HMAC is symmetric: the key that
verifies is the key that signs. Any verifier able to check a
bundle — a court expert, the counterparty, the server operator
handed the device key for checking — could equally produce a
"verified" signature over a message the author never saw, and
nothing in the artifact distinguishes the two. The anchored leaf
bound the signature's *time* (round 3), but authorship rested on
whoever held a shared secret. For the legacy question — what
guarantees an old email was not fabricated by the operator at
someone's behest — a symmetric signature answers "nothing" even
inside the protocol. Asymmetric signing is not an implementation
detail of the issuance form; it is what makes verification a
public act instead of a shared-secret act.

## What changed

- Real Ed25519 (RFC 8032) in pure Python in
  `proof-of-concept/merkle_demo.py` (the standard library has
  none): extended coordinates, deterministic nonces,
  `author_keypair` / `author_sign_ed25519` /
  `author_verify_ed25519`. The demo's batch and §8 issuance now
  sign with it, and the demo shows the verifier-forgery attempt
  failing: signing a forged hash with the public key as a seed
  produces a signature under a different key.
- Pinned to RFC 8032 §7.1 test vectors 1 and 2 (key derivation
  and deterministic signature byte-identical), and cross-checked
  this round against an independent implementation: same public
  key from the same seed, byte-identical signature on the same
  message, mutual verification.
- **Strict verification**, deliberately narrower than lax
  library defaults: canonical encodings only (non-canonical
  `y ≥ q` and `x = 0` with sign bit reject), `S < L` (the
  malleable twin `S + L`, which satisfies the lax equation, is
  not a second valid signature over the same leaf), and both
  the public key `A` and the signature's `R` must lie in the
  prime-order subgroup (`[L]P` = identity, `P` ≠ identity),
  rejecting small-order and mixed-component points. These are
  the cases where real verifiers have historically disagreed
  with each other; a forensic bundle that must verify
  identically decades later needs one canonical rule, and the
  cost — a signature some lax signer produced with a
  small-order component in `R` rejects here — is stated, not
  hidden. Malformed shapes reject, never raise (round-21
  discipline).
- The legacy HMAC helpers remain, labelled legacy, so the old
  measurements keep their meaning; a test pins the contrast
  (HMAC verifier forges successfully; Ed25519 verifier cannot).

## Honest limits

The pure-Python signer is **not constant-time** and must not
guard a production secret against a timing adversary; deployment
signs with a hardware key or an audited library, and this code's
job is the binding and the verification rule, not key custody.
The delivery receipt is still an HMAC stand-in — the same
symmetry argument applies to it, and it is next in line. Nothing
here binds the public key to a legal identity, handles
revocation, or proves the author read what the device signed;
and the legacy answer stands untouched: for mail issued outside
the protocol, nothing in the artifacts shows the operator did
not fabricate it. Ed25519 also inherits the long-term-archive
question (round-6 agenda): a signature that must verify in
decades needs algorithm agility and re-anchoring before the
algorithm weakens, which the bundle format does not yet carry.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: Ed25519 implementation and
  author API; demo wired to it with the verifier-forgery line;
  module docstring updated.
- Tests: 4 new (RFC 8032 vectors; verifier-cannot-forge vs HMAC
  contrast; strict verification — malleable twin, identity and
  small-order keys/`R`, non-canonical encodings, malformed
  shapes; signature-bound leaf end to end). 120 → **124 tests,
  all passing**; demo clean.
- `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md`: §7
  round-25 sentence and test count. `proof-of-concept/README.md`:
  round-25 sentence, limitation line rewritten, test count.

## Sources

- RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*,
  §5.1 (Ed25519) and §7.1 (test vectors 1–2 used here).
- Independent-implementation cross-check run locally this round
  (key derivation and deterministic signature byte-identical).

## What remains open

Delivery receipt as a real signature (same symmetry flaw),
public-key identity binding and revocation, algorithm agility
for long-term archives, most-work following and retarget
validation, Signet block-signing check, live Signet issuance
(environment-blocked: no synced node, no test coins), short
skews under the width cap, cap constants for non-Bitcoin block
intervals.

## Resumo em português

Até esta rodada a assinatura do autor era HMAC com uma chave do
dispositivo, rotulada como substituta do Ed25519. O rótulo era
honesto; a consequência merece ser dita sem rodeio, porque é o
ataque central da tese um nível abaixo: HMAC é simétrico — a
chave que verifica é a chave que assina. Qualquer verificador
capaz de conferir um pacote poderia igualmente produzir uma
assinatura "verificada" sobre uma mensagem que o autor nunca
viu, e nada no artefato distingue as duas. A folha ancorada
vinculava o *tempo* da assinatura (rodada 3), mas a autoria
repousava em quem detinha um segredo compartilhado. Agora a
assinatura é Ed25519 real (RFC 8032, Python puro na prova de
conceito), fixada nos vetores de teste 1 e 2 da RFC e conferida
byte a byte contra uma implementação independente. A verificação
é estrita de propósito: só codificações canônicas, `S < L` (o
gêmeo maleável `S + L` não é uma segunda assinatura válida) e
chave pública e `R` no subgrupo de ordem prima — os casos em que
verificadores reais já discordaram entre si; um pacote forense
que precisa verificar identicamente décadas depois exige uma
regra canônica única, e o custo é declarado. Limites honestos: o
assinante em Python puro não é de tempo constante (implantação
usa chave de hardware), o recibo de entrega continua um
substituto HMAC com a mesma falha de simetria, nada aqui vincula
a chave pública a uma identidade jurídica nem trata revogação, e
a resposta sobre o e-mail legado segue intacta — para correio
emitido fora do protocolo, nada nos artefatos mostra que o
operador não o fabricou. Testes 120 → **124/124**, demo limpo.
