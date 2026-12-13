# Research Round 28 — 2026-12-13 — A Bare-Digest Signature Is Not Authorship

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 25–27 made the author signature and
the delivery receipt real Ed25519 and signed the receipt's signer
role. This round closes the matching gap on the author side: what
the author signature actually signs.

## The trap: a genuine signature, transplanted

The author signature signed the **bare digest** `H` — 32 bytes,
nothing else. Reproduced this round: `ed25519_sign(author_seed, H)`
produced in any other context verifies through
`author_verify_ed25519` as a forensic author signature. The other
context need not be exotic: the same key signing a document hash,
answering a hash challenge, or serving another protocol that signs
32-byte values. Whoever obtains such a signature — a server
operator who can get the author's key to sign a presented hash is
the thesis's own adversary — holds authorship over a message the
author may never have seen, with **no forgery at all**: the
signature is genuine; only its meaning was never pinned down. That
is the same family as rounds 26–27 (an artifact that does not say
what it attests will be read as attesting the most), one layer
earlier: the receipt signed a canonical, domain-separated payload
since round 26, while the author signature — the artifact Pillar A
rests on — signed raw bytes.

## What changed

- The author signature now signs a canonical domain-separated
  payload, `FE-AUTHOR-1 || 0x00 || public_key || H`, naming this
  protocol, the author role, a version, and the intended public
  key alongside the digest. Naming the intended key makes the
  payload self-describing for a future algorithm-agility field and
  keeps the layout fixed-width.
- **No downgrade.** A bare-digest signature rejects; there is no
  legacy author-signature form to fall back to (the pre-round-25
  HMAC stand-in remains labelled legacy for old measurements and
  was never a production signature).
- Fixed-width discipline: a non-32-byte digest never constructs
  (`ValueError`), and malformed verify inputs (wrong lengths,
  non-bytes) reject with `False`, never raise — the round-21/26
  verifier discipline, now on the author path too.
- The signature-bound leaf `SHA-256(H || sig)` is unchanged in
  form; its bytes change because the signature bytes do, so the
  round-3 anchoring argument (a later-obtained key cannot
  backdate a signature into an anchored batch) is untouched.
- Demo: a foreign raw-hash signature under the real author key
  prints its rejection next to the round-25/26/27 lines. One
  round-25 test signed through the author path and verified raw;
  it now signs raw for the strictness checks and asserts the
  author signature deliberately does **not** verify over bare `H`.

## Honest limits

Domain separation stops transplanting a signature *into* this
protocol; it does not stop an author tricked into signing *this*
payload — what the signing interface shows the human, and key
custody, remain deployment problems, as do public-key identity
binding and revocation (the payload names a key, not a person).
Key reuse across protocols is still bad practice; this round
makes one direction of it harmless here, not wise. The pure-Python
signer is not constant-time (round 25). And the legacy answer
stands untouched: for mail issued outside the protocol, nothing in
the artifacts shows the operator did not fabricate it.

## What changed, by file

- `proof-of-concept/merkle_demo.py`: §2 domain-separated author
  payload, constructor/verifier validation; demo rejection line.
- Tests: 1 new (genuine verifies; bare-digest transplant and
  neighbouring-domain signature reject; wrong key and malformed
  shapes reject; non-32-byte digest never constructs) plus the
  round-25 strictness test corrected to sign raw. 129 → **130
  tests, all passing**; demo clean.
- `WHITEPAPER.md` / `WHITEPAPER.pt-BR.md`: Pillar A now requires
  the domain-separated signed payload. `HASH_TIME_BINDING.md` /
  `HASH_TIME_BINDING.pt-BR.md`: round-28 passage and test count.
  `proof-of-concept/README.md`: round-28 passage and test count.

## Sources

- RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*
  (the round-25 implementation, reused unchanged).
- The round-26 receipt payload design in this repo, applied to
  the author side: canonical binary encoding, domain separation,
  fixed-width fields, no downgrade path.

## What remains open

Public-key identity binding and revocation (author, recipient
server, recipient client), algorithm agility for long-term
archives, most-work following and retarget validation, Signet
block-signing check, live Signet issuance (environment-blocked:
no synced node, no test coins), short skews under the width cap,
cap constants for non-Bitcoin block intervals, SMTP integration,
independent review.

## Resumo em português

A assinatura do autor assinava o **resumo cru** `H` — 32 bytes,
nada mais. Reproduzido nesta rodada: uma assinatura genuína
produzida em qualquer outro contexto sobre os mesmos 32 bytes (a
mesma chave assinando um hash de documento, respondendo a um
desafio de hash, servindo a outro protocolo) verificava como
assinatura forense de autor — autoria atestada por um ato que
nunca significou autoria, sem falsificação alguma. O recibo já
assinava uma carga canônica com separação de domínio desde a
rodada 26; a assinatura do autor, sobre a qual repousa o Pilar A,
assinava bytes crus. Agora ela assina `FE-AUTHOR-1 || 0x00 ||
chave_pública || H`, nomeando protocolo, papel, versão e chave
pretendida; assinatura de resumo cru rejeita como rebaixamento,
sem forma legada; resumo que não tenha 32 bytes nunca constrói e
entradas malformadas rejeitam com `False`, sem levantar exceção.
Limite honesto: a separação de domínio impede transplantar uma
assinatura *para dentro* deste protocolo, mas não impede um autor
enganado a assinar *esta* carga — interface de assinatura,
custódia, vínculo de identidade e revogação seguem problemas de
implantação. Testes 129 → **130/130**, demo limpo.
