# Research Round 133 — 2026-12-15 — Real-Mail Canonicalization Freeze (FE3)

**Scope note:** MARCO-PRIMEIRO, third and last v1.0 milestone:
freezing real-mail canonicalization. No faucet, account, human
click or physical hardware gates it; the live Signet anchor remains
an honest post-v1.0 / opportunistic item (round 131).

## The gap

ARCHITECTURE.md §2 described the canonical form of a real message —
MIME body after transfer decoding, charset normalized to UTF-8,
critical headers covered — but the PoC only accepted a Python `str`
body and a header `dict` somebody else had extracted. The
extraction is where real mail breaks canonicalization: folding,
RFC 2047 encoded-words, charsets, quoted-printable/base64,
multipart structure, transports adding or dropping trailing
newlines. Two honest extractors could hash the same presented
message two ways; a presenter could shop between extractions.

Reproduced pre-freeze defects in the core itself:

- `canonical_body` contradicted §2.1 ("a single trailing CRLF is
  enforced"): `"a"`, `"a\n"` and `"a\n\n"` hashed three ways,
  although transports add and drop trailing newlines freely.
- `str.rstrip()` / `str.split()` strip Unicode whitespace, so a
  body line or subject containing a non-breaking or em space hashed
  as if that character were absent — content erased by the
  canonical form.

## What was frozen

`proof-of-concept/mail_canonical.py` (stdlib only): raw RFC 5322 /
MIME bytes in, the exact `(body, covered headers, attachments)`
triple `message_hash` consumes out, or `ValueError`. Ambiguity
rejects; nothing is guessed.

- Covered headers: `from, to, cc, date, subject, message-id,
  in-reply-to, references` when present; `from`/`date` required;
  duplicates reject; transport headers (`Received`,
  `Authentication-Results`, …) ignored and hash-neutral.
- RFC 2047 encoded-words decode strictly (B/Q, allowlisted
  charset, adjacent-word whitespace dropped per §6.2); malformed
  encoded-words and raw non-ASCII header bytes reject, so a subject
  cannot hash decoded for one verifier and literal for another.
  Values NFC-normalized.
- MIME recurses in document order. First `text/plain` leaf is the
  body (allowlisted charset, strict decode, NFC); every other
  leaf — including a `text/html` alternative — is an attachment
  over its transfer-decoded raw bytes, in order, so the HTML cannot
  be swapped under a verified plain text. No `text/plain` leaf
  rejects: HTML-only mail has no frozen form in v1 (honest limit,
  ARCHITECTURE.md §9.1 now records the decision) rather than a
  renderer-dependent hash.
- Transfer decoding strict: base64 validates, 7bit is ASCII,
  unknown encodings and charsets outside the allowlist reject. The
  allowlist is part of the freeze.
- FE3: `canonical_body` strips only space/tab, ends with exactly
  one CRLF, empty stays empty; header whitespace collapse likewise
  treats only space/tab as folding whitespace. Domain tag moves
  FE2 → FE3, no legacy form (round-33 precedent), pinned by a
  golden vector (`5d945b20…2633d4` for the test message): any
  change that moves it is a new freeze under a new tag.

Tests (`test_mail_canonical.py`, 6 new): transport dressing
(LF endings, trailing newlines/spaces, added `Received`, folding,
header casing/order) is hash-neutral; encoded-word + ISO-8859-1
quoted-printable form hashes identically to the plain UTF-8 form;
multipart binds HTML and attachments in order (swaps change the
hash); 13 ambiguous forms reject; FE3 whitespace rules; golden
vector. Suite 260 → **266**, demo clean.

## What this proves / what it does not

Proves: one presented real message now hashes exactly one way, and
the three named v1.0 milestones (regtest lab, production verifier,
canonicalization freeze) are complete against the stated v1.0
denominator. Does not prove: that presented bytes are bytes any
server saw, that an HTML-only message can be issued in v1, or
anything about a live public-chain anchor (post-v1.0, round 131).
Legacy mail issued outside the protocol still carries nothing in
its artifacts showing the operator did not fabricate it — the
freeze makes fabrication hash consistently, not truthfully.

## Sources

- ARCHITECTURE.md §2/§9, rounds 33, 131–132 logs, this repo;
  operator orders 2026-12-15 (continue without him; no physical
  hardware; marco-primeiro).
- RFC 5322 (field syntax, folding), RFC 2045–2047 (MIME, transfer
  encodings, encoded-words §6.2), RFC 2046 (multipart boundaries) —
  rules as cited in `mail_canonical.py`.
