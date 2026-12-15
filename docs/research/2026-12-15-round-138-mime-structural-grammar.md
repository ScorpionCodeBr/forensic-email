# Research Round 138 — 2026-12-15 — MIME Structural Parameter Grammar

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path's claim that one
presented message hashes one way). The v1.0 denominator stays
complete at 100%; the live Signet anchor remains an opportunistic
post-v1.0 item and nothing waits on the operator.

## The defect: structural values read three ways

Probing the FE3 canonicalizer's MIME header handling reproduced a
family of lenient readings in the same class as rounds 135–137 —
this extractor acted on structural values that other extractors
read literally, tokenize differently, or reject:

- **Encoded-words decoded in structural fields.** A
  `Content-Transfer-Encoding: =?utf-8?Q?base64?=` was decoded to
  `base64` and the body base64-decoded; an encoded-word charset
  likewise. RFC 2047 section 5 forbids encoded-words in
  Content-Type parameters and in structured field bodies outside a
  comment or phrase, and RFC 2231 exists precisely because
  encoded-words are not available to parameter values. A conforming
  extractor reads those bytes literally or rejects — two
  extractions of one presented message.
- **RFC 2231 parameters silently ignored.** `charset=us-ascii;
  charset*=utf-8''utf-8` canonicalized under `us-ascii`, and
  `boundary=B; boundary*=utf-8''C` split on `B`, while an
  RFC 2231-aware extractor lets the extended/continuation form
  (`charset*`, `boundary*0`, ...) supply the value. Ignoring a
  parameter another extractor honors is the ambiguity the freeze
  exists to remove.
- **Any ASCII string served as a boundary.** Unquoted
  `boundary=B C`, `boundary=B@C`, `boundary=B (x)` (a comment glued
  to the value), and a 71-character boundary all split parts on
  that literal marker. RFC 2045 parameter values are
  `token / quoted-string`, and RFC 2046 section 5.1.1 defines the
  boundary as 1–70 `bchars` (`DIGIT / ALPHA / ' ( ) + _ , - . / : = ?`
  plus space) not ending in a space. Other extractors tokenize
  `B C` as `B`, strip the comment, truncate, or reject — a
  different part structure for the same bytes. A quoted-pair
  escape inside a quoted value was also kept literally while other
  extractors unescape it to a different value.

## The fix

`mail_canonical.py` now reads structural MIME values as written:

- `Content-Type` / `Content-Transfer-Encoding` values are plain
  ASCII; an encoded-word there rejects.
- Any parameter name containing `*` (RFC 2231 extended or
  continuation form) rejects — undefined by the freeze, never
  silently ignored.
- Parameter values must be a token or a plain quoted-string with
  no quote/backslash escapes inside.
- The boundary must match the RFC 2046 grammar: 1–70 `bchars`,
  not ending in a space. Quoted `"B C"` and `"B=C"` remain valid
  (space and `=` are `bchars`); only the spellings no conforming
  extractor agrees on now reject.

The acceptance set shrank to what the freeze already implied; no
previously accepted well-formed message hashes differently and the
FE3 golden vector is unchanged, so no new tag (same pattern as
rounds 135–137). `ARCHITECTURE.md` section 2.5 records the rule.

## Verification

- 1 new test (`test_mail_canonical.py`): encoded-word transfer
  encoding and charset reject; `charset*`, `boundary*`, and
  `boundary*0` overrides reject; unquoted-space, `@`, comment,
  71-character, trailing-space, and quoted-pair boundaries reject;
  quoted `"B C"`, quoted `"B=C"`, and plain token boundaries still
  canonicalize.
- Full suite **275/275** (was 274), demo clean, golden vector
  unchanged.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- RFC 2046 section 5.1.1 (boundary grammar, 1–70 `bchars`, not
  ending in white space): https://www.mhonarc.org/~ehood/MIME/2046/rfc2046.html
- RFC 2231 (parameter value extensions; encoded-words not
  available to parameter values; `*` extended/continuation
  names): https://mirror.netzwerge.de/ietf/rfc/inline-errata/rfc2231.html
- RFC 2047 section 5 restrictions (encoded-word must not be used
  in a Content-Type/Content-Disposition parameter or structured
  field body outside comment/phrase), as quoted in RFC 6266
  appendix C.1: https://httpwg.org/specs/rfc6266.html
- Rounds 133–137 logs and modules, this repo.
