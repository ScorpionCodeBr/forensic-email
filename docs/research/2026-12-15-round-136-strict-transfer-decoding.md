# Research Round 136 — 2026-12-15 — Strict Transfer Decoding

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path's claim that one
presented message hashes one way). The v1.0 denominator stays
complete at 100%; the live Signet anchor remains an opportunistic
post-v1.0 item and nothing waits on the operator.

## Three defects, one family: lenient decoding

Probing the FE3 canonicalizer against its own freeze text
("malformed encoded-words reject", "transfer decoding is strict",
"ambiguity never gets a best-effort guess") reproduced three
places where the code guessed instead:

1. **Q encoded-words.** `=?utf-8?Q?a=ZZb?=` canonicalized with
   subject `a=ZZb`: the quoted-printable decoder passes an
   invalid escape through as literal text. A stricter decoder
   rejects the same subject, so one presented message hashed two
   ways depending on the extractor.
2. **Quoted-printable bodies.** `a=ZZb` likewise passed through
   literally, and a trailing bare `=` was silently dropped
   (`abc=` became `abc`) — bytes lost without a trace.
3. **Non-identity CTE on multipart/message entities.** A
   `Content-Transfer-Encoding: base64` label on a
   `multipart/mixed` entity was silently ignored and the raw
   body split as-is, while another extractor would decode the
   entity first and find different leaves. RFC 2045 section 6.4
   allows only 7bit/8bit/binary there.

All three now reject. Valid escapes, soft line breaks and
identity labels decode exactly as before; the FE3 golden vector
is unchanged and no previously accepted message hashes
differently — the acceptance set shrank to what the freeze
already said, so no new tag (same pattern as round 135).

## Honest limit recorded, not silently fixed

The same probe confirmed what FE3 does not bind: multipart
preamble/epilogue text and part metadata (`Content-Disposition`
filename, `Content-ID`, `Content-Description`) sit outside the
hash, so a presenter can rename an attachment or alter preamble
text under a verified message. Binding them changes hash inputs,
so it belongs to a future freeze under a new tag; ARCHITECTURE.md
section 2.5 now states the limit explicitly instead of leaving it
to be discovered.

## Verification

- 1 new test (`test_mail_canonical.py`): malformed QP/Q escapes
  and non-identity multipart/message CTE reject; valid forms
  still decode.
- Full suite **273/273** (was 272), demo clean, golden vector
  unchanged.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating anything),
HTML-only mail form, independent security review — plus the
FE4-candidate above (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- RFC 2045 section 6.4 (identity transfer encodings for
  multipart/message entities), section 6.7 (quoted-printable
  escapes and soft breaks); RFC 2047 (Q encoding);
  rounds 133–135 logs and modules, this repo.
