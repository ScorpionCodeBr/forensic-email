# Research Round 135 — 2026-12-15 — Mixed Line Endings

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): exposed by the round-134 acceptance path's own
transport-redressing claim). The v1.0 denominator stays complete at
100%; the live Signet anchor remains an opportunistic post-v1.0
item — the lab wallet was re-checked this round and still holds
0 sats, unchanged, so nothing was issued and no notice repeats.

## Two defects, one family

1. **First blank line.** `_split_head_body` searched separator
   spellings in a fixed order (`\r\n\r\n` before `\n\n`), not by
   position. LF-headed mail whose body contained a CRLF blank line
   split inside the body and rejected as a malformed header block —
   legitimate mixed-ending mail refused, and the split disagreed
   with every RFC 5322 parser, which ends headers at the first
   blank line. Reproduced before the fix. Now the earliest
   separator wins, longest spelling breaking a tie; header-shaped
   body lines stay body and cannot inject a covered header.
2. **Multipart byte preservation.** `_leaves` normalized CRLF to LF
   before splitting parts, rewriting binary attachment bytes: an
   attachment `a\r\nb` and one `a\nb` canonicalized identically,
   although the freeze binds attachments over transfer-decoded raw
   bytes — a presenter could swap those bytes under a verified
   hash. Reproduced before the fix. Splitting now scans line spans
   in the original bytes; only the one line ending before a
   delimiter belongs to the delimiter (RFC 2046), everything else
   is preserved exactly.

The FE3 golden vector is unchanged (the pinned message is
single-ending, non-multipart); no new tag, because both fixes make
the code match the freeze as already written in ARCHITECTURE.md
section 2.5, which now states both rules explicitly.

## Verification

- 2 new tests (`test_mail_canonical.py`): mixed-ending equivalence
  and no covered-header injection from the body; binary attachment
  CRLF vs LF preserved and hashing differently.
- Full suite **272/272** (was 270), acceptance lab verdict ok
  inside [F, A], demo clean.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating anything),
HTML-only mail form, independent security review. The core claim
is unchanged: legacy mail issued outside the protocol carries
nothing in its artifacts showing the server operator did not
fabricate it.

## Sources

- RFC 5322 (header/body separation at the first blank line);
  RFC 2046 (the CRLF preceding a boundary delimiter is part of the
  delimiter); rounds 133–134 logs and modules, this repo.
