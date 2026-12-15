# Research Round 143 — 2026-12-15 — Comment-Only Covered Headers

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path; candidate recorded
in rounds 141–142). The v1.0 denominator stays complete at 100%;
the live Signet anchor remains an opportunistic post-v1.0 item
and nothing waits on the operator.

## The defect: non-empty string, empty claim

Round 141 made present-but-empty covered headers reject, but the
check was string emptiness. Probing reproduced the disguise:
`From: (nobody)`, `Date: (today)`, `To: (bob)` and
`Message-ID: (abc)` all canonicalized fine, binding those strings
under the hash. A comment is CFWS (RFC 5322 section 3.2.2) —
folding whitespace's sibling, not content: no conforming reader
finds a mailbox, a date or a msg-id in a comment-only value, so
the "required" author/date claim was exactly as empty as the
round-141 `From:` case, only spelled with parentheses. Nested
comments, several comments in a row, an encoded-word decoding to
`(nobody)`, and an unterminated comment with nothing outside it
all passed the same way.

## The fix

`mail_canonical.py`: the round-141 emptiness check now runs on
the value with comments removed (`_outside_comments`, nested-
comment and quoted-pair aware; parentheses inside a
quoted-string are content, not a comment), still after RFC 2047
decoding and still exempting `subject`, whose `*text` makes
`Subject: (hello)` literal text. A comment beside a real value
binds exactly as before — `Date: ... -0300 (UTC)` and
`From: "Alice (CEO)" <alice@example.org>` are unchanged — so no
well-formed message changes hash and the FE3 golden vector is
untouched. `ARCHITECTURE.md` section 2.5 records the rule (that
file has no PT-BR twin).

## Verification

- Reproduced before the fix: comment-only `from`, `date`, `to`
  and `message-id` all canonicalized with the comment bound.
  After: all reject, including nested/multiple comments, the
  encoded-word and unterminated forms, and `cc` / `in-reply-to` /
  `references`; comment-beside-value, quoted parentheses and
  `Subject: (hello)` still bind.
- 1 new test (`test_mail_canonical.py`):
  `test_comment_only_covered_header_rejects`.
- Full suite 280/280 (1 new), demo clean (exit 0).

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
the FE4 candidate (binding preamble/epilogue and part
metadata), and the bidi/format-control candidate (round 142).
Also probed, no change this round: a phrase-only covered value
with no address at all (`From: Alice`, `From: "Alice"`,
`From: ""`) still binds — the same empty-claim shape one layer
up, but the fix needs per-field syntax care (group syntax such
as `undisclosed-recipients:;` is legitimate in `To:`), so it is
recorded as a candidate rather than folded into this round.
The core claim is unchanged: legacy mail issued outside the
protocol carries nothing in its artifacts showing the server
operator did not fabricate it.

## Sources

- RFC 5322 section 3.2.2 (comments as CFWS) and section 3.6
  (field definitions): https://www.rfc-editor.org/rfc/rfc5322
- Rounds 133–142 logs and modules, this repo.
