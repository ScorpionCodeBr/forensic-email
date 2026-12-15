# Research Round 141 — 2026-12-15 — Present-but-Empty Covered Headers

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path). This closes the
candidate recorded in round 140. The v1.0 denominator stays
complete at 100%; the live Signet anchor remains an opportunistic
post-v1.0 item and nothing waits on the operator.

## The defect: "required" satisfied by nothing

Probing the FE3 canonicalizer reproduced it: `From:` / `Date:`
with an empty, whitespace-only, or folding-only value
canonicalized fine, binding `''` as the author/date claim under
the hash — the two fields the freeze requires precisely so the
hash binds who and when. Empty `To:`/`Cc:`/`Message-ID:`/
`In-Reply-To:`/`References:` likewise bound `''`. RFC 5322
section 3.6 syntax admits empty for none of these (mailbox-list,
date-time, address-list, msg-id all require content); only
`Subject:` (`*text`) is legitimately empty. A conforming reader
shows such a field as invalid/absent, so the exhibit a human
reads carries no author/date while the verified hash silently
binds the empty string — the requirement existed on paper and
bound nothing.

Also probed, no change this round: a comment-only `From:
(nobody)` binds its literal non-empty text (one reading; the
freeze does not parse address grammar generally, recorded as a
candidate), and control bytes in a 7bit body pass into the body
text (bound as-is, one reading, as noted in round 140).

## The fix

`mail_canonical.py`: after decoding, every covered header except
`subject` rejects an empty or whitespace-only value. Checking
after decoding means an encoded-word decoding to whitespace
alone (`From: =?UTF-8?Q?_?=`) rejects the same way. Empty
`Subject:` still binds `''`. No well-formed message changes
hash; the FE3 golden vector is untouched. `ARCHITECTURE.md`
section 2.5 records the rule (that file has no PT-BR twin).

## Verification

- Reproduced before the fix: empty/whitespace/folding-only
  `From:`, empty `Date:`/`To:`/`Message-ID:` all canonicalized
  with `''` bound. After: all reject; empty `Subject:` still
  accepted.
- 1 new test (`test_mail_canonical.py`):
  `test_present_but_empty_covered_header_rejects`.
- Full suite 278/278 (1 new), demo clean.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
the FE4 candidate (binding preamble/epilogue and part
metadata), and now the comment-only covered-field candidate
above. The core claim is unchanged: legacy mail issued outside
the protocol carries nothing in its artifacts showing the
server operator did not fabricate it.

## Sources

- RFC 5322 section 3.6 (orig-date/from/to/cc/subject/message-id
  syntax; subject is `*text`): https://www.rfc-editor.org/rfc/rfc5322
- Rounds 133–140 logs and modules, this repo.
