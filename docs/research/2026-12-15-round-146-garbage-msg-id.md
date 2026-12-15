# Research Round 146 — 2026-12-15 — Garbage Msg-Id Headers

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path; candidate recorded
in round 145). The v1.0 denominator stays complete at 100%; the
live Signet anchor remains an opportunistic post-v1.0 item and
nothing waits on the operator.

## The defect: an identifier claim that is not an identifier

Rounds 141-145 closed the empty structured claim field by field:
present-but-empty, comment-only, phrase-only address, garbage
date. Probing the remaining structured fields reproduced it in
the msg-id family: `Message-ID: abc`, `Message-ID: <abc>`,
`Message-ID: <>`, `Message-ID: <a@b> extra`,
`Message-ID: <a@b> <c@d>`, `In-Reply-To: abc`,
`References: abc <a@b>` and `References: <a@b>, <c@d>` all
canonicalized fine. These fields are the identity/threading
claim of the covered set — the value a verifier deduplicates
and threads on. Binding a string that is not a msg-id lets a
presenter claim the message carries that identity while every
conforming reader extracts a different id (or none) from it:
two readings under one hash, which is what the freeze exists
to refuse.

## The fix

`mail_canonical.py`: outside comments (CFWS),
`message-id` must be exactly one RFC 5322 section 3.6.4
msg-id (`<id-left@id-right>`) and `in-reply-to` / `references`
one or more, with nothing else in the field. id-left is
dot-joined atom/quoted-string words (dot-atom-text, plus
obs-id-left via local-part) and id-right dot-atom-text or a
domain-literal (no-fold-literal / obs-id-right), so obsolete
forms the RFC still defines deterministically bind as written
— `<"a b"@example.org>`, `<a."b c"@example.org>`,
`<a@[127.0.0.1]>` — and legacy mail is not made unhashable by
the check that exists to judge it. A bare word, empty
brackets, a missing `@` or either side of it, empty dot
segments (`a..b`, `.a`, `example..org`), whitespace inside the
brackets outside a quoted-string/domain-literal, a comma
separator, or trailing text reject. A comment beside the
value binds as before. The bound string is unchanged, so no
well-formed message changes hash and the FE3 golden vector is
untouched. `ARCHITECTURE.md` section 2.5 records the rule
(that file has no PT-BR twin).

## Verification

- Reproduced before the fix: every garbage form above
  canonicalized. After: all reject, including `<a@>`, `<@b>`,
  `<a b@c>` and `<a@[]>`; well-formed msg-ids bind
  byte-identically, including the obsolete quoted-word and
  domain-literal forms, several ids in References/In-Reply-To,
  and a comment beside the value.
- 1 new test (`test_mail_canonical.py`):
  `test_garbage_msg_id_header_rejects`.
- Full suite 283/283 (1 new), demo clean (exit 0).

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
the FE4 candidate (binding preamble/epilogue and part
metadata), and the bidi/format-control candidate (round 142).
With this round every structured covered field (address, date,
msg-id) now validates its claim's shape; the remaining covered
field, `subject`, is `*text` and legitimately free-form. The
core claim is unchanged: legacy mail issued outside the
protocol carries nothing in its artifacts showing the server
operator did not fabricate it.

## Sources

- RFC 5322 section 3.6.4 (identification fields) and the
  section 4 obsolete syntax (obs-id-left / obs-id-right):
  https://www.rfc-editor.org/rfc/rfc5322
- Rounds 133-145 logs and modules, this repo.
