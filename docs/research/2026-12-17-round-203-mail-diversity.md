# Round 203 — 2026-12-17: ordinary mail, counted

This is the gap round 206 recorded honestly. Four fronts integrated
into v1.4.0 and the fifth, real-world mail diversity, stopped on an
execution-risk check before measuring anything, so 203 stayed an
empty number and every document said diversity was unmeasured. The
author then confirmed executing and testing in this work tree, and
this round closes the gap under its own number rather than a new
one: the corpus, the count, the corrections the count justified,
the refusals it did not, and the performance measurement round 201
left as a limit. Measured on `7009f37` (v1.4.0) exactly; the tree
was rebased onto it before anything was generated.

## The instrument, and what it cannot say

`proof-of-concept/mail_corpus.py` generates 2,326 messages in 36
named classes from a fixed seed, byte-identical on every run, with
only the standard library. No personal mail and no downloaded
corpus: a public test corpus would need a clear licence and a
privacy story for every message in it, so every message is
synthetic — fictional people on example domains, no company named
— in the shapes ordinary producers emit: webmail, desktop and
mobile clients, bulk and transactional senders, mailing lists,
calendar systems, legacy software in the charsets Brazilian mail
uses (UTF-8, ISO-8859-1, Windows-1252), plus the known producer
quirks and one class of RFC shapes.

Stated before the numbers: a synthetic corpus measures the shapes
it was told about, at the rates it was told. The per-class table is
the result; the aggregate is only its sum, and no claim of the form
"x% of real mail" is made anywhere. A class at 0% is a real finding
about that shape. A licensed, representative sample would say more
and this project does not have one.

## The count

Before this round's corrections, on the same generated corpus:
FE3 accepted 1,623 of 2,326 and FE4 1,533. After: **FE3 1,836, FE4
1,746** — 213 messages in each format, every one of them accounted
for below, none of them bought by loosening an ambiguity. The
ordinary centre was already whole: plain text in the three
Brazilian charsets, text+HTML alternatives, inline images,
calendar invites, forwarded messages, quoted threads, lists,
notifications with full transport headers, payment slips with
heavy HTML, many folded recipients, nested multiparts, 1–12 MiB
attachments, emoji, undisclosed recipients and the RFC shapes were
all accepted entire before anything changed. What failed was
concentrated, and each failure had one reason.

| class | total | FE3 | FE4 | FE4 rejections by reason |
|---|---:|---:|---:|---|
| plain utf-8 quoted-printable | 100 | 100 | 100 | — |
| plain iso-8859-1 | 80 | 80 | 80 | — |
| plain windows-1252 | 80 | 80 | 80 | — |
| charset aliases | 60 | 60 | 60 | — |
| plain us-ascii | 40 | 40 | 40 | — |
| legacy, no MIME headers | 40 | 40 | 40 | — |
| unwrapped 8-bit long lines | 60 | 0 | 0 | 60 × message line exceeds 998 octets (RFC 5322 section 2.1.1) |
| alternative text+HTML | 120 | 120 | 120 | — |
| HTML-only | 100 | 0 | 0 | 100 × no text/plain leaf: HTML-only mail has no frozen canonical form in v1 |
| attachment, ASCII name | 100 | 100 | 100 | — |
| attachment, RFC 2231 name+filename | 100 | 100 | 100 | — |
| attachment, RFC 2231 disposition only | 60 | 60 | 60 | — |
| attachment, encoded-word name | 60 | 0 | 0 | 60 × encoded-word in a structural MIME header value |
| attachment, raw UTF-8 name | 60 | 30 | 0 | 30 × Content-Disposition carries raw non-ASCII bytes; RFC 2231 (filename*=UTF-8'...'...) is the FE4 form; 30 × structural MIME header value carries raw non-ASCII bytes |
| attachment, plain+extended fallback | 60 | 60 | 0 | 60 × Content-Disposition parameter '...' is given in more than one form (extended, plain); readers split over which one is exhibited |
| attachment, punctuation in name | 60 | 60 | 60 | — |
| inline images, related | 80 | 80 | 80 | — |
| calendar invite | 60 | 60 | 60 | — |
| forwarded message/rfc822 | 60 | 60 | 60 | — |
| reply, quoted thread | 80 | 80 | 80 | — |
| mailing list | 60 | 60 | 60 | — |
| notification, transport headers | 80 | 80 | 80 | — |
| payment slip, heavy HTML | 80 | 80 | 80 | — |
| many recipients, folded | 60 | 60 | 60 | — |
| encoded-word headers | 80 | 40 | 40 | 40 × encoded-word outside the RFC 2047 section 2 grammar (75 characters, non-empty encoded-text) |
| dates and time zones | 64 | 64 | 64 | — |
| format=flowed | 60 | 0 | 0 | 60 × text/plain format parameter '...' is not in the frozen set (format=flowed has no frozen form) |
| large attachment 1-12 MiB | 12 | 12 | 12 | — |
| nested multiparts | 40 | 40 | 40 | — |
| delivery report | 40 | 0 | 0 | 40 × multipart/report entity is an administrative report: its report-type parameter and part roles are unbound, so the same bytes re-label as a different report under an unchanged hash |
| security multipart | 40 | 0 | 0 | 40 × multipart/signed entity is a security multipart: its protocol/micalg parameters and control-part role are unbound, so the same bytes re-label under a different security protocol or digest under an unchanged hash |
| windows-1252 bytes, iso label | 60 | 0 | 0 | 60 × body text carries a display-rewriting control character |
| UTF-8 byte-order mark | 40 | 40 | 40 | — |
| undisclosed / empty subject | 42 | 42 | 42 | — |
| base64 body, emoji | 60 | 60 | 60 | — |
| RFC shapes | 48 | 48 | 48 | — |
| **total** | **2326** | **1836** | **1746** | |

## What was corrected, and why it opens nothing

The freeze's own rule, read from the hardening rounds before
touching anything: rounds 133–193 narrowed acceptance only where
the exhibit was ambiguous, always with "no message that bound with
an unambiguous reading changes its hash". This round widens only
where the reading is unambiguous, under the same sentence: no
previously accepted message changes its triple or its digest
(proved below), so nothing already signed changes meaning, and a
correction that could not meet that test was refused, not shipped.

1. **RFC 2231 `name` in Content-Type** (0 of 100 → 100 of 100).
   The ordinary accented attachment — `name*=UTF-8''relat%C3%B3rio.pdf`
   beside `filename*=UTF-8''...` — was the largest compatibility
   cost FE4.md recorded. `name` decides no extraction and FE3 never
   bound it in any spelling, so FE3 admits its RFC 2231 forms
   without changing any triple, while FE4 decodes it with the
   disposition's own decoder, checks it as an exhibited file name,
   binds it, and still rejects disagreement with `filename`, a
   plain fallback beside the extended value, continuation gaps,
   and the Trojan Source, path and control attacks in the new
   spelling. Every parameter that decides how bytes are read —
   `charset*=`, `boundary*0=`, `format*=`, any other — keeps the
   round-138 rejection.
2. **A quoted semicolon is content** (45 → 60 of 60). The
   Content-Type split was naive, so `name="ata; versao final.pdf"`
   rejected although the same name in a disposition bound.
   Quote-aware splitting changes no accepted message and an
   unbalanced quote still rejects.
3. **Charset aliases** (10 → 60 of 60): `iso8859-1/-2/-15`,
   `latin-1`, `cp1250/1251/1252`. Each names exactly one
   allowlisted charset; no disputed label (`ansi`, `default`,
   `unknown-8bit`, `utf-7`) came with them, and the allowlist is
   unchanged.
4. **A bare `UTC` zone** (56 → 64 of 64). Not in RFC 5322's
   obs-zone list, emitted by ordinary producers, exactly one
   offset — the one `UT` and `GMT` already bind. Local
   abbreviations (`BRT`, `CET`, `IST`) still reject: different
   readers, different offsets, daylight saving.
5. **One leading byte-order mark** (0 → 40 of 40). U+FEFF at the
   start of a stream is the signature of its encoding and readers
   strip it. Exactly one is stripped; a second, or one inside the
   body, still rejects as invisible format, so the mark cannot
   become a hidden alphabet.

## What was refused, with the reason

Security wins the acceptance rate; none of these was loosened to
make the number prettier.

- **HTML-only, 0 of 100 — the council decision.** It is ordinary
  mail and the refusal is deliberate. The body slot of both digests
  is decoded text, and HTML has no canonical text: rendering
  differs by reader, remote content is not in the presented bytes
  and mutates at a fixed address, scripts are stripped by some
  readers and run by others, and CSS hides text (`display:none`)
  so what a reader sees is not what was signed — the exact
  exhibit-is-not-the-bound-string defect rounds 142–193 closed
  everywhere else. Putting raw HTML in the text slot would change
  what that slot means, so it cannot be done inside FE3 or FE4 at
  all: it needs a new versioned format whose verdict says, in so
  many words, that raw bytes were bound and no rendering was —
  remote content unfetched and unbound, hidden text present in the
  bytes and absent from the exhibit. Until that format is designed
  deliberately, HTML-only refuses. What already binds is the HTML
  beside a plain body: its bytes are in the hash, and a test proves
  a swapped or CSS-hidden exhibit fails.
- **`format=flowed`, 0 of 60.** RFC 3676 unflowing is specifiable,
  but it is a new canonicalization (soft breaks, `delsp`,
  space-stuffing, quote depth, the signature separator) inside a
  frozen format, and readers without flowed support exhibit the
  hard lines. A future format's deliberate work, not a patch.
- **Unwrapped lines over 998 octets, 0 of 60.** RFC 5322 §2.1.1;
  transports truncate, wrap or reject in disagreement.
- **Encoded-word and raw UTF-8 filenames, 0 of 60 and 0 of 60 in
  FE4; a plain fallback beside the extended value, 0 of 60 in
  FE4.** Two names under one hash, or a name with no agreed
  charset — FE4's founding defect.
- **Encoded-words over 75 characters, 40 of 80.** A common
  library's default folding produces them, which is a real finding
  about that producer; RFC 2047 §6.1 has a conforming reader treat
  a longer sequence as ordinary text, so decoding it here would
  hash a reading that reader never exhibits.
- **Windows-1252 bytes under an ISO-8859-1 label, 0 of 60.** The
  labelled reading is C1 controls; guessing the real charset is
  the ambiguity the freeze exists to remove.
- **Delivery reports and security multiparts, 0 of 40 each.**
  Rounds 183 and 185, unchanged: role and protocol labels a future
  format must bind deliberately, under a new tag. FE4 binding
  metadata does not reopen them by accident.

## Performance, measured again

Round 201 measured canonicalization as linear but slow. Same cases,
regenerated by `python3 mail_corpus.py --performance`, on a shared
machine under parallel load, so the absolute seconds are this
machine's and only the large movements mean anything:

| case | bytes | FE3 before | FE3 after | FE4+hash before | FE4+hash after |
|---|---:|---:|---:|---:|---:|
| 25 MiB attachment | 35,873,887 | 7.579 s | 11.898 s | 19.412 s | 16.271 s |
| ~5 MB text body | 3,891,024 | 25.609 s | 0.918 s | 23.210 s | 1.214 s |
| 90 nested multiparts | 707,206 | 22.286 s | 16.264 s | 47.284 s | 45.215 s |
| 20,000 parts | 5,458,356 | 11.828 s | 11.209 s | 34.286 s | 45.403 s |
| ~900 KB folded subject | 926,033 | 10.499 s | 1.219 s | 17.184 s | 1.293 s |

Three optimizations, each provably the same reading: per-character
predicates judged on the distinct characters (same booleans, same
reasons, same order — a long body has a few dozen distinct
characters and was paying some fifteen passes over all of it);
header continuation pieces joined once instead of concatenated per
fold, which was quadratic in the value's own length; and a
multipart line that does not begin with the marker is content
without the strips. The text body and the folded subject collapse
by more than an order of magnitude. What remains, honestly:
nesting rescans the body per level in both walks, 20,000 parts pay
Python per entity twice, and a 25 MiB attachment is base64 and
line scanning — minutes of verifier work at the caps is still
reachable by a hostile presenter, the caps are the freeze's, and
lowering them would reject messages the format admits. The
attachment and parts rows moved within the load's noise and are
reported as measured, not as improvements.

Digest identity, the condition on all of it: of the corpus slice
accepted before this round, **248 FE3 triples and 233 FE4 digests
recomputed after are identical, zero mismatches**, and the golden
vectors in the suite are unchanged.

## Limits

Synthetic shapes at chosen rates, not the world's mail; no licensed
representative corpus, no adoption, no independent review. The
classes are the shapes this round knew to ask about — a producer
quirk nobody listed is not measured. HTML-only, flowed text,
reports and security multiparts remain without a form, by decision
above. Canonicalization still shows nothing about who wrote the
presented bytes: possession of a key is never identity, and a hash
does not prove which person sent a message.

## Verification

9 new tests in `test_mail_corpus.py` (every class's measured shape
as a tripwire, determinism, and the adversarial half of each
loosening), two older tests updated where this round changed the
rule they pinned, with the attack kept covered. Full suite on this
tree: 466/466 (457 on the base, 9 new). Top-level documents still say diversity is
unmeasured; updating them belongs to the sequential integration,
which also owns the version number.
