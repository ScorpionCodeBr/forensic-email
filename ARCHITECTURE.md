# Architecture — Forensic Email Protocol (Draft v0.1)

This document defines the protocol design at a level sufficient for an Internet-Draft. It is a draft for debate, not a final specification. Where a choice is open, the choice and its trade-offs are stated explicitly.

Normative language (MUST / SHOULD / MAY) is used in the RFC 2119 sense, but nothing here is yet normative — it is a proposal for what *should become* normative.

---

## 1. Overview and message flow

```
  Author device                 Sender server              Recipient server           Recipient device
 ┌─────────────┐                 ┌──────────────┐           ┌────────────────┐         ┌──────────────┐
 │ compose     │                 │              │           │                │         │              │
 │ canonicalize│                 │  transmit    │           │  verify hash   │         │ verify       │
 │ salt + hash │─── H, sig ───▶  │  (SMTP,      │── H ───▶  │  sign receipt  │── R ─▶  │ signature,   │
 │ sign(H)     │                 │   unchanged) │           │  R = sign(H)   │         │ receipt,     │
 └─────────────┘                 └──────────────┘           └────────────────┘         │ Merkle proof │
       ▲                                                                            └──────────────┘
       │                                                                                    │
       └────────────── Anchor service (provider or independent) ─────────────────────────────┘
                        collects H and R over a period → Merkle tree → root → public timechain
```

The **verification bundle** for a message is the portable exhibit:

```
{
  "message":        <canonical message bytes>,
  "salt":           <32 bytes, base64>,
  "hash":           <32 bytes, base64, SHA-256>,
  "author_signature": <signature over hash, algorithm + key id + certificate>,
  "delivery_receipt": <signed receipt over hash, signer + timestamp>,
  "merkle_proof":   <list of sibling hashes + index + root>,
  "anchor":         <timechain id, block height/hash, transaction id, timestamp>
}
```

A verifier needs no account, no provider cooperation, and no network access to the provider. It needs: the bundle, the author's public key / certificate chain, and a copy of (or a trusted view of) the timechain.

---

## 2. Canonicalization

Two implementations MUST produce the same hash for the same message. That requires a canonical form *before* hashing. §2.1–§2.3 are the draft sketch; where they differ from the FE3 freeze in §2.5 and `proof-of-concept/mail_canonical.py`, the freeze and its golden vector govern — and the freeze is narrower than the sketch (HTML-only mail rejects, part metadata is unbound in FE3, and much ambiguous mail is rejected rather than normalized). FE4 (`proof-of-concept/FE4.md`, v1.1.0) is the new format beside that freeze, under its own tag, binding the whole MIME tree — names, types, dispositions, parameters, order — without moving an FE3 hash; §2.5 below remains FE3, exactly as frozen, and the §8 issuance bundle still carries FE3; since v1.2.0 the strict verifier additionally consumes the CLI's FE4 bundle and its OpenTimestamps sidecar against the verifier's own headers (`production_verifier.py verify-signed`, `signed_bundle_verifier.py`) — one-sided, no freshness, not the §8 window, and no FE3 hash moved.

### 2.1 Canonical body

- The body is the MIME body as transmitted, after decoding transfer encodings (quoted-printable, base64) to raw bytes, and before any provider-added footer, disclaimer, or tracking pixel is appended.
- Line endings are normalized to CRLF. Trailing whitespace on each line is stripped. A single trailing CRLF is enforced.
- Character encoding is normalized to UTF-8. Messages that cannot be losslessly converted to UTF-8 MUST be hashed in their original byte form, with the encoding recorded in the canonicalization header.

### 2.2 Critical headers

The following headers, in this order, in lowercase, with values trimmed and with folding whitespace collapsed to a single space, are included:

`from`, `to`, `cc`, `date`, `subject`, `message-id`, `in-reply-to`, `references`

Any other header that the author wishes to bind MAY be included, listed explicitly in a `Forensic-Covered-Headers` header. Headers added by intermediaries after signing (e.g., `Received`, `Authentication-Results`, `DKIM-Signature`) are NOT covered — they are transport metadata, not author content, and covering them would make the hash fragile.

A covered header name MUST be an RFC 5322 field name (printable ASCII except `:`), names are compared and sorted case-insensitively, and a field covered twice under different casing is malformed, not two fields (research round 33, 2026-12-13: the proof-of-concept's original encoding lowercased and joined names unvalidated, so one forged field whose name embedded whole `name:value` lines hashed identically to the real fields — an author signature over the forged set verified as covering headers the author never covered as such). Values MUST NOT carry control characters other than tab; folding whitespace collapses to a single space. In the canonical bytes each name and value is length-prefixed, so no value can forge a following field.

### 2.3 Attachments

Each attachment is hashed independently (`SHA-256` of its raw bytes), and the list of attachment hashes, in order, is included in the hashed input. This allows a verifier to identify *which* attachment changed, if any.

### 2.4 Hash input

```
hash_input =  "FE3" ||
              len64(canonical_body) || canonical_body ||
              len64(covered_headers) || covered_headers ||
              count64(attachments) || attachment_hashes ||
              freshness_flag [|| B_F] ||          (issuance form, §8)
              len64(salt) || salt
H = SHA-256(hash_input)
```

`"FE3"` is the domain-separation tag (round 133; FE2 in round 33 replaced the FE1 NUL-separated concatenation, in which a separator byte that field content may itself contain was asked to be a boundary, the attachment count and freshness presence were implicit in presenter-controlled lengths, and covered-header names were not validated — see §2.2). Every field is length-prefixed and the counts/flags are explicit. FE1/FE2 hashes do not verify under FE3 and there is no legacy form: accepting an older encoding would keep it alive for exactly the bundles an attacker presents. Domain separation prevents cross-protocol confusion (the same hash being mistaken for a hash of something else).

### 2.5 The freeze (round 133)

Real-mail canonicalization is frozen as implemented in `proof-of-concept/mail_canonical.py`, with a golden test vector pinning the hash: raw RFC 5322 / MIME bytes in, the exact `(body, covered headers, attachments)` triple out, or rejection — ambiguity never gets a best-effort guess. Covered headers are the §2.2 set when present (`from` and `date` required, duplicates reject, transport headers ignored; present means non-empty for every covered field except `subject`, whose `*text` is legitimately empty -- round 141: `From:`/`Date:` empty satisfied "required" while binding an empty author/date claim, and no covered syntax admits empty; round 143: comment-only is empty too, a comment being CFWS rather than a mailbox/date/msg-id, so `From: (nobody)` bound a non-empty string with no author claim in it, while a comment beside a real value binds as before; round 144: an address field must carry a mailbox, so a phrase alone -- `From: Alice`, `From: ""`, `To: Alice` -- rejects, each top-level address needing an `@` outside comments, quoted-strings and encoded-words, or, in `to`/`cc` only, group syntax with `undisclosed-recipients:;` legitimate as an empty group; round 160: the `@` must separate a mailbox -- `From: @`, `alice@`, `@example.org` and `Alice <@>` passed the presence check with no local part, no domain, or neither, and `alice@@example.org` / `alice@example.org@evil.example` left readers to disagree about which separator divides local part from domain, so each top-level address carries exactly one `@` outside comments, quoted-strings, encoded-words and domain literals, with non-empty local and domain sides (a quoted local part and a domain-literal domain count), a malformed-but-non-empty addr-spec still binding as written and an obsolete route address rejecting as outside the freeze; round 161: angle brackets, when present, must form the one balanced pair around that mailbox -- `Alice <alice@example.org` unclosed, `Alice alice@example.org>` unopened, `Alice <<alice@example.org>>`, `Alice ><alice@example.org>`, an empty `<>` beside a bare mailbox, and phrase text trailing `Alice <alice@example.org> Mallory` all bound while readers disagreed which text was the claimed mailbox, so exactly one `<` and one `>` must enclose the `@` with nothing but folding whitespace (comments and encoded-words already removed as CFWS/phrase) after the close, a stray bracket in a group display name likewise rejecting, while brackets inside a quoted display name or comment and a bracket-free bare addr-spec bind as before; round 162: `:` and `;` are group delimiters and nothing else -- a group in `from` (which admits none), an unterminated group `team: alice@example.org`, a doubled terminator or colon, a nested group, and a stray delimiter beside a bare mailbox all bound while readers disagreed whether the claim was a group, a mailbox, or neither, so a segment carries either exactly the one `:` ... `;` pair of a `to`/`cc` group or no structural delimiter at all, delimiters inside a quoted display name, a comment or a domain literal (`alice@[IPv6:::1]`, whose colon also opens no group when splitting a recipient list) binding as the text they are; round 163: the quoting containers themselves must terminate -- rounds 144/160-162 read the mailbox through quoted-string/comment/domain-literal placeholders without asking whether they close, so `"Alice <alice@example.org>` (mailbox as display text to one reader, author claim to another), `alice@example.org (the author`, a stray `author)` or `alice@127.0.0.1]` closer, and the empty domain literal `alice@[]`/`alice@[ ]` all bound, so an address field's quoted-strings, comments and domain literals must close (the literal holding at least one dtext), delimiters inside another container binding as its content and `subject` untouched; round 164: the mailbox must fill its place -- rounds 144/160-163 searched for a mailbox-shaped string somewhere in the segment, so phrase text beside a bare addr-spec (`Alice alice@example.org`, `alice@example.org Mallory`, a quoted or encoded-word display name with no angle brackets), junk inside the brackets (`Alice <alice@example.org garbage>`), and a domain running into non-domain text (`alice@exam_ple.org`, `alice@example.org/path`) all bound, so a bare addr-spec must be the whole address and the bracketed content the addr-spec alone (RFC 5322 section 3.4: a phrase belongs only in a name-addr), comments beside it binding as CFWS and a malformed-but-whole addr-spec still binding as written; round 165: the list separator must separate addresses -- an empty list element (`bob@example.org,,carol@example.org`, a leading or trailing comma, a comment-only element `(nobody), alice@example.org`) bound a list slot holding no address, the obsolete obs-addr-list form of RFC 5322 section 4.5.3, outside the freeze like the obsolete route address, so every comma-separated element of `from`/`to`/`cc` (a group's mailbox-list included) must carry an address, the empty group `undisclosed-recipients:;` still binding; round 166: the display name must be a phrase -- rounds 160-165 never read it, so `Alice \ <alice@example.org>`, `Alice [foo] <alice@example.org>`, `. <alice@example.org>` and a group named `alice@example.org: bob@example.org;` or `[team]: bob@example.org;` bound a name carrying the specials RFC 5322 section 3.2.5 keeps out of a phrase, or no word at all, leaving readers to disagree whether it is display text, a second mailbox claim or a domain literal, so a display name (before `<...>` when present, and a group name always) must match `1*word` / obs-phrase on the placeholder skeleton, quoted, dotted (`J. R. R.`) and encoded-word names binding as before; round 167: the dots in an addr-spec must join atoms -- rounds 160/164 left dot placement binding as written, so `.alice@example.org`, `alice.@example.org`, `alice..bob@example.org`, `alice@example..org`, `alice@example.org.` and a domain label ending in a hyphen (`alice@example-.org`) bound an empty label no reader resolves to a mailbox, although round 146 already rejects the same dot placement in a msg-id, whose id-left/id-right are the same dot-atom (RFC 5322 sections 3.2.3/3.4.1: local-part is dot-atom / obs-local-part, domain dot-atom / domain-literal; RFC 5321 section 4.1.2 sub-domain ends in a letter/digit), so each side of the `@` is dot-joined non-empty atoms/labels, dotted and plus-tagged local parts, quoted local parts and hyphenated, single-label and domain-literal domains binding as before; round 168: a mailbox must fit the size limits every reader enforces -- rounds 160–167 checked the addr-spec's shape but never its size, so a 65-octet local part, a 64-octet domain label and a 319-octet domain bound a mailbox no SMTP/DNS reader can carry as written (RFC 5321 section 4.5.3.1: local-part at most 64 octets, domain at most 255; RFC 1035 section 2.3.4: a label at most 63), readers truncating, rejecting or binding as written in disagreement on the claimed mailbox, so the sides are measured as transmitted (a quoted local part counting its quotes, a domain literal its brackets, folding whitespace around the `@` not counted), exactly-at-the-limit mailboxes binding as before; round 145: the `date` claim must be a date -- `Date: garbage`, `Date: 2026-12-15` and `Tue, 99 Dec 2026 99:99:99 -0300` bound a required time claim no reader can read as an instant, so the value outside comments must match the RFC 5322 section 3.3 date-time grammar with a real calendar day and in-range time/zone fields, obsolete forms the RFC still defines (two-digit year, alphabetic zone) binding as written so legacy mail stays hashable, a missing zone rejecting, and the day-of-week name checked for spelling only; round 169: second 60 is the leap second and must sit where leap seconds sit -- round 145 admitted it at any time of day, so `10:00:60 -0300` bound an instant no clock showed, readers normalizing, clamping or rejecting in disagreement, so a leap second must convert by its zone (numeric or named; a military letter's offset is unknown and rejects) to 23:59:60 UTC at a month end, which month ends actually received one remaining IERS's table, not the freeze's; round 177: the section 4.3 year pivot is for the two-digit form only -- the check keyed on the year's value, so a four-digit `0099` was read as 1999 and `0000` as 2000 (`29 Feb 0000` binding as the leap day of 2000), although section 3.3's year is `4*DIGIT`, 1900 or later, and the pivot interprets a two- or three-digit year, so readers keying on form read the literal year or reject and the claimed instant splits by nineteen centuries; a year written with four or more digits and a value below 100 rejects, the two-digit pivot and a literal old year (`1899`, the one reading) binding as before; round 170: a line must fit -- rounds 160-169 checked the covered claims' shape and size but never the physical line carrying them, so a 999-octet header or body line bound although RFC 5322 section 2.1.1 forbids a line over 998 characters excluding the CRLF, readers and transports truncating, wrapping or rejecting it in disagreement on the claim, so every physical line is at most 998 octets as transmitted, exactly 998 binding and a folded header binding however long the unfolded value; round 171: multipart nesting fits a deterministic cap -- parts recursed without one, so a message nested some fifteen hundred multiparts deep crashed the extractor with a stack overflow instead of rejecting, at a depth set by the caller's own stack, one verifier binding what kills another, so nesting deeper than 100 levels (far beyond the handful real mail uses) rejects the same way for every reader; round 172: a `text/plain` leaf carries no `format` parameter but `fixed` -- `format=flowed` (RFC 3676) was silently ignored, so a flowed body bound byte-identically to the same bytes labelled fixed, although a flowed reader joins soft line breaks (a trailing space before the CRLF), removes space-stuffing and, with `delsp=yes`, deletes the space before the break, exhibiting one paragraph where the hash binds two lines, so flowed rejects, in a body or attachment leaf alike, rather than binding the fixed reading of a flowed claim, while an unrecognized format value binds as fixed exactly as RFC 3676 section 4 instructs a reader to assume; round 174: `MIME-Version`, when present at the top level or in a part, must assert exactly `1.0` -- the field was ignored, so `banana`, `2.0` and a duplicated field bound while the entity was parsed as MIME 1.0, although RFC 2045 section 4 makes the field the assertion of conformance, verbatim `1.0`, a value other than 1.0 not to be assumed to conform, so a reader honouring it exhibits the raw body where the hash binds the extracted leaves; comments are ignored as section 4 instructs (`1.(comment)0` is 1.0) but must terminate, and absence binds as before, the freeze reading a headerless entity as text/plain so legacy plain mail stays hashable; round 175: the leaf taken as the body is not marked an attachment -- `Content-Disposition` was ignored, so a `text/plain` part marked `attachment` bound as the body while the inline part after it bound as attachment bytes, although RFC 2183 section 2.2 makes an attachment separate from the main body, displayed only on user action, section 2.8 treats an unrecognized disposition type as `attachment`, and section 2.9 applies a multipart's disposition to the whole, so a reader honouring it exhibits the other part as the body; the first `text/plain` leaf therefore rejects when it or an enclosing multipart carries a disposition other than `inline` (conflicting disposition types on one entity likewise), only the disposition type being read -- parameters such as `filename` stay unbound part metadata -- and an attachment leaf after the body binds as attachment bytes as before; round 146: the msg-id fields must carry msg-ids -- `Message-ID: abc`, `Message-ID: <>` and `References: abc <a@b>` bound an identifier claim no reader can thread or deduplicate on, so outside comments `message-id` must be exactly one RFC 5322 section 3.6.4 msg-id and `in-reply-to`/`references` one or more with nothing else in the field, obsolete forms the RFC still defines (quoted-string word in id-left, domain-literal id-right) binding as written); RFC 2047 encoded-words decode strictly and malformed ones reject; raw non-ASCII header bytes reject. MIME parts recurse in document order: the first `text/plain` leaf is the body (allowlisted charset, strict decode, NFC), every other leaf — including a `text/html` alternative — is an attachment over its transfer-decoded raw bytes, so the HTML cannot be swapped under a verified plain text. Transfer decoding is strict (base64 validates, 7bit is ASCII, every quoted-printable `=` opens a two-hex-digit escape or a soft break, and `multipart/*`/`message/*` entities carry identity transfer encodings only, per RFC 2045 section 6.4 — round 136: lenient decoding passed malformed escapes through as literal text, dropped a trailing bare `=`, and silently ignored a base64 label on a multipart entity another extractor would have decoded). A multipart body without its closing boundary delimiter rejects (round 137: it silently dropped the last part, so a truncated presentation hashed exactly like the shorter message without that part). Structural MIME values are read as written, never decoded: encoded-words in `Content-Type`/`Content-Transfer-Encoding` reject (RFC 2047 section 5 forbids them in Content-Type parameters and structured fields), RFC 2231 extended/continuation parameters (`charset*`, `boundary*0`) reject instead of being silently ignored while an RFC 2231-aware extractor lets them override the charset or boundary, parameter values must be a token or a plain quoted-string, and the boundary must satisfy the RFC 2046 section 5.1.1 grammar (1-70 `bchars`, not ending in a space) -- round 138: an encoded-word `base64` transfer encoding, an ignored `boundary*` override, and boundaries like unquoted `B C`, `B@C`, or 71 characters each extracted one way here and another way elsewhere. Encoded-word placement is grammar too (round 140): at most 75 characters with non-empty encoded-text (RFC 2047 section 2), separated from adjacent text by linear whitespace (section 5; section 6.1 readers recognize one only after whitespace), and never in the structured covered fields `date`/`message-id`/`in-reply-to`/`references`, where section 5 allows one only inside a comment or phrase -- decoding one there, or one glued to neighbouring text, hashed a value every conforming reader shows as literal; in the address fields phrase/comment are likewise the only section 5 locations (round 157: an encoded-word inside a quoted-string, angle brackets or a domain literal, or on either side of the `@`, rejects instead of decoding into a mailbox claim conforming readers exhibit as literal text; round 158: the decoded text must stay phrase/comment text too -- an encoded-word decoding to `Alice <ceo@example.org>` bound a string re-reading as a mailbox claim the exhibit shows only as a display name, so one decoding to an RFC 5322 special rejects, the dot binding under obs-phrase and `subject` untouched; round 159: nor may decoding manufacture a new encoded-word -- a subject word decoding to the literal `=?UTF-8?Q?hello?=` bound a string that re-presented as a header decodes again to `hello`, so canonicalization was not idempotent on its own output and the exhibit disagreed with a re-reading of the bound string, the same word being assemblable across two adjacent encoded-words whose separating whitespace section 6.2 drops, hence a covered value still containing `=?` after decoding rejects, a raw literal `=?` having already rejected as malformed). The decoded covered value carries no control characters (round 142: an encoded-word payload decoding to NUL, ESC, DEL, a C1 control or CRLF bypassed the raw-value control check and bound controls readers strip, replace or reject -- a decoded CRLF re-serializes as a forged extra header line in the exhibit), nor explicit bidi formatting or invisible no-break format (round 147: embeddings/overrides U+202A-U+202E and isolates U+2066-U+2069 reorder the rendered claim so the exhibit is not the bound string -- the Trojan Source class -- and U+FEFF/U+2060 hide inside it; directional marks, joiners and U+200B bind as written, being load-bearing in real orthographies and unable to reorder), nor the purely invisible format space (round 148: tag characters U+E0001/U+E0020–U+E007F mirror ASCII invisibly, so a bound subject could carry a whole hidden second text no reader sees in the exhibit, and interlinear annotation U+FFF9–U+FFFB and deprecated format controls U+206A–U+206F hide the same way; variation selectors bind as written, selecting a visible glyph form), nor the invisible math operators (round 149: U+2061–U+2064 — function application, invisible times, separator and plus — are non-displaying by design and were the gap between U+2060 and U+2066, so they bound a semantic operator, or hidden data as a four-symbol alphabet, no reader sees in the exhibit; visible operators and the soft hyphen bind as written), nor code points with no shared meaning (round 150: unassigned code points, noncharacters included — U+2065 among them — and private-use code points bound a claim no reader can read as written, the exhibit showing a box, a blank or a vendor glyph while the hash binds the exact code point, a hidden alphabet of over a hundred thousand symbols; judged against the runtime's Unicode database, so a character assigned only in a newer Unicode rejects rather than guessing, and every assigned character binds as written), nor the Unicode line and paragraph separators U+2028/U+2029 (round 151: the only line-break characters left after the C0/C1 controls of round 142, a decoded separator bound a one-line header claim that renders and re-serializes as two lines -- the tail readable as a forged extra header line, the decoded-CRLF defect in Unicode dress; Unicode space separators bind as content), nor the Hangul fillers U+115F/U+1160/U+3164/U+FFA0 (round 152: category Lo, so no format or unassigned check reaches them, yet a missing-jamo placeholder renders blank and is not whitespace, binding a hidden alphabet inside an apparently plain or space-separated claim; real Hangul syllables and jamo bind as written), nor the remaining default-ignorable structural format (round 153: Egyptian hieroglyph format controls U+13430–U+1343F, shorthand format U+1BCA0–U+1BCA3, musical begin/end format U+1D173–U+1D17A, the combining grapheme joiner U+034F and the deprecated Khmer inherent vowels U+17B4/U+17B5 still bound after rounds 147–152 -- two-dimensional layout instructions and invisible marks with no glyph of their own in a one-line header claim, a 31-symbol hidden alphabet no reader sees in the exhibit; script marks that render or are load-bearing in an orthography bind as written). The body text carries no display-rewriting controls either (round 154, the candidate noted in rounds 140/141: rounds 142–153 closed the exhibit-is-not-the-bound-string defect in covered headers, but the body — the main exhibit — still bound ESC sequences that erase or recolor a terminal exhibit, backspace overstrike that overwrites it, and NUL/BEL/DEL/C1 controls readers strip or replace; C0 controls other than tab, CR, LF, VT and FF, plus DEL and C1, now reject, while tab and the VT/FF page/line structure RFC 5322 section 3.5 text admits bind as written, and attachment leaves stay raw bytes; round 155 extends the same rule to the rounds 147–149 Unicode set in the body — explicit bidi embeddings/overrides/isolates reorder the exhibited body, tag characters carry a hidden second text, and U+FEFF/U+2060, interlinear annotation, deprecated format and invisible math operators hide inside it, while implicit bidi, directional marks, joiners, variation selectors, the soft hyphen and the body contents rounds 150–153 deliberately left bind as written; round 156 extends it to code points with no character or no glyph in the body — unassigned code points and noncharacters reject, since a future Unicode assignment would change what the same verified body exhibits decades later under the same hash, as do the blank Hangul fillers U+115F/U+1160/U+3164/U+FFA0 and the invisible marks U+034F and U+17B4/U+17B5, while private-use quotation, Unicode line separators and notation format still bind). The header block ends at the first blank line whatever line-ending spellings later paragraphs use, and multipart splitting preserves leaf bytes exactly (only the line ending before a delimiter belongs to the delimiter), so a binary attachment differing only in CRLF vs LF hashes differently (round 135). The canonical body strips only space/tab per line and ends with exactly one CRLF (empty stays empty); header whitespace collapse likewise treats only space/tab as folding whitespace — Unicode whitespace is content. A message with no `text/plain` leaf rejects: HTML-only mail has no frozen canonical form in v1, an honest limit rather than a renderer-dependent hash. What FE3 does not bind, recorded honestly in round 136: multipart preamble/epilogue text and part metadata (`Content-Disposition` filename, `Content-ID`, `Content-Description`) are outside the hash, so a presenter can alter those under a verified message; binding them changes hash inputs and therefore belonged to a new format under a new tag, not a silent FE3 edit — which is FE4 (`proof-of-concept/FE4.md`, v1.1.0: part metadata and the MIME tree bound, preamble/epilogue and uncovered headers still outside, FE3 byte-identical, and the §8 issuance bundle still FE3; v1.2.0 wired the FE4 CLI bundle and its anchor sidecar into the strict verifier's own headers, which is not FE4 inside §8). Any change that moves the golden vector is a new freeze under a new tag, never a silent edit. Canonicalization makes one presented message hash one way; it does not show the presented bytes are bytes any server saw, and it does not weaken the legacy-mail claim: mail issued outside the protocol still carries nothing in its artifacts showing the operator did not fabricate it.

---

## 3. Author signature

### 3.1 What is signed

The author key signs a domain-separated payload naming this protocol, the author role and the intended public key alongside `H` (proof-of-concept `FE-AUTHOR-1`, WHITEPAPER.md §3.1) — not the body directly, and not the bare digest, so a signature over the same 32 bytes in another context does not verify here. That binds the signature to the canonical body, the covered headers, the attachment bytes, and the salt in one operation. It binds them to *whoever held the key*: custody is a deployment premise the verifier cannot observe, and a shared, leaked or stolen key signs identically.

### 3.2 Algorithms

- **Default (v1):** Ed25519 (RFC 8032). Small signatures, fast verification, no trusted setup.
- **Also supported:** ECDSA P-256 (for compatibility with existing S/MIME / hardware keys), RSA-PSS 3072+ (legacy compatibility only).
- **Reserved:** ML-DSA (FIPS 204) — see §6.

The signature format is CMS (Cryptographic Message Syntax, RFC 5652) for S/MIME compatibility, with a compact detached JWS-style encoding permitted for the native mode. In production the default mechanism is **S/MIME** (CMS `SignedData`, RFC 8551) with a user certificate — it is the only widely deployed mechanism that signs arbitrary document bytes with a portable, verifiable identity.

**WebAuthn / FIDO2 is NOT a signing mechanism for `H`.** A WebAuthn assertion signs only `authenticatorData || SHA-256(clientDataJSON)`; the only relying-party-controlled input is the `challenge`, and there is no standard operation that signs caller-supplied document bytes (W3C WebAuthn issue #1608, open since 2021, proposes general hardware-backed signatures; none has shipped). A passkey may authenticate the user to the mail client and authorise the release of the S/MIME key, and it may supply the user-verification gesture (biometric / PIN) as the activation factor for signing — but the document signature itself comes from the S/MIME / PGP key, never from the passkey. See `docs/research/2026-12-09-round-03-signing-mechanism.md`.

### 3.3 Long-term validation (LTV)

A forensic signature MUST be verifiable long after the signing certificate expires. Therefore the signature bundle MUST include, at signing time or at first receipt:

- The full certificate chain;
- An OCSP response or CRL covering the signing certificate at signing time (embedded, not fetched later);
- A trusted timestamp (RFC 3161) over the signature, OR the timechain anchor itself as the timestamp (the anchor is the stronger proof, and is always present in Forensic-Full mode).

A verifier may accept a signature whose certificate has since expired, provided the embedded status evidence and the anchor bound are consistent with the signature existing before expiry — noting that the anchor gives a no-later-than bound with block-stamp slop (§5.7), that revocation evidence is itself an issuer's signed statement, and that none of it shows who held the key. A verifier MUST report which of these it actually checked. That last clause is true only because the anchored leaf binds the signature (§5.1): the Merkle leaf for a message is `SHA-256(H || sig)`, so the anchor proves the *signature bytes* existed no later than the anchor time. Under raw-`H` leaves it would be false — a key obtained later could sign any old anchored hash — which is why raw-`H` leaves are not permitted.

### 3.4 Key identifiers and headers

New headers (all prefixed `X-Forensic-` in v0.1; to be renamed in the IETF draft):

```
X-Forensic-Version: 1
X-Forensic-Hash: base64(H)
X-Forensic-Salt: base64(salt)
X-Forensic-Signature: base64(signature); alg=ed25519; keyid=...
X-Forensic-Covered-Headers: from to cc date subject message-id
```

Headers are informational: the authoritative values are in the verification bundle. Headers exist so that a mail client can display a "forensic" badge without fetching the bundle.

---

## 4. Delivery receipt

### 4.1 Format

A receipt is a signed JSON object (JWS) or CMS object containing:

```
{
  "type": "forensic-delivery-receipt",
  "version": 1,
  "message_hash": H,
  "recipient": "<recipient address>",
  "received_at": "<RFC 3339 timestamp, recipient clock>",
  "signer": "<recipient server or client identity>",
  "signer_key_id": "...",
  "signature": "..."
}
```

The format above is the draft sketch; the implemented form (proof-of-concept `FE-RECEIPT-3`, rounds 26–27) signs, domain-separated, the status (`delivered` / `non-delivered`), the signer role (server / client, required, no default), `H`, the signature-bound author leaf, the recipient, the receipt public key and an optional `claimed_received_at` — the last being exactly what its name says, a claim by the signer, true only as far as the signer is. The receipt key signs `H`, not the message content, so the content need not be retained to keep the attestation, and the receipt can be stored and anchored independently. An attestation is not an observation: a dishonest or compromised receipt key holder can sign a false one, and the verifier must pin the (key, role) pair from its own source.

### 4.2 Who signs

- **Level 1 (server receipt):** The recipient's mail server signs on receipt. This is the server key holder attesting that the message reached the provider — worth what that key holder's honesty and custody are worth, and, intra-tenant, signed by the same operator that sent it.
- **Level 2 (client receipt):** The recipient's mail client signs when the message is opened or explicitly acknowledged. This is the client key holder attesting arrival on the device; it does not prove a human read, understood or was even present, and malware holding the key attests just as cleanly. Level 2 is optional and privacy-sensitive (it reveals read behavior); it MUST be opt-in by the recipient.

Forensic-Full mode requires Level 1. Level 2 is an additional assurance for high-value mail.

**Intra-tenant warning:** when sender and recipient are in the same tenant / same provider, a Level 1 server receipt is signed by the same operator that sent the message, and therefore adds almost no assurance against that operator (see THREAT_MODEL.md §A1b). For intra-tenant forensic mail, the load-bearing pillars are the author signature (§3) and the public anchor (§5); a Level 2 client receipt is strongly recommended, and a verifier MUST report when sender and recipient share a provider, so that a judge or auditor does not mistake two signatures from the same operator for two independent witnesses.

### 4.3 Signed non-delivery

If a message is rejected, bounced, quarantined, or held, the recipient's server MUST return a signed non-delivery object of the same format with `"type": "forensic-non-delivery"` and a machine-readable reason code. Silence is not an acceptable outcome: a sender who receives neither a receipt nor a signed non-delivery within a defined window has evidence of a *gap*, which is itself informative in a dispute.

---

## 5. Merkle trees and timechain anchoring

### 5.1 Batching

Over a fixed period `T` (recommended: 10 minutes; configurable per anchorer, but MUST be published), the anchorer collects:

- All message hashes `H` submitted for anchoring in that period, each paired with its author signature `sig`. The message leaf is the **signature-bound leaf** `SHA-256(H || sig)` — never the raw hash. The anchor must bind the signature's time as well as the content's: a leaf that commits only to `H` lets a key obtained later sign the old hash and backdate the bundle (see §3.3 and `docs/research/2026-12-09-round-03-signing-mechanism.md`).
- All receipt hashes `SHA-256(receipt)` in that period. A receipt hash already commits to the receipt's signature, because the signed receipt JSON — signature included — is what gets hashed, so no separate binding step is needed for receipts.

The list is sorted (by hash value) to make the tree deterministic and to prevent the anchorer from leaking ordering information. The sorted list is the leaf set.

### 5.2 Tree construction

- Leaves are `SHA-256(0x00 || H)`; internal nodes are `SHA-256(0x01 || left || right)` (the RFC 6962 / Certificate Transparency domain separation, preventing second-preimage attacks between leaves and nodes).
- Odd nodes are duplicated. That is the Bitcoin-style shape, *not* RFC 6962's, from which only the leaf/node domain separation is borrowed; duplication means the root alone does not pin the leaf count, so a verifier should be given the batch size and must not read more into a proof than inclusion of that leaf under that root.
- The root `R` is 32 bytes.

### 5.3 Transparency log (recommended intermediate layer)

Before (or alongside) timechain anchoring, the anchorer SHOULD publish `R` and the leaf set's hashes to an append-only transparency log (e.g., Trillian, following the Certificate Transparency model, RFC 6962). The log provides:

- Fast, public, auditable publication of roots without waiting for a block;
- A signed tree head that can be monitored for forks or omissions;
- A place where independent monitors can check that a given hash was included.

The log is *not* the ultimate trust anchor — a log operator could, in principle, fork the log — and the timechain anchor of the log's signed tree head makes a fork detectable *by monitors who compare heads* — an unmonitored log can show different views to different readers, and anchoring one head does not by itself reveal the other.

### 5.4 Timechain anchoring — on an external public blockchain (mandatory)

The root `R` MUST be anchored by embedding it in a transaction on an **external public blockchain** — a blockchain that is public, permissionless, append-only, independent of the sender, the recipient, and every mail provider involved, and durable enough that rewriting its history at depth is prohibitively costly and publicly visible — "infeasible" is not a property anyone has proved of a live chain, and shallow reorganizations are normal. Reference implementation: Bitcoin, via OpenTimestamps (an `OP_RETURN` output containing `R`, or an OTS proof).

This is a mandatory requirement, not a deployment option, and it is the point of the whole design: the hash and the time must be stored *outside* the parties that could forge the email. A chain or log operated by the mail provider itself — a private or permissioned chain, a provider-run ledger, a provider database with a "blockchain" label — does **not** satisfy this section. Neither does the transparency log of §5.3 on its own: the log is an intermediate layer, and only its anchor in an external public blockchain, plus monitors who compare heads, makes its history hard to rewrite quietly. If the only witness to the time is infrastructure the accused operator controls, the design has failed and the anchor proves nothing.

**What "storing the hash" means here.** The hash of every message is stored on the blockchain in committed form: the Merkle root `R` is a cryptographic commitment to the full set of hashes in the batch, so no committed hash can be changed, added, or removed without changing `R`, short of a SHA-256 collision — while the root alone tells a later reader neither how many hashes there were nor which ones, which is what the inclusion proof and the batch record are for. A deployment MAY anchor each hash directly on-chain instead, but it is not required: direct storage costs roughly once per message instead of once per batch and adds no security — the Merkle proof already binds a given hash to the anchored root with the same collision resistance. What is mandatory is that the commitment to the hash lives on the external public blockchain, and that anyone can verify `H → proof → R → block` without an account, a subscription, or any cooperation from a provider.

**Acceptable-chain criteria.** A chain qualifies as an anchor chain only if it meets all of these: (1) public — anyone can read the chain and verify the anchor without permission; (2) permissionless — no gatekeeper decides who may write or read; (3) append-only in practice — history is secured by work or stake at a scale where rewriting it at depth would cost enormously and be publicly visible, with confirmations and a checkpoint handling the shallow end; (4) independent — no mail provider, sender, or recipient controls it; (5) durable — it has a long public history and a realistic expectation of surviving for the decades an archive must last. "Public" alone is not enough: a small public chain that one party could cheaply rewrite does not qualify. Bitcoin is the reference because it is the chain that most clearly meets all five today; the standard names criteria, not a single chain, so that a second qualifying chain can serve as the redundant anchor of §5.5.

**Named second-chain candidate: Litecoin.** Litecoin is the candidate second chain for §5.5: same UTXO and proof-of-work model as Bitcoin, public since 2011, permissionless, with materially lower fees per anchor transaction. It is a *candidate*, not yet a supported anchor: the OpenTimestamps reference client supports Litecoin timestamping but not Litecoin *verification* (as of the 0.8.0 client, October 2026), so no verifier can check a Litecoin anchor end-to-end today. A second chain becomes supported only when a verifier exists for it and it has been measured against the five criteria above — named first, measured second, deployed third. Ethereum is in the same position (timestamping supported in the OTS format, verification not), and a per-root Ethereum transaction costs more than a batched Bitcoin anchor at typical gas prices.

The anchor record is:

```
{
  "chain": "bitcoin",
  "block_height": N,
  "block_hash": "...",
  "block_time": "<timestamp>",
  "txid": "...",
  "root": R,
  "submitted_at": "<time the root was submitted to the anchorer>",
  "fee_paid_sats": <fee actually paid for the anchor transaction>,
  "anchor_period_T": <seconds, the batching period this root belongs to>
}
```

The anchorer SHOULD publish the anchor record publicly and return it to the sender and recipient with the Merkle proof. The `submitted_at`, `fee_paid_sats`, and `anchor_period_T` fields are the audit trail for the fee policy of IMPLEMENTATION.md §4.1: the fee and the block are checkable on-chain, while `submitted_at` is the anchorer's own claim — so promptness is auditable only against a submission receipt the sender kept, not from the anchorer's record alone.

### 5.5 Multi-chain anchoring

The standard MUST permit the same root to be anchored in more than one chain. At least one anchor MUST be on an external public blockchain meeting §5.4; an anchor on a provider-operated chain never counts toward that requirement. High-value deployments SHOULD anchor in at least two independent external public chains — Bitcoin as the reference and Litecoin as the named candidate second chain once a verifier supports it (§5.4). The verification bundle lists all anchors; a verifier MUST report each anchor's result separately. Accepting *any* one is the weakest reading and gives a multi-chain bundle no more strength than its weakest chain; a deployment that anchors twice for redundancy should say whether it requires both, and a verdict that silently ignores a failed second anchor is over-claiming. The earliest *valid* anchor gives the tightest no-later-than bound, subject to each chain's stamp slop.

### 5.6 Inclusion proof

For a leaf `H_i`, the proof is the list of sibling hashes on the path from the leaf to the root, plus the leaf index. Verification is:

```
h = leaf_hash(H_i)
for each (sibling, is_left) in proof:
    h = hash_node(sibling, h) or hash_node(h, sibling)
assert h == R
assert R is anchored in the stated block
assert the stated block is on an external public blockchain meeting §5.4 (a provider-operated chain fails verification, even if the Merkle proof is valid)
```

Proof size is `O(log n)`. For `n = 1,000,000`, about 20 hashes (~640 bytes).

---

### 5.7 Send-time window: what the anchor proves about when the message was sent

The anchor proves existence **no later than** its block time `A`, not creation *at* `A`. Formally, for a message with claimed send time `S` (the covered `Date:` header) and anchor period `T`:

- `S ≤ A` means *not contradicted*, nothing more: every earlier date passes, so the basic form does not refute a new fabrication claiming an old date. `S > A` against a raw block stamp does not cleanly refute either, since stamps are miner-chosen (below) and a low stamp can false-reject an honest claim; HASH_TIME_BINDING.md §8.5 records the corner. Dated claims belong in the issuance form, whose two-sided window `[F, A]` is what a claim outside it actually fails.
- The provable bound is: the committed hash existed no later than its block's inclusion, and the signed receipt attestation existed no later than the receipt's anchor `A_r`. Neither bounds when delivery in fact happened, and the time claimed inside the receipt is the signer's claim until — and even after — anchoring, which bounds the attestation, not the event.
- Because the message leaf is signature-bound (§5.1), the same bound covers the signature: the signature bytes existed no later than `A`. A key obtained after `A` cannot produce a verifying bundle for this batch, because its signature binds to a leaf that is not in the anchored tree.
- The window is `T` plus block-confirmation delay plus block-time slop, and it is **unbounded under congestion unless the anchorer's fee policy pays** (reference: `T` = 10 minutes; verifiers SHOULD require at least 1 confirmation, and high-value verifications SHOULD wait for 6, which adds about an hour). Block timestamps are miner-chosen — a Bitcoin block is valid if its timestamp is greater than the median of the previous 11 blocks and less than network time + 2 hours — so no raw stamp should be read as the real time of inclusion: the issuance form therefore uses confirmation-delayed median-time-past bounds (HASH_TIME_BINDING.md §8.3) and reports a window, and a verifier using a raw stamp MUST say that is what it did. In fair weather the window is therefore on the order of **one to three hours**, not "tens of minutes". Under congestion, if the anchorer's fee policy defers rather than pays, the window grows by the deferral — days, in the worst case — and the verifier MUST report the widened window, not the reference one. Shortening `T` tightens the window; it cannot make the anchor prove the exact minute of sending, because the message may have been created at any time before it entered the batch.
- `T` is bounded: for Tier 3 mail, `T` MUST NOT exceed 60 minutes. A longer period MUST be disclosed in the anchor record and in the verification verdict.
- With multiple anchors (§5.5), the earliest anchor gives the tightest bound: use `min(A_1, A_2, …)`.
- A verifier MUST report the window (`S`, `A`, `T`, confirmations, congestion delay if any) rather than a single "sent at" time, so that a judge does not mistake a bounded proof for an exact timestamp.


## 6. Post-quantum readiness

Classical signatures (Ed25519, ECDSA) are believed secure today against classical adversaries — believed, on the usual unproven assumptions — and a cryptographically relevant quantum computer would break them: an attacker who records a signature today could forge one tomorrow, and — more importantly for an archive — could claim that a *genuine* signature from the past was forged by a quantum computer, casting doubt on the whole archive.

Mitigations:

- The verification-bundle format reserves a `pq_signature` field for a second signature using ML-DSA (FIPS 204). Deployments SHOULD add a post-quantum signature alongside the classical one as soon as hardware and library support permits.
- SHA-256 is comparatively comfortable (Grover gives a quadratic speedup in the idealized model, often quoted as ~128-bit post-quantum preimage security, with large constant-factor caveats). That is a reason not to panic about the hash, not a proof no change will ever be needed.
- The Merkle layer is hash-based, but the *chain* it anchors in is not only hashes: a quantum adversary who can forge signatures can also attack the chain's own signature scheme and its economics. So the honest statement is narrower — the commitment does not depend on the mail signatures, and if the chain's history survives, the time bound survives with it.

This is a deliberate design property: **time is proven by hashes, not by signatures.** Signatures show key possession at signing (not personal authorship); hashes in a public chain bound time. They fail for different reasons, which is worth having, and neither is absolute.

---

## 7. Verification

A verifier (open-source, offline-capable) takes a verification bundle and:

1. Recomputes `H` from the message + salt + covered headers + attachment hashes, and checks it matches the bundle's hash.
2. Verifies the domain-separated author signature over `H` against a public key / certificate chain the *verifier* pinned from its own source — never one the bundle nominates — including whatever LTV status it can actually check.
3. Verifies the receipt attestation over `H`, its status and role, against a pinned (key, role) pair.
4. Recomputes the signature-bound leaf `SHA-256(H || sig)` from the bundle's hash and author signature, then the Merkle root from that leaf and the inclusion proof, and checks it matches the bundle's root.
5. Checks that the root is anchored in the stated block, by SPV inclusion against headers from the verifier's own source and a pinned checkpoint. A block explorer is a trusted third party and an OTS proof still ends at headers someone must supply; either may be convenient, neither should be described as trust-free.
6. Outputs a human-readable verdict: **VERIFIED** (all checks pass), **PARTIAL** (e.g., anchor verifies but receipt is missing), or **FAILED** (with the specific check that failed).

The bundle is parsed as strict JSON before any of this (round 139): a duplicate object key at any nesting level rejects the bundle, and the non-JSON constants `NaN`/`Infinity` reject. RFC 8259 section 4 makes duplicate names unpredictable — a lenient parser keeps the last `body` while a first-occurrence reader of the same exhibit sees a different, unverified body under an `ok` verdict, which is presenter shopping inside a single artifact. Keys compare after JSON string decoding, so an escaped spelling (`"bod\u0079"`) duplicates `"body"`. The verifier's own SPV headers file is parsed the same way, as a verifier-configuration error rather than a bundle verdict. Unknown or trust-root bundle fields likewise reject instead of being ignored (round 132): nothing presenter-supplied may sit in the artifact unread, waiting for a downstream reader to pick it up.

The verifier MUST NOT require an account with any provider, and MUST NOT contact the sender's or recipient's provider. Verification that requires the cooperation of the accused party is not verification.

---

## 8. Graduated modes

| Mode | Signature | Hash | Receipt | Anchor | Use case |
|------|-----------|------|---------|--------|----------|
| **Forensic-Lite** | — | ✓ | — | ✓ | Low-friction timestamping; proves existence by a time |
| **Forensic-Standard** | ✓ | ✓ | — | ✓ | Key possession + time; no delivery proof |
| **Forensic-Full** | ✓ | ✓ | ✓ | ✓ | Key possession + signed receipt attestation + time bound; the recommended mode for official acts |

A message MUST declare its mode in its headers, and a verifier MUST report the mode. A Lite message MUST NOT be presented as if it proved authorship or delivery — and neither must a Full one: no mode proves which person held a key, and the receipt is an attestation. The mode names what artifacts exist, not what a court should conclude.

---

## 9. Open design questions

1. **Canonicalization of HTML and rich text.** Decided for v1 (round 133, §2.5): an HTML alternative is bound as an attachment over its raw transfer-decoded bytes, and HTML-only mail rejects — no DOM normalization, no rendering. A future freeze could define an HTML-only form under a new tag.
2. **Anchorer identity and aggregation.** Should roots mix hashes from many organizations (better privacy) or be per-organization (simpler accountability)? The draft recommends mixing, with a per-organization opt-out.
3. **Receipt clock trust.** A recipient's clock can be wrong or manipulated. Should receipts require a trusted timestamp (RFC 3161) as well as the recipient's own timestamp? The draft recommends: recipient timestamp for immediacy, plus the anchor as the authoritative "no later than" bound.
4. **Revocation semantics.** If an author's key is reported compromised *after* a message was anchored, what should a verifier conclude? Proposed rule: the signature remains cryptographically valid and anchored before the report — which does not show the key was uncompromised when it signed, since compromises are usually discovered late — it is flagged if the compromise predates the anchor and the key was already revoked. This needs legal input, not just technical input.
5. **Header naming and IETF registration.** `X-Forensic-*` is provisional. The Internet-Draft should register proper header names and a media type for the verification bundle.

---

*See [WHITEPAPER.md](WHITEPAPER.md) for the argument, [THREAT_MODEL.md](THREAT_MODEL.md) for the adversary model, and [proof-of-concept/](proof-of-concept/) for a working demo of the Merkle layer.*
