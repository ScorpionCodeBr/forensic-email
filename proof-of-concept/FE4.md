# FE4 — binding what the reader exhibits, and signing your own e-mail

FE3 (`mail_canonical.py`) freezes a presented message to *(body, covered
headers, attachment bytes)*. What a mail reader exhibits is more than that:
the attachment list shows a **name, a type and a disposition** for every
part, inside a container that says whether the parts are a document with
attachments, alternative versions of one document, or a compound object.
None of that is in the FE3 hash.

The defect is not theoretical, and `test_mail_fe4.py` reproduces it in its
first test: take a signed message whose attachment is `invoice.pdf`,
re-label the same bytes `invoice.pdf.exe`, and the FE3 hash — therefore any
signature or anchor over it — still verifies. Earlier rounds closed this
class one subtype at a time by *rejecting* entities whose unbound metadata
changed the exhibit (security multiparts, `multipart/report`, form data,
header sets, …). The ordinary attachment could not be rejected, so its name
stayed a declared limit. FE4 closes it by binding the metadata.

FE4 is a **new format, not an edit to the freeze**. `mail_fe4.py` does not
modify `mail_canonical.py` or `merkle_demo.py`. FE3 hashes, FE3 rejections
and the FE3 golden vector are byte-identical whether or not FE4 exists; a
raw non-ASCII `filename` that FE3 accepts (parameters are not even decoded
there) still accepts under FE3 and rejects under FE4. The digest tag is
FE4's own, so a presenter cannot downgrade a signed message to the format
whose names are unbound.

## The formula

`framed(x)` is the existing 8-byte big-endian length prefix; every count is
8-byte big-endian; presence is an explicit flag byte, so absent never
collides with empty and no bytes can be shifted between fields.

```
FE4 = SHA-256( "FE4"
             || framed(canonical body)        # FE3's, exactly
             || framed(covered headers)       # FE3's, exactly
             || framed(entity tree)
             || freshness flag [|| B_F]       # FE3's issuance form
             || framed(salt) )                # exactly 32 bytes

entity = "M" | "L"                            # multipart | leaf
       || framed(content type)                # lowercased
       || parameters                          # Content-Type, see below
       || 0x00 | 0x01 framed(disposition type) parameters
       || optional(Content-ID) || optional(Content-Description)
       || optional(Content-Language) || optional(Content-Location)
       || count framed(entity)*               # multipart, in order
        | "B"                                 # the body leaf
        | "P" SHA-256(transfer-decoded bytes) # any other leaf

parameters = count ( framed(name) framed(language) framed(text) )*
             # sorted by name: MIME parameters are not order-sensitive
optional   = 0x00 | 0x01 framed(text)
```

Extraction runs FE3 first, in full: every FE3 rejection is an FE4 rejection
with FE3's reason, and the body and covered headers are FE3's. That
inheritance includes round 185, and it is worth stating plainly because an
earlier draft of ARCHITECTURE.md §3.2 pointed the other way: **a
`multipart/signed` or `multipart/encrypted` entity has no FE4 form, at any
nesting depth.** FE4 binding the metadata does not reopen it. Canonicalization
therefore runs on the inner message, before any security encapsulation, and
the signature this project makes is detached over the digest (the
domain-separated author payload naming the key and `H`), carried in the
bundle and, in a mail client, the unsigned `X-Forensic-*` headers. S/MIME or
PGP, if a deployment uses them, are an outer transport envelope: wrap the
already-signed message for carriage, and a verifier removes the envelope
first, recovering the exact inner bytes, which are the only bytes FE4 ever
sees. The envelope's signature is not the author signature and its `protocol`
and `micalg` labels bind nothing here. Clear-signed mail as it exists in the
wild cannot be signed with this tool until a future format binds the security
metadata deliberately, under a new tag; that is a real compatibility cost, not
an oversight. And the proof of concept implements detached Ed25519 only — no
S/MIME, no CMS, no certificate chain, no long-term validation; certificates
remain production design in ARCHITECTURE.md §3.2–§3.3. A second
walk collects the tree and its metadata, and the two walks must agree on
the leaves or FE4 refuses to hash either reading.

The **tree** is bound, not a flat attachment list, because containers are
exhibited too: `mixed` vs `alternative` vs `related`, nesting, child order,
and a multipart's own disposition (RFC 2183 §2.9, it applies to the whole)
all change what a reader shows. **All** Content-Type and
Content-Disposition parameters bind, unknown ones included — a parameter
some reader acts on is exactly the one a presenter would flip, and a
whitelist would leave the next registered parameter unbound. Two exceptions,
both syntactic:

- a multipart's `boundary` (the string is dressing; a `boundary` parameter
  on a *leaf* is an unknown parameter and binds);
- the body leaf's `charset` (its decoded text is bound at the top of the
  hash; binding the label too would make the same text hash differently per
  transport encoding). A non-body text part keeps its charset: its bytes
  bind raw and the charset says how they are exhibited.

The body leaf is an entity like any other — its `name`, disposition and
other parameters bind. Content-ID binds because swapping two of them swaps
which part a `cid:` reference exhibits, and a duplicated Content-ID
rejects. Its grammar is one angle-bracketed identifier rather than a strict
msg-id: a major mailer emits `<f_abc123>` with no `@`, caught by signing a
realistic message as a user, and an exact string a `cid:` reference either
matches or does not is one reading, not two. Content-Description, Content-Language and Content-Location bind
because readers exhibit or resolve by them.

Transport dressing still does not move the hash: boundary string, transfer
encoding, parameter order, token-vs-quoted spelling, comments, header
casing and order, folding, added `Received` headers, the charset spelling
(`UTF8` = `utf-8`), `size=008` = `size=8`, and the same filename sent as
UTF-8, as ISO-8859-1, or split over RFC 2231 continuations.

FE4 is stricter than the exhibit in one recorded way: parameters bind as
presented, without modelling each parameter's default, so `format=fixed`
written out is not the absent default and an explicit `charset=us-ascii` on
a text attachment is not no charset. Modelling defaults parameter by
parameter is where a canonicalization quietly starts guessing.

## Decisions, with their evidence and their cost

Ambiguity rejects, as everywhere in this project.

**RFC 2231 is decoded properly in Content-Disposition.** Extended values
(`filename*=UTF-8''relat%C3%B3rio.pdf`) and continuations
(`filename*0*=`, `filename*1*=`, `filename*2=`, mixed encoded and plain
segments included) are how ordinary mail carries a name like
`relatório.pdf`; rejecting them would make the format unusable for most of
the world's filenames. The charset is not bound (the decoded text is), the
display language is. What rejects: a parameter in two forms at once — a
plain ASCII fallback beside the extended value is exhibited per reader,
which is the defect FE4 exists to remove — continuation gaps, leading
zeroes, a sequence not starting at 0 (RFC 2231 §3 forbids all three), an
encoded later segment with no charset declared in the first (§4.1), a blank
charset over non-ASCII bytes, malformed percent escapes, a charset off the
FE3 allowlist, more than 100 segments. *Cost:* a mailer that sends both
`filename=` and `filename*=` has no FE4 form.

**In Content-Type, RFC 2231 keeps the FE3 explicit rejection — except
`name`, since round 203.** Every parameter that decides how bytes are read
(`charset*=`, `boundary*0=`, `format*=`, any other) still rejects rather
than being ignored, in either format. Round 203 measured the cost this
paragraph used to record as the largest one here: the ordinary accented
attachment, `name*=UTF-8''...` beside `filename*=UTF-8''...`, was 0 of 100
in both formats. `name` decides no extraction and FE3 never bound it in any
spelling, so FE3 admits its RFC 2231 forms without changing any FE3 triple,
and FE4 decodes it with the disposition's own decoder, checks it as an
exhibited file name, binds it, and still rejects a name and a filename that
disagree, a plain fallback beside the extended value, and every filename
attack in the new spelling. A semicolon inside a quoted Content-Type
parameter is content since the same round, as it always was in a
disposition. *Remaining cost:* an encoded-word or raw non-ASCII `name`
still has no form, for the reasons below.

**Encoded-words and raw non-ASCII in a disposition reject.** RFC 2047 §5
forbids an encoded-word in a parameter value, and RFC 2231 exists precisely
because of it; a conforming reader exhibits the literal text and a lax one
decodes it — two names under one hash. Raw 8-bit bytes have no agreed
charset, the same defect without the punctuation.

**`name` and `filename` must agree.** `name` is the deprecated suggested
file name (RFC 2046 §4.5.1 deprecates it in favor of
Content-Disposition), but readers in the wild split three ways: filename
first, name first, name only. Two different names on one part are two
exhibits, so they reject; the same name in both places — the ordinary
belt-and-braces mailer — binds with both slots present, and `name` alone
binds. Comparison is exact, case included. *Cost:* an ASCII fallback in
`name` beside an accented `filename` has no FE4 form.

**A displayed filename is checked as an exhibit, then as a file name.** The
FE3 header rules apply first: no controls, no explicit bidi formatting (a
right-to-left override in `invoice<RLO>fdp.exe` reverses the exhibited
tail — Trojan Source in the attachment list), no tag or invisible format
characters, no unassigned or private-use code points, NFC. Then, specific
to a file name: not empty or blank; no leading/trailing space and no
trailing dot (filesystems trim them, so `invoice.pdf `, `invoice.pdf.` and
`invoice.pdf` save as one file while exhibiting as three; `.` and `..` go
with them); no tab and no remaining format character except the zero-width
joiner/non-joiner, which real orthographies and emoji sequences need; no
`/`, `\` or `:`; not a reserved device name (`CON`, `NUL.txt`, …); at most
255 UTF-8 bytes.

Path traversal deserves its own sentence. RFC 2183 §2.3 says the filename
is a terminal component only and path information should not be respected,
but readers strip, replace or reject a path in disagreement, and a colon is
a drive or alternate-data-stream separator on one major platform and an
ordinary character on another. Binding `../../invoice.pdf` as written
would bind a name no reader exhibits as written, so it rejects. *Cost:* a
legitimate Linux name carrying a colon has no FE4 form. Genuinely
right-to-left names, accented names, hidden names (`.hidden`) and names
with spaces, parentheses or semicolons bind as written.

**Disposition claims are checked.** One Content-Disposition per entity
(FE3 tolerates repeats of one type, reading only the type; two filenames
are exhibited per reader), a token type, unknown types bound as written
rather than folded into `attachment`, `size` must be digits and
creation/modification/read dates must be date-times. `size` is approximate
by definition (RFC 2183 §2.7), so a wrong size binds as the claim it is; it
does not reject.

## What a presenter can still change under FE4

Pinned by `test_what_fe4_still_does_not_bind`, so this list cannot drift
narrower than the code:

- **Uncovered top-level headers.** `Reply-To` redirects the answer,
  `Sender`, `Bcc`, `X-Priority`, `List-*`, `MIME-Version` presence, and
  every transport header are outside the hash, as in FE3. The covered set
  is still `from, to, cc, date, subject, message-id, in-reply-to,
  references`.
- **Unknown per-part headers and `Content-MD5`.** `X-*` part headers are
  unbound. Content-MD5 is an integrity claim over bytes the hash already
  binds; flipping it manufactures a reader warning, not a different
  exhibit, and it is left out on that reasoning — recorded here so it can
  be disagreed with.
- **Multipart preamble and epilogue**, which RFC 2046 tells readers to
  ignore and some readers show anyway.
- **Comments** in the fields FE4 reads (CFWS, ignored everywhere in the
  freeze).
- **External content.** An HTML part's bytes bind, including its URLs; what
  a URL serves tomorrow does not. A `cid:` target inside the message is
  bound; a remote image is not in the presented bytes at all.
- **How a reader saves a name.** `< > " | ? *`, very long names under the
  cap, and names a platform dislikes bind exactly; a reader that cannot
  create that file sanitizes on save, which FE4 does not model.
- **Deception inside an exact name.** Homoglyphs (a Cyrillic look-alike),
  double extensions (`invoice.pdf.exe` signed *as* `invoice.pdf.exe`), and
  the implicit bidi rendering of a genuinely right-to-left name are bound
  code point for code point and judged not at all. FE4 stops a name being
  *changed*; it does not certify a name is honest.
- **Which alternative a reader picks.** The tree binds, but a reader's
  capabilities decide whether the plain or the HTML version is exhibited.
- **Everything a hash never proved.** That the presented bytes are the
  bytes any server saw, that the message was sent or received, that `From`
  tells the truth, which person held a signing key, and — without an
  anchor — when anything existed.

A `message/rfc822` leaf, by contrast, binds byte-exactly, inner names
included: it is raw bytes in the tree.

## Signing your own e-mail

```bash
python3 cronohash.py keygen
python3 cronohash.py sign message.eml
python3 cronohash.py verify message.eml message.eml.cronohash.json
```

(On Windows, `py cronohash.py …` if `python3` is not on the path. Standard
library only; these commands use no network. The optional `anchor` below is the one network step.)

`keygen` writes `cronohash-key.json` with owner-only permissions where the
platform has them, refuses to overwrite an existing key, and says plainly
what custody means: whoever holds the file can sign as that key, there is
no password on it and no recovery. `sign` reads a real `.eml`, hashes it in
FE4 with a fresh 32-byte random salt, signs with the existing strict
Ed25519 author signature, and writes a readable JSON bundle — format,
digest, salt, public key, signature, the signer's clock claim, and a
summary of the message and its parts. `verify` recomputes everything from
the `.eml` it is given: the summary in the bundle is *compared* with the
recomputed one, never exhibited on trust, duplicate JSON keys reject, and
`--public-key` pins the key you obtained another way. Without a pinned key
the output says so: consistency with the key inside a bundle is not
knowledge of whose key it is.

Exit codes: 0 verified, 1 verification failed, 2 input or usage error.
Refusals are sentences, not tracebacks. `--format fe3` exists for the older
format and warns, at signing and in the verdict, that names and types are
not bound.

What a passing verification proves: **whoever held the private key signed
exactly this canonical content.** What it does not prove, printed with
every verdict: which person held the key (possession is not identity; a
copied key signs just as well), when it was signed (the date written in
the bundle is *not signed* — anyone holding the file can change it, and at
most it was the signer's clock; time needs a public anchor), that the
message was sent or received, or that `From` tells the truth.

## Anchoring it, if you choose (v1.1.0)

```bash
python3 cronohash.py anchor message.eml.cronohash.json
python3 cronohash.py anchor-upgrade message.eml.cronohash.json   # hours later
```

Opt-in in the plain sense: nothing is submitted unless you run it, it
prints exactly what will leave the machine and to which calendars, and it
asks before the first request (`--yes` is you saying you have read that).
What leaves is 32 bytes, the signature-bound leaf payload
`SHA-256(digest || signature)` of ARCHITECTURE.md §5.1, as it stands — no
`0x00` batch-leaf hashing, because no batch tree of §5.2 is being built here,
and never the raw digest, which is a payload in no mode (Forensic-Lite, which
has no signature, anchors its own tagged payload; ARCHITECTURE.md §8.1) — because a raw hash anchored today could be signed later
with a key obtained later, while the leaf commits to these signature
bytes. Not the message, headers, attachment names or bytes, the salt, the
signature itself, or any key. Each calendar still learns those 32 bytes,
your IP address and the submission time, so a per-message submission
leaks that something was anchored then, from that address, and anyone
later given the bundle can recompute the same 32 bytes; the command says
so before asking. At least two independent operator groups must answer.

The receipt is a sidecar, `<bundle>.ots.json`, never an edit to the
bundle: a bundle signed before this command existed, or one never
anchored, verifies exactly as before, and `--no-anchor` judges the
signature alone. `verify` stays offline — it recomputes the commitment
from the bundle and replays the proof bytes, so a receipt made for
another digest, or edited to claim more than its bytes carry, is refused
rather than displayed beside an OK.

And the states are named so they cannot be inflated. `pending` is a
calendar's unsigned promise, **not proof of time**; the client was
tested live on 2026-12-17 with an unsigned test hash as far as pending on
all four public calendars, and when the batch was mined the Bitcoin branch
was observed live for that test leaf -- one calendar of four, height
980581, checked offline against the verifier's own headers and a
checkpoint frozen before the digest existed. Not a signed anchor, not
section 8; calendars mine on their own schedule, usually hours.
`bitcoin_attested_unverified` is a replayed path ending in a height whose
header nobody here has checked — also not proof of time in this tool.
Checking that block needs the verifier's own headers, proof of work and
checkpoint -- since v1.2.0 that separate step exists, below -- and even
then the result is existence no
later than the block, one-sided: the CLI bundle carries no freshness
commitment, so this is not the HASH_TIME_BINDING.md §8 issuance window, never an instant and
never a person. See `OTS_ANCHOR.md`.

## Checking it strictly, against your own headers (v1.2.0)

```bash
python3 production_verifier.py verify-signed \
    --message message.eml --bundle message.eml.cronohash.json \
    [--public-key <64 hex>] \
    [--headers headers.json --checkpoint <height>:<64 hex> --chain bitcoin] \
    [--require-checked-anchor]
```

`signed_bundle_verifier.py`, beside `production_verifier.py` rather than
inside it (the CLI imports that module's strict JSON parser, so inside
would be an import cycle or a copied bundle loader, and two strict
readers would drift). It reuses the CLI's own loaders and merkle_demo's
chain, proof-of-work, difficulty-schedule and checkpoint code -- the FE3
path's checks, not new cryptography. FE4 end to end: digest recomputed
from the message presented, signature, unsigned summary recomputed,
pinned key enforced when supplied. FE4 only: a bundle declaring FE3 is
refused here, because verifying the weaker binding under a strict
verdict is exactly the downgrade a presenter wants, and a bundle
relabeled either way fails on the digest tags. FE3 CLI bundles still
verify in `cronohash.py verify`, limits said there.

The headers are the verifier's own SPV file (`{"height", "header_hex"}`,
80 raw bytes each, exported from its node or a source it chose and
cross-checked; never fetched here, never accepted from the presenter or
a calendar), with a checkpoint and chain profile pinned out of band --
all of them or none. To check an attestation at height `h` the file must
cover consecutively the checkpoint span, `h - 10` through `h + 6` (the
median-time window and HASH_TIME_BINDING.md section 8's six confirmations), plus the previous
difficulty period's first block for any 2016 boundary inside; updating
is appending newer headers and moving the checkpoint to a known tip.
Outside that coverage, or not yet six blocks deep, the attestation is
present but unchecked, in those words -- not a failure, not proof.
Inside it, a replayed commitment that is not that block's Merkle root
is false evidence and rejects, even beside an honest calendar (the cost:
a path into a reorganised-out block reads false; re-upgrade, or judge
the signature alone). Own headers that cover the span but fail linkage,
work, schedule or the checkpoint are a configuration error, no verdict.
Checked, the leaf existed **no later than that block**: the height is the
hard bound, the stamp miner-chosen and accurate only to hours, so the
reported times carry slop and none is the instant of signing. No
freshness commitment, so one-sided and not the HASH_TIME_BINDING.md section-8 window; pending
is a promise; possession is not identity; nothing proves sending,
delivery or `From`. Every verdict carries `proved` and `not_proved`.
Tested offline with mined regtest-format headers and mocked calendars,
and its attestation core has checked one real live calendar block (the
unsigned test leaf above; the real vectors found confirmations counting
header presence past the checked span, fixed and pinned). The full
`verify-signed` has still never run on a live signed sidecar.

## FE4 inside the issuance bundle: `cronohash-bundle/2` (v1.3.0)

The CLI bundle above and the issuance bundle used to be two artifacts with
complementary holes: the strict FE4 verdict was one-sided in time, and the
two-sided verdict was FE3 in what it bound. `cronohash-bundle/2` closes that
split. It carries the **raw message**, the salt, the author signature, the
Merkle proof, the anchor, the freshness record and the claimed send time; the
FE4 digest is recomputed from those raw bytes with the freshness commitment
`B_F` inside it (the freshness form was FE3's from the start, so no new digest
was needed), the signature-bound leaf payload is recomputed from the digest
and the signature, and the production checks run in full under trust roots the
verifier pins out of band — author key, checkpoint, expected chain; author
signature, freshness and anchor against the chain, the real anchor
transaction, header linkage, proof of work, difficulty schedule, checkpoint
and chain name, every one of them required to have actually run. The result
is the two-sided window `[F, A]` of HASH_TIME_BINDING.md §8 over a message
whose names, types, dispositions and MIME tree are bound: the claimed send
time is checked against a window, never an instant, the lower bound is
median-time-past and lags real time by roughly an hour, and an anchor that
missed the published maximum gap yields no issuance verdict rather than a
wider one.

`cronohash-bundle/1` still verifies for an honest bundle, with the same
meaning (v1.3.0 closed its nested shape: unknown nested fields, nested trust
roots and non-canonical nested hex now reject, and the legacy
`anchor.confirmations` snapshot is reported unchecked), and its limit is said in the
verdict rather than in a footnote: FE3 binds no attachment name, type,
disposition or tree, so the same bytes relabeled `invoice.pdf.exe` verify
under a `/1` bundle exactly as they did before FE4 existed. Keeping it
verifiable is not keeping it equivalent — the format is named in the bundle,
the digest tags differ, and a claim relabeled in either direction fails on
recomputation. The CLI's own signed bundle and its OpenTimestamps sidecar are
a third, separate artifact and stay one-sided: no freshness commitment, so a
checked calendar attestation is existence no later than that block, not the
window above.

Since v1.4.0 there is a receipt and a Full verdict in the production
verifier, in the regtest laboratory only. `cronohash-bundle/3` is `/2` plus
exactly three mandatory fields (`receipt`, `receipt_merkle_proof`,
`receipt_anchor`); `/1`, `/2` and `cronohash-lite/1` still carry no receipt
field and reject a presented one as unknown, so a `/2` verdict is Standard
at most, however complete its window. The receipt composition was decoupled
from the FE3 form (`verify_receipt_against_issued`, `FE-RECEIPT-3` unchanged
byte for byte -- the FE3/FE4 tag is inside the digest, so a receipt over one
format's digest is a receipt over no other format's message, tested), and
the lab chain carries a real UTXO set, so the receipt anchor spends the
issuance anchor's change (scripts and signatures unmodeled). Server receipt
only, claimed time mandatory under the 7-day/24-hour caps, the server key
and recipient pinned out of band with the expectation enforced in both
directions, non-delivery its own attestation, no reason code in the signed
object. The ceiling is a passing test: the lab delivers no mail and a pinned
key signing "delivered" passes every check -- the attestation of whoever
held the key, never delivery observed, reading or identity. Commands:
`acceptance_lab.py run-full` and `emit-full`; no client (Level 2) receipt in
production yet.

The honest limits that remain. The Ed25519 is real but pure Python and not
constant-time, as `merkle_demo.py` records: a proof of concept, not a
production secret's guard. No issuance anchor has been run live — no anchor
transaction broadcast by this project, on any chain; the issuance math is
verified on frozen real headers and on a locally mined regtest chain, which
proves the code checks what it says it checks and nothing about fees,
congestion or anyone else's headers, and the OpenTimestamps client has been
observed live as far as a checked Bitcoin branch for an unsigned test leaf
(`OTS_ANCHOR.md`), never a signed one. There is no adoption, no deployment,
mail diversity was measured on a synthetic corpus of 2,326 messages in 36 classes, per-class table in `../docs/research/2026-12-17-round-203-mail-diversity.md` — a synthetic corpus measures the shapes it was told about, so that is not a percentage of real mail (HTML-only refused by decision, above), and no independent review --
v1.4.0's adversarial code audit closed six real holes and is internal. A
Portuguese-first local app (`../app/`) signs FE4 in a window,
installable on Windows since v1.6.0 (`../download/`, unsigned,
tested as a user under Wine in Windows 11 mode, not yet retested by the author on real Windows 11). FE4 still binds no `Reply-To`, unknown part header, preamble or
epilogue, or remote content, it judges no name honest, and no bundle here
shows which person held a key, that a message was sent or received, or that
`From` tells the truth.
