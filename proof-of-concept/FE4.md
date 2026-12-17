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
with FE3's reason, and the body and covered headers are FE3's. A second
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

**In Content-Type, RFC 2231 keeps the FE3 explicit rejection.** FE3 already
rejects `name*=` and `boundary*0=` rather than ignoring them, and FE4
inherits that rather than reopening the frozen parser. Never silently
ignored, in either format. *Cost, the largest compatibility one here:* a
mailer that puts an extended or encoded-word `name` in Content-Type — some
do, for non-ASCII attachments — produces mail FE4 cannot sign until a
future format reopens Content-Type parsing deliberately. The same
inheritance means a semicolon inside a quoted Content-Type parameter
rejects, while `filename="a;b.pdf"` in the disposition works.

**Encoded-words and raw non-ASCII in a disposition reject.** RFC 2047 §5
forbids an encoded-word in a parameter value, and RFC 2231 exists precisely
because of it; a conforming reader exhibits the literal text and a lax one
decodes it — two names under one hash. Raw 8-bit bytes have no agreed
charset, the same defect without the punctuation.

**`name` and `filename` must agree.** `name` is the deprecated suggested
file name (RFC 2046 §4.5.1 deprecates it in favour of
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
copied key signs just as well), when it was signed (the bundle's clock
claim is only the signer's clock — time needs a public anchor), that the
message was sent or received, or that `From` tells the truth.

## Anchoring it, if you choose (v1.1.0)

```bash
python3 cronohash.py anchor message.eml.cronohash.json
python3 cronohash.py anchor-upgrade message.eml.cronohash.json   # hours later
```

Opt-in in the plain sense: nothing is submitted unless you run it, it
prints exactly what will leave the machine and to which calendars, and it
asks before the first request (`--yes` is you saying you have read that).
What leaves is 32 bytes, the signature-bound leaf
`SHA-256(digest || signature)` of ARCHITECTURE.md §5.1 — deliberately not
the raw digest, because a raw hash anchored today could be signed later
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
tested live on 2026-12-17 with a test hash as far as pending on all four
public calendars, and the Bitcoin branch has not been observed live yet,
calendars mining on their own schedule, usually hours.
`bitcoin_attested_unverified` is a replayed path ending in a height whose
header nobody here has checked — also not proof of time in this tool.
Checking that block needs the verifier's own headers, proof of work and
checkpoint -- since v1.2.0 that separate step exists, below -- and even
then the result is existence no
later than the block, one-sided: the CLI bundle carries no freshness
commitment, so this is not the §8 issuance window, never an instant and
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
relabelled either way fails on the digest tags. FE3 CLI bundles still
verify in `cronohash.py verify`, limits said there.

The headers are the verifier's own SPV file (`{"height", "header_hex"}`,
80 raw bytes each, exported from its node or a source it chose and
cross-checked; never fetched here, never accepted from the presenter or
a calendar), with a checkpoint and chain profile pinned out of band --
all of them or none. To check an attestation at height `h` the file must
cover consecutively the checkpoint span, `h - 10` through `h + 6` (the
median-time window and section 8's six confirmations), plus the previous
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
freshness commitment, so one-sided and not the section-8 window; pending
is a promise; possession is not identity; nothing proves sending,
delivery or `From`. Every verdict carries `proved` and `not_proved`.
Tested offline with mined regtest-format headers and mocked calendars;
no live calendar Bitcoin branch has been observed or checked yet.

Two honest limits remain. The Ed25519 is real but pure Python and not
constant-time, as `merkle_demo.py` records: a proof of concept, not a
production secret's guard. And FE4 is still not inside the section-8
issuance bundle: freshness, Merkle batching, the anchor transaction and
the two-sided window still carry the FE3 triple, whose names and types
are unbound, and no live section-8 anchor has been run. The strict FE4
verdict above is one-sided in time; the two-sided verdict is FE3 in what
it binds.
