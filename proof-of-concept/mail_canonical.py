#!/usr/bin/env python3
"""Frozen real-mail canonicalization (round 133, v1.0 milestone).

Until this round ARCHITECTURE.md section 2 described the canonical
form of a real message -- MIME body after transfer decoding, charset
normalized to UTF-8, critical headers covered -- but the PoC only
accepted a Python ``str`` body and a header ``dict`` somebody else had
already extracted.  The extraction is where real mail breaks
canonicalization: folding, RFC 2047 encoded-words, charsets,
quoted-printable/base64, multipart structure, and transports that
add or drop trailing newlines.  Two honest extractors could hash the
same presented message two ways, and a presenter could shop between
extractions.  This module freezes the extraction: raw RFC 5322 /
MIME bytes in, the exact (body, headers, attachments) triple
``message_hash`` consumes out, or a ``ValueError`` -- never a
best-effort guess.  Ambiguity rejects; it does not get normalized
away silently.

Frozen rules (FE3; see ARCHITECTURE.md section 2):

- Header block ends at the first blank line; CRLF or LF endings are
  accepted there, a lone CR rejects.  Continuation lines unfold.
  A header line without a colon, an invalid field name, or a control
  character rejects.  Every physical line fits the 998-octet limit
  (round 170: rounds 160-169 checked the covered claims' shape and
  size but never the line carrying them, so a 999-octet header or
  body line bound although RFC 5322 section 2.1.1 forbids a line
  over 998 characters excluding the CRLF -- readers and transports
  truncating, wrapping or rejecting it disagree on the claim;
  exactly 998 binds, and a folded header whose physical lines each
  fit binds however long the unfolded value).
- Covered headers are ``from, to, cc, date, subject, message-id,
  in-reply-to, references`` when present; ``from`` and ``date`` are
  required, and present means non-empty (round 141): every covered
  field except ``subject`` (RFC 5322 ``*text``, legitimately empty)
  rejects an empty or whitespace-only value, because ``from:`` /
  ``date:`` satisfied the letter of "required" while binding an
  empty author/date claim under the hash, and no covered syntax
  (mailbox-list, date-time, address-list, msg-id) admits empty.
  Comment-only is empty too (round 143): a comment is CFWS
  (RFC 5322 section 3.2.2), not a mailbox, date or msg-id, so
  ``From: (nobody)`` / ``Date: (today)`` bound a non-empty string
  carrying no author/date claim at all; a covered value with
  nothing outside its comments (nested and quoted-pair aware,
  checked after decoding) rejects the same way, while a comment
  beside a real value (``... +0000 (UTC)``) binds as before and
  ``Subject: (hello)`` stays literal *text.
  An address field must carry a mailbox (round 144): ``from`` is
  a mailbox-list and ``to``/``cc`` address-lists (RFC 5322
  section 3.6), so a phrase alone -- ``From: Alice``,
  ``From: "Alice"``, ``From: ""``, ``To: Alice`` -- bound a
  display name with no addr-spec under the hash, the empty
  author/recipient claim one layer up from rounds 141/143.
  Each top-level address must contain an ``@`` outside comments,
  quoted-strings and encoded-words (an encoded-word is phrase
  text, section 5, even when it decodes to an address-shaped
  string), or, in ``to``/``cc`` only, be a group
  (``undisclosed-recipients:;`` is a legitimate empty group;
  ``from`` admits no group).  The ``@`` must separate a mailbox
  (round 160): ``From: @``, ``alice@``, ``@example.org`` and
  ``Alice <@>`` passed the round-144 presence check while
  carrying no local part, no domain, or neither -- the empty
  author claim again, with the separator left in -- and
  ``alice@@example.org`` / ``alice@example.org@evil.example``
  left readers to disagree about which ``@`` separates local
  part from domain.  Each top-level address therefore carries
  exactly one ``@`` outside comments, quoted-strings,
  encoded-words and domain literals, with a non-empty local
  side and a non-empty domain side (a quoted local part and a
  domain-literal domain count, as the msg-id check of round
  146 already allows).  This is still a presence check, not a
  full address grammar: a malformed-but-non-empty addr-spec
  still binds as written, and an obsolete route address
  (``<@relay.example:alice@example.org>``, two separators)
  rejects as outside the freeze rather than being read two
  ways.
  The ``date`` claim must be a date (round 145): ``Date: garbage``,
  ``Date: 2026-12-15`` and ``Tue, 99 Dec 2026 99:99:99 -0300``
  bound a required time claim no reader can read as an instant.
  The value outside comments must match the RFC 5322 section 3.3
  date-time grammar -- optional day-of-week, day, month name,
  year, time-of-day and zone, all present -- with a real calendar
  day and in-range time/zone fields (second 60, the leap second,
  only as 23:59:60 UTC at a month end -- round 169: round 145
  admitted it at any time of day, so ``10:00:60`` bound an
  instant no clock showed).  Obsolete forms the RFC still defines deterministically
  bind as written: a two-digit year (section 4.3 pivot) and an
  alphabetic zone (``UT``/``GMT``, the named US zones, a military
  letter read as ``-0000``), so legacy mail is not made
  unhashable; a missing zone rejects, an instant without one
  being no instant at all.  The pivot is for the two-digit
  form only (round 177): the check keyed on the year's value,
  so a four-digit ``0099`` was read as 1999 and ``0000`` as
  2000, although section 3.3's year is ``4*DIGIT`` (1900 or
  later) and section 4.3's pivot interprets a two- or
  three-digit year -- readers split between the pivoted and
  the literal reading, and ``0000`` names no year at all, so
  a year written with four or more digits and a value below
  100 rejects; a literal old year (``1899``) still binds as
  written, having only the one reading.  The day-of-week name is checked for
  spelling, not against the calendar: it is redundant to the
  instant and real senders get it wrong across time zones.
  The msg-id fields must carry msg-ids (round 146):
  ``Message-ID: abc``, ``Message-ID: <>`` and
  ``References: abc <a@b>`` bound an identifier claim no reader
  can use for threading or deduplication -- the same empty
  structured claim as rounds 141-145.  Outside comments,
  ``message-id`` must be exactly one RFC 5322 section 3.6.4
  msg-id (``<id-left@id-right>``) and ``in-reply-to`` /
  ``references`` one or more, with nothing else in the field.
  Obsolete forms the RFC still defines bind as written: a
  quoted-string word in id-left (obs-id-left via local-part)
  and a domain-literal id-right; a bare word, empty brackets,
  a missing ``@``, empty dot segments or trailing text reject.
  A covered header appearing twice rejects (the same
  rule ``covered_headers`` applies case-insensitively).  Transport
  headers (``Received``, ``Authentication-Results``, ...) are not
  covered and do not affect the hash.
- RFC 2047 encoded-words in covered values decode (B and Q,
  allowlisted charset, strict); whitespace between adjacent
  encoded-words is dropped per RFC 2047 section 6.2.  A malformed
  encoded-word rejects instead of passing through as literal text,
  so the same subject cannot hash as decoded for one verifier and
  literal for another.  Placement is part of the grammar (round
  140): an encoded-word is at most 75 characters with non-empty
  encoded-text (section 2), separated from adjacent text by
  linear whitespace (section 5 rules (1) and (3); section 6.1
  readers only recognize one after whitespace), and never appears
  in the structured covered fields ``date``, ``message-id``,
  ``in-reply-to`` or ``references``, where section 5 allows one
  only inside a comment or phrase those fields do not carry in
  the freeze -- decoding one there hashed a date/message-id no
  conforming reader displays.  In the address fields the same
  section 5 locations are the only ones (round 157): an
  encoded-word inside a quoted-string (quoted display name or
  local part), inside angle brackets or a domain literal, or
  on either side of the ``@`` rejects instead of decoding --
  section 5 forbids it in any portion of an addr-spec and
  within a quoted-string, so decoding bound a mailbox claim
  conforming readers exhibit as literal encoded-word text;
  phrase and comment encoded-words still decode.  The decoded
  text must stay phrase/comment text too (round 158): an
  encoded-word decoding to ``Alice <ceo@example.org>`` bound
  ``Alice <ceo@example.org> <mallory@example.net>``, a bound
  string that re-reads as a mailbox claim the exhibit only
  shows as a display name, so an encoded-word in an address
  field decoding to an RFC 5322 special (``()<>[]:;@\\,"``)
  rejects; the dot binds (obs-phrase) and ``subject`` is
  untouched.  Nor may decoding manufacture a new encoded-word
  (round 159): a subject encoded-word decoding to the literal
  ``=?UTF-8?Q?hello?=`` bound that string, which re-presented
  as a header decodes again to ``hello`` -- the bound string
  is not a fixed point of canonicalization, so the exhibit
  (which shows the inner word as text) and a re-reading of
  the bound string disagree about the claim.  The same word
  can be assembled across two adjacent encoded-words whose
  separating whitespace section 6.2 drops, so the check runs
  on the joined decoded value: a covered value still
  containing ``=?`` after decoding rejects.  A raw literal
  ``=?`` already rejected as a malformed encoded-word, so no
  well-formed message changes hash.  The decoded value
  carries no control characters either (round 142): an
  encoded-word payload
  decoding to NUL, ESC, DEL, a C1 control or CRLF bypassed the
  raw-value control check and bound controls no reader displays
  as written -- a decoded CRLF even re-serializes as a forged
  extra header line.  Explicit bidi formatting and invisible
  no-break format reject too (round 147): embeddings/overrides
  (U+202A-U+202E) and isolates (U+2066-U+2069) reorder the
  rendered claim so the exhibit is not the bound string, and
  U+FEFF/U+2060 hide inside it; directional marks, joiners and
  U+200B bind as written, being load-bearing in real
  orthographies and unable to reorder.  The purely invisible
  format space rejects too (round 148): tag characters
  (U+E0001, U+E0020-U+E007F) mirror ASCII invisibly, so a bound
  subject could carry a whole hidden second text, and
  interlinear annotation (U+FFF9-U+FFFB) and deprecated format
  controls (U+206A-U+206F) hide the same way; variation
  selectors bind as written, selecting a visible glyph form.
  The invisible math operators reject too (round 149):
  U+2061-U+2064 (function application, invisible times,
  separator and plus) are the gap rounds 147/148 left between
  U+2060 and U+2066 -- non-displaying by design, they bound a
  semantic operator (or a steganographic alphabet) no reader
  sees in the exhibit, while visible operators and the soft
  hyphen bind as written.  Unassigned and private-use code
  points reject too (round 150), as do the Unicode line and
  paragraph separators U+2028/U+2029 (round 151: the only
  line-break characters left after the C0/C1 controls, they
  render and re-serialize a one-line header claim as two
  lines; Unicode space separators bind as content), and the
  Hangul fillers U+115F/U+1160/U+3164/U+FFA0 (round 152:
  category Lo, so no format/unassigned check reaches them,
  yet they render blank -- a placeholder with no glyph of
  its own bound hidden data inside an apparently plain or
  space-separated claim; real Hangul syllables and jamo
  bind as written), and the remaining default-ignorable
  structural format (round 153: Egyptian hieroglyph format
  controls U+13430-U+1343F, shorthand format U+1BCA0-U+1BCA3,
  musical begin/end format U+1D173-U+1D17A, the combining
  grapheme joiner U+034F and the deprecated Khmer inherent
  vowels U+17B4/U+17B5 -- layout instructions with no glyph
  of their own in a header claim, binding a hidden alphabet
  no reader sees; script marks that render or are load-
  bearing in an orthography bind as written).
  Values are
  NFC-normalized; folding
  whitespace collapses in ``covered_headers``.
- MIME: ``Content-Type`` / ``Content-Transfer-Encoding`` are parsed
  strictly (defaults text/plain, charset us-ascii, 7bit).
  Structural MIME values carry no RFC 2047 encoded-words (RFC 2047
  section 5 forbids them in Content-Type parameters and structured
  fields), parameter values are a token or a plain quoted-string,
  and RFC 2231 extended/continuation parameters (``charset*``,
  ``boundary*0``, ...) reject: the freeze does not define them, and
  silently ignoring one lets an RFC 2231-aware extractor override
  the charset or boundary this extractor used (round 138).
  Multipart nesting is at most 100 levels deep (round 171:
  parts recursed without a cap, so a message nested some
  fifteen hundred multiparts deep crashed the extractor
  with a stack overflow instead of rejecting -- and where
  it crashed depended on the caller's own stack, so the
  same presented bytes bound for one verifier and killed
  another; real mail nests a handful of levels, and a
  deterministic freeze cap makes the boundary the same
  for every reader).
  A ``text/plain`` leaf carries no ``format`` parameter but
  ``fixed`` (round 172: ``format=flowed``, RFC 3676, was
  silently ignored, so a flowed body bound byte-identically
  to the same bytes labelled fixed -- although a flowed
  reader joins soft line breaks (a trailing space before
  the CRLF), removes space-stuffing and, with ``delsp=yes``,
  deletes the space before the break, exhibiting one
  paragraph where the hash binds two lines; the freeze
  defines no unflowing, so flowed rejects instead of
  binding the fixed reading of a flowed claim; an
  unrecognized format value binds as fixed, which is
  exactly what RFC 3676 section 4 tells a reader to
  assume for it).
  ``MIME-Version``, when present, asserts exactly 1.0
  (round 174: the field was ignored, so ``banana``,
  ``2.0`` and a duplicated field bound while the entity
  was parsed as MIME 1.0 -- although RFC 2045 section 4
  makes the field the assertion of conformance, verbatim
  ``1.0``, a value other than 1.0 not to be assumed to
  conform, so a reader honouring it exhibits the raw
  body where the hash binds the extracted leaves;
  comments are ignored as section 4 instructs but must
  terminate, and absence binds as before, the freeze
  reading a headerless entity as text/plain).
  The leaf taken as the body is not marked an attachment
  (round 175: ``Content-Disposition`` was ignored, so a
  ``text/plain`` part marked ``attachment`` bound as the
  body while the inline part after it bound as attachment
  bytes -- although RFC 2183 section 2.2 makes an
  attachment separate from the main body, displayed only
  on user action, section 2.8 treats an unrecognized
  disposition type as ``attachment``, and section 2.9
  applies a multipart's disposition to the whole; a
  reader honouring it exhibits the other part as the
  body, so the first ``text/plain`` leaf rejects when it
  or an enclosing multipart carries a disposition other
  than ``inline``; only the disposition type is read,
  parameters such as ``filename`` staying unbound part
  metadata, and an attachment leaf after the body binds
  as attachment bytes as before).
  A headerless part's default type depends on its parent
  (round 178: every entity without ``Content-Type`` was
  read as ``text/plain``, so a headerless part of a
  ``multipart/digest`` -- an encapsulated message --
  bound as the body while the explicit ``text/plain``
  part after it bound as attachment bytes, and a base64
  label on it decoded -- although RFC 2046 section 5.1.5
  changes the default Content-Type of a digest part from
  ``text/plain`` to ``message/rfc822``, and RFC 2045
  section 6.4 allows a ``message/*`` entity only identity
  transfer encodings; a reader honouring the digest
  default exhibits the encapsulated message and the
  explicit plain part as the body.  The default is now
  ``message/rfc822`` for a direct part of a digest, so
  such a part binds as attachment bytes like an explicit
  ``message/rfc822`` leaf, a digest with no explicit
  ``text/plain`` part rejects for want of a body, and a
  headerless part anywhere else -- top level, ``mixed``,
  a ``mixed`` nested in a digest -- still defaults to
  ``text/plain`` as before).
  An alternative offers one body, not two (round 179:
  the first ``text/plain`` leaf bound as the body and a
  second ``text/plain`` part of the same
  ``multipart/alternative`` as attachment bytes --
  although RFC 2046 section 5.1.4 orders alternative
  parts in increasing order of preference, the preferred
  format last, and tells receiving agents to display
  the last format they can, which for two parts of the
  same type is the second plain text; the exhibit
  therefore shows the text the hash binds as an
  attachment, and the bound body is the version no
  conforming reader exhibits, the round 175/178 defect
  arriving through preference order.  More than one
  direct part of an alternative carrying a
  non-attachment ``text/plain`` leaf rejects; plain+html
  and html+plain bind as the freeze has always bound
  them, as do two plain parts of a ``mixed``, a single
  alternative part that is itself a ``mixed`` of two
  plain leaves, and a later plain part marked
  attachment).
  A ``multipart/related`` carries no ``start`` parameter
  (round 180: the parameter was ignored, so a related
  entity whose ``start`` named the second ``text/plain``
  part bound the first as the body and the second as
  attachment bytes -- although RFC 2387 section 3.2 makes
  ``start`` the content-ID of the compound object's root,
  the part a reader exhibits, the default root being the
  first part only when ``start`` is absent.  Worse, the
  parameter and the parts' ``Content-ID`` fields are
  unbound part metadata (round 136), so flipping ``start``
  from the first part to the second changed the exhibited
  root under an unchanged hash.  Any ``start`` on a
  related entity therefore rejects, even one naming the
  first part, whose flip is exactly what the hash cannot
  see; a related entity without ``start`` binds as before,
  as do its ``type``/``start-info`` parameters and a
  ``start`` parameter on any other multipart, where
  RFC 2387 gives it no meaning).
  No entity is a reference to data outside the message
  (round 181: a ``message/external-body`` leaf bound as
  attachment bytes over its encapsulated headers, while
  its ``access-type``/``URL``/``name``/``site`` parameters
  -- unbound part metadata -- named the data a reader
  retrieves and exhibits, so flipping the URL from a
  ``denied`` text to an ``approved`` one changed the
  exhibited content under an unchanged hash, and the
  exhibited data was never in the presented bytes at
  all -- although RFC 2046 section 5.2.3 defines the
  subtype as body data "not included, but merely
  referenced", the parameters describing the access
  mechanism, and RFC 2017 adds the URL access-type.
  The freeze binds presented bytes, so a reference
  whose target it cannot bind rejects at any nesting
  depth, attachment-marked or not; self-contained
  ``message/*`` leaves -- ``message/rfc822``,
  ``message/global``, ``message/delivery-status`` --
  bind as attachment bytes as before, their content
  being the presented bytes themselves).
  No entity is a fragment of a message held elsewhere
  (round 182: a ``message/partial`` leaf bound as
  attachment bytes over the fragment alone, while its
  ``id``/``number``/``total`` parameters -- unbound part
  metadata -- said which message it belonged to, where
  in that message it sat and how many pieces completed
  it, so flipping them moved the same bytes from
  fragment 1 of one message to fragment 2 of another
  under an unchanged hash, and the remaining fragments
  a reassembling reader exhibits were never in the
  presented bytes at all -- although RFC 2046 section
  5.2.2 defines the subtype exactly so: large entities
  delivered as several separate pieces of mail and
  automatically reassembled by the receiving agent, the
  three parameters matching the fragments together.
  The freeze binds one presented message whole; a piece
  whose completion lies outside it rejects at any
  nesting depth, attachment-marked or not, a nominal
  1-of-1 included -- its reassembly still rewrites the
  enclosing headers under rules the hash does not bind.
  Self-contained ``message/*`` leaves bind as before,
  and an ``id``/``number``/``total`` parameter on any
  other type, where RFC 2046 gives it no meaning, binds
  as the unknown parameter it is).
  No entity is an administrative report (round 183: a
  ``multipart/report`` bound like a ``mixed`` -- human
  part as the body, machine part as attachment bytes --
  while its required ``report-type`` parameter, unbound
  part metadata, said what the machine part means, so
  flipping it from ``delivery-status`` to
  ``disposition-notification`` or ``feedback-report``
  re-labelled a delivery failure as a read receipt or an
  abuse report under an unchanged hash, the second
  part's own type being unbound metadata too -- although
  RFC 6522 section 3 requires ``report-type``, makes it
  identify the type of report and the subtype of the
  second part, and fixes the roles in order: a
  human-readable part, a machine-parsable account of the
  reported handling event, and optionally the returned
  message.  The freeze binds a body and attachment
  bytes, not role labels a mail program acts on, so a
  report entity rejects at any nesting depth,
  attachment-marked or not, with or without the
  parameter -- without it readers guess the type from
  the second part or treat the entity as ``mixed``.  A
  ``message/delivery-status`` leaf in a ``mixed`` binds
  as attachment bytes as before, its content being the
  presented bytes, and a ``report-type`` parameter on
  any other multipart, where RFC 6522 gives it no
  meaning, binds as the unknown parameter it is).
  A ``multipart/parallel`` offers no first body (round
  184: two ``text/plain`` parts bound the first as the
  body and the second as attachment bytes, and swapping
  them swapped the bound body -- although RFC 2046
  section 5.1.6 makes the parts intended to be viewed
  simultaneously and their order not significant, so the
  exhibit is the same co-equal pair either way and
  ``first`` is an accident of presentation, not a reading
  a conforming reader shares.  More than one direct part
  of a parallel entity carrying a non-attachment
  ``text/plain`` leaf therefore rejects, counted per
  direct part as in round 179; a single plain part binds
  as before, as do two plain parts of a ``mixed`` (whose
  order is the presentation order), one parallel part
  that is itself a ``mixed`` of two plain leaves, and a
  later plain part marked attachment).
  No entity is a security multipart (round 185: a
  ``multipart/signed`` bound like a ``mixed`` -- signed
  text as the body, signature bytes as an attachment --
  while its required ``protocol`` and ``micalg``
  parameters and the signature part's own type are
  unbound part metadata, so flipping them from
  ``application/pgp-signature``/``pgp-sha256`` to
  ``application/pkcs7-signature``/``sha-256``, or the
  digest alone to ``pgp-sha1``, re-labelled which
  security protocol and digest a reader verifies the
  same bytes under, hash unchanged; and a
  ``multipart/encrypted`` nested beside a plain body
  bound its control part and ciphertext as attachment
  bytes while flipping ``protocol`` re-labelled the
  decryption, the plaintext a key-holding reader
  exhibits never being in the presented bytes at all --
  although RFC 1847 section 2 gives each subtype
  exactly two parts, one protected data and one control
  information whose type and contents the required
  ``protocol`` parameter determines, section 2.1 also
  requiring ``micalg`` and labelling the second part by
  ``protocol``.  The freeze binds a body and attachment
  bytes, not security-protocol labels a mail program
  verifies or decrypts by, so either entity rejects at
  any nesting depth, attachment-marked or not, with or
  without the parameters -- without them readers guess
  the protocol from the control part or treat the
  entity as ``mixed``.  A signature or ciphertext leaf
  in a ``mixed`` binds as attachment bytes as before,
  its content being the presented bytes, and
  ``protocol``/``micalg`` parameters on any other
  multipart, where RFC 1847 gives them no meaning,
  bind as the unknown parameters they are.  Honest
  cost: clear-signed mail has no FE3 form until a
  future freeze binds the security metadata).
  No entity is a form (round 186: a
  ``multipart/form-data`` nested beside a plain body
  bound its field values as attachment bytes in order,
  while each part's required ``name`` disposition
  parameter -- the field name a form reader keys the
  value by -- is unbound part metadata, so swapping
  the names ``approved`` and ``rejected`` between the
  values ``100`` and ``999999`` inverted which field
  each value fills under an unchanged hash, and
  flipping a file part's ``filename`` re-labelled the
  upload the same way; at top level the entity already
  rejected for want of a body, its ``form-data``
  dispositions reading as attachment, but nesting
  beside a plain part slipped it past that guard --
  although RFC 7578 section 4.2 requires each part to
  carry a ``form-data`` disposition with a ``name``
  parameter identifying the field, section 4.3 adds
  ``filename`` for file fields, and section 4.6 even
  reserves the field name ``_charset_`` to declare the
  charset the other values are read in, one unbound
  name re-reading every value.  The freeze binds a
  body and attachment bytes, not field names a form
  reader keys values by, so the entity rejects at any
  nesting depth, attachment-marked or not.  A ``name``
  parameter on any other multipart, where RFC 7578
  gives it no meaning, binds as the unknown parameter
  it is.  Honest cost: form submissions forwarded as
  mail have no FE3 form until a future freeze binds
  the field metadata).
  No entity is a voice message (round 187: a
  ``multipart/voice-message`` nested beside a plain
  body bound its audio parts as attachment bytes in
  order, while each part's ``voice`` disposition
  parameter -- the role a voice reader separates the
  parts by -- is unbound part metadata, so swapping
  ``Originator-Spoken-Name`` and ``Voice-Message``
  between two audio parts re-labelled the spoken
  name as the primary message and the message as
  the name under an unchanged hash, and flipping
  the entity's required ``version`` parameter (or
  dropping it, which reads as the earlier profile)
  changed the profile the same bytes claim the
  same way; at top level an audio-only entity
  already rejected for want of a body, but nesting
  beside a plain part, or carrying a ``text/plain``
  part a voice reader may drop, slipped it past
  that guard -- although RFC 3801 section 4.3.2
  requires the disposition field to allow the
  parsable identification of the parts and defines
  the ``voice`` values (``Voice-Message``,
  ``Voice-Message-Notification``,
  ``Originator-Spoken-Name``,
  ``Recipient-Spoken-Name``, ``Spoken-Subject``),
  section 4.4.1 requires ``version`` and makes a
  conforming reader separate the spoken name and
  subject from the message, and section 16.2 makes
  an absent ``version`` the earlier profile, whose
  positional identification differs.  The freeze
  binds a body and attachment bytes, not voice
  roles a reader separates audio by, so the entity
  rejects at any nesting depth, attachment-marked
  or not, with or without ``version``.  An audio
  leaf in a ``mixed`` binds as attachment bytes as
  before, its content being the presented bytes,
  and a ``version`` parameter on any other
  multipart, where RFC 3801 gives it no meaning,
  binds as the unknown parameter it is.  Honest
  cost: voice messages forwarded as mail have no
  FE3 form until a future freeze binds the voice
  role metadata).
  No entity is multilingual (round 188: a
  ``multipart/multilingual`` bound its preface -- the
  part a conforming reader ignores -- as the body and
  its language parts as attachment bytes, while each
  part's ``Content-Language`` field, the label the
  reader selects the exhibited version by, is unbound
  part metadata, so swapping ``en`` and ``pt`` between
  two versions changed which one a reader of either
  language is shown under an unchanged hash, and
  marking a part ``zxx`` re-labelled it the
  language-independent fallback the same way --
  although RFC 8255 section 2 makes selection turn on
  ``Content-Language`` (and optionally
  ``Content-Translation-Type``) rather than part order,
  section 3.1 makes the preface a fallback for
  non-conforming readers that a conforming one ignores,
  section 3.2 requires every language part to carry
  ``Content-Language``, section 3.3 reserves ``zxx``
  for the language-independent part, and section 4
  has the reader exhibit the single best language
  match.  The freeze binds a body and attachment
  bytes, not language labels a reader selects by, so
  the entity rejects at any nesting depth,
  attachment-marked or not.  A ``Content-Language``
  field on an ordinary part binds as the unbound
  metadata it has always been, the part's content
  being the presented bytes.  Honest cost:
  multilingual mail has no FE3 form until a future
  freeze binds the language metadata).
  No entity is byte ranges (round 189: a
  ``multipart/byteranges`` bound its range parts as
  attachment bytes in order -- at top level the first
  range even bound as the body -- while each part's
  ``Content-Range`` field, the placement a reassembling
  reader splices the part into the selected
  representation by, is unbound part metadata, so
  swapping ``bytes 0-7/16`` and ``bytes 8-15/16``
  between two parts inverted which half of the
  representation each fills under an unchanged hash,
  and the complete length naming the whole they are
  fragments of was unbound the same way -- although
  RFC 9110 section 15.3.7.2 requires a
  ``Content-Range`` field in the header area of each
  body part corresponding to the range enclosed, and
  section 14.4 makes that field state where the
  enclosed octets sit in the selected representation
  and how large the whole is.  The freeze binds a
  body and attachment bytes, not range placements a
  reader reassembles by, so the entity rejects at
  any nesting depth, attachment-marked or not.  A
  ``Content-Range`` field on an ordinary part binds
  as the unbound metadata it has always been, the
  part's content being the presented bytes.  Honest
  cost: a ranged response forwarded as mail has no
  FE3 form until a future freeze binds the range
  metadata).
  No entity is a two-fork file (round 190: a
  ``multipart/appledouble`` nested beside a plain body
  bound its two parts as attachment bytes in order --
  at top level a ``text/plain`` data fork even bound as
  the body -- while which part is the header carrying
  the resource fork and which is the data fork is said
  by each part's own type, unbound part metadata, so
  swapping ``application/applefile`` and
  ``application/octet-stream`` between the parts
  re-labelled the resource header as the file's data
  and the data as its header under an unchanged hash,
  and flipping the entity's ``name`` parameter
  re-named the reassembled file the same way --
  although RFC 1740 section 4 divides the file into
  exactly those two parts, a header including the
  resource fork and desktop information and a data
  fork, allows only two sub-parts, sends the header
  as ``application/applefile`` and the data fork as
  whatever best describes it, and section 2b gives
  the entity an optional ``name`` parameter.  The
  freeze binds a body and attachment bytes, not fork
  roles a reader reassembles one file by, so the
  entity rejects at any nesting depth,
  attachment-marked or not.  An
  ``application/applefile`` leaf in a ``mixed`` binds
  as attachment bytes as before, its content being
  the presented bytes.  Honest cost: a two-fork file
  sent as mail has no FE3 form until a future freeze
  binds the fork metadata).  No entity is a replacement
  stream (round 191: a ``multipart/x-mixed-replace`` at top
  level bound its first ``text/plain`` part as the body and
  the second as attachment bytes, although each part
  replaces the previous one in the rendering -- the de facto
  server-push type the HTML Standard loads by navigating to
  each additional part with history handling "replace" -- so
  the exhibited text is the last part and the bound body a
  version no conforming reader still exhibits; nested beside
  a plain body it bound the parts as co-present attachment
  bytes a replacement reader discards.  The entity rejects
  at any nesting depth, attachment-marked or not.  Honest
  cost: a replacement stream forwarded as mail has no FE3
  form until a future freeze binds replacement semantics).
  No entity is a header set (round 192: a
  ``multipart/header-set`` at top level bound its first
  ``text/plain`` part as the body and the second as
  attachment bytes, although the first part is descriptor
  information about the parts that follow and the user
  data is what an aware reader processes -- so the bound
  body was the descriptor, not the data it describes;
  nested beside a plain body it bound descriptor and data
  as co-present attachment bytes, while the descriptor's
  own type, which says how the data is to be read, is
  unbound part metadata, so swapping the descriptor and
  data types re-labelled which bytes describe and which
  are described under an unchanged hash -- although the
  IANA-registered subtype's specification (an expired
  1993 Internet-Draft, never an RFC) makes the first
  sub-part the header providing descriptive information
  about the remaining sub-parts, the user data an aware
  processor handles even without understanding the
  header.  The entity rejects at any nesting depth,
  attachment-marked or not.  Honest cost: a header set
  forwarded as mail has no FE3 form until a future freeze
  binds the descriptor metadata).
  Multipart requires a boundary and its closing delimiter
  (round 137: without one the last part was silently dropped, so
  a truncated presentation hashed like the shorter message); the
  boundary itself must satisfy the RFC 2046 section 5.1.1 grammar
  (1-70 ``bchars``, not ending in a space), so a value another
  extractor tokenizes differently -- unquoted ``boundary=B C``,
  ``boundary=B@C``, a comment glued to the value, 71 characters --
  rejects instead of splitting parts its own way.  Parts recurse
  in document order.
  The first ``text/plain`` leaf is the body; every other leaf --
  including a ``text/html`` alternative -- is an attachment, hashed
  over its transfer-decoded raw bytes, in order.  Binding the HTML
  alternative means it cannot be swapped under a verified plain
  text.  A message with no ``text/plain`` leaf rejects: HTML-only
  mail has no frozen canonical form in v1 (honest limit, recorded
  in ARCHITECTURE.md section 9), and inventing one by rendering
  would make the hash depend on the renderer.
- Transfer decoding is strict: base64 must validate, 7bit must be
  ASCII, and every quoted-printable ``=`` must open a two-hex-digit
  escape or a soft line break (round 136: the lenient decoder
  passed ``=ZZ`` through as literal text and silently dropped a
  trailing ``=``, so the same presented bytes decoded differently
  under different extractors -- and a malformed Q encoded-word
  likewise passed through instead of rejecting as frozen above).
  A 7bit or 8bit leaf carries no NUL (round 193: the
  identity labels were checked only for high bits, so an
  attachment holding ``a NUL b`` bound under 7bit, under
  8bit and under the 7bit default alike -- although
  RFC 2045 sections 2.7 and 2.8 forbid NULs in both kinds
  of data and section 2.9 reserves "any sequence of
  octets whatsoever" for binary, so a transport or reader
  honouring the label strips, truncates at or rejects the
  NUL while the hash binds bytes past it; binary, base64
  and quoted-printable leaves keep binding a decoded NUL
  as the raw attachment bytes they are).
  ``multipart/*`` and ``message/*`` entities carry only identity
  transfer encodings (7bit/8bit/binary), per RFC 2045 section 6.4;
  a base64 or quoted-printable label there rejects instead of
  being silently ignored while another extractor decodes it.
  The body charset must be on the allowlist and decode
  without error; the text is NFC-normalized.  A charset outside the
  allowlist rejects rather than being guessed -- the allowlist is
  part of the freeze and grows only by a new round, never by a
  presenter-supplied fallback.
- Body line endings and trailing whitespace are canonicalized by
  ``canonical_body`` (FE3: only space/tab strip, exactly one
  trailing CRLF, empty body stays empty).  The body text carries
  no display-rewriting controls (round 154, the candidate noted
  in rounds 140/141): C0 controls other than tab, CR, LF, VT and
  FF, DEL, and C1 controls reject -- an ESC sequence erases or
  recolors what a terminal exhibit shows, backspace overstrikes
  it, and NUL/BEL/DEL/C1 are stripped or replaced by readers, so
  the exhibited body was not the bound body.  Tab and the line/
  page structure RFC 5322 section 3.5 text admits (VT, FF) bind
  as written; other leaves stay raw attachment bytes.  The body
  likewise carries no bidi/invisible format (round 155, the
  rounds 147-149 set): embeddings/overrides/isolates reorder the
  exhibited body, tag characters carry a hidden second text,
  and U+FEFF/U+2060, interlinear annotation, deprecated format
  and invisible math operators hide inside it.  Implicit bidi,
  directional marks, joiners, variation selectors and the soft
  hyphen bind as written, as do the body contents rounds
  150-153 deliberately left (private-use quotation, Unicode
  line separators, notation format).  The body likewise
  carries no code point with no character or no glyph
  (round 156): unassigned code points and noncharacters
  reject -- a future Unicode assignment would change what
  the same verified body exhibits decades later -- as do
  the blank Hangul fillers and the invisible marks
  (U+034F, U+17B4/U+17B5).

What this does not prove: that the raw bytes presented are the bytes
any server ever saw.  Canonicalization makes one presented message
hash one way; it cannot show a legacy message was not fabricated by
the operator who presents it.  That remains the thesis's honest
"nothing, from the artifacts alone" for mail issued outside the
protocol.
"""

import base64
import binascii
import quopri
import re
import unicodedata

COVERED_HEADERS = ("from", "to", "cc", "date", "subject",
                   "message-id", "in-reply-to", "references")
REQUIRED_HEADERS = ("from", "date")

# Part of the freeze.  Python codec names, normalized (lowercase,
# underscores to hyphens) before lookup.  Deliberately no utf-7
# (stateful, historically abused for filter evasion) and no
# "unknown-8bit" style guesses.
CHARSET_ALLOWLIST = frozenset({
    "utf-8", "us-ascii", "iso-8859-1", "iso-8859-2", "iso-8859-15",
    "windows-1250", "windows-1251", "windows-1252", "koi8-r",
    "koi8-u", "shift-jis", "euc-jp", "iso-2022-jp", "gbk", "big5",
    "euc-kr",
})
# Round 203, measured on the synthetic corpus: ordinary producers
# also write iso8859-1, latin-1 and cp1252 for allowlisted charsets.
# Each alias below names exactly one allowlisted charset in the
# IANA registry or in universal producer practice, so accepting it
# decodes the same bytes the same way for every reader; no alias
# whose target readers dispute (a bare "latin", "ansi", "default")
# is here, and the allowlist itself is unchanged.
_CHARSET_ALIASES = {"utf8": "utf-8", "ascii": "us-ascii",
                    "latin1": "iso-8859-1", "sjis": "shift-jis",
                    "iso8859-1": "iso-8859-1",
                    "iso8859-2": "iso-8859-2",
                    "iso8859-15": "iso-8859-15",
                    "latin-1": "iso-8859-1",
                    "cp1250": "windows-1250",
                    "cp1251": "windows-1251",
                    "cp1252": "windows-1252"}

_ENCODED_WORD = re.compile(
    r"=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=")
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _decode_charset(data: bytes, charset: str) -> str:
    name = charset.strip().lower().replace("_", "-")
    name = _CHARSET_ALIASES.get(name, name)
    if name not in CHARSET_ALLOWLIST:
        raise ValueError(f"charset {charset!r} is not on the frozen "
                         "allowlist")
    try:
        return data.decode(name, errors="strict")
    except (UnicodeDecodeError, LookupError) as exc:
        raise ValueError(f"bytes do not decode as {name}: {exc}") \
            from exc


# Covered fields whose bodies are structured and carry no phrase
# in the freeze: RFC 2047 section 5 allows an encoded-word in a
# structured field body only within a comment or phrase, so one
# in Date/Message-ID/In-Reply-To/References is literal text to
# every conforming reader -- decoding it here (round 140) hashed
# a value nobody else displays.  Subject (*text) and the address
# fields' phrases (from/to/cc) are the frozen locations.
_STRUCTURED_COVERED = frozenset(
    {"date", "message-id", "in-reply-to", "references"})


def _decode_header_value(raw: bytes, field: str) -> str:
    """One unfolded covered value: ASCII/encoded-words -> NFC text."""
    if any(b < 32 and b != 9 or b == 127 for b in raw):
        raise ValueError("header value carries a control character")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        # Raw 8-bit header bytes have no agreed charset; guessing
        # one is exactly the ambiguity the freeze removes.
        raise ValueError("header value carries raw non-ASCII bytes; "
                         "RFC 2047 encoded-words are the frozen "
                         "form") from None
    if "=?" not in text:
        return _checked_header_text(text)
    if field in ("from", "to", "cc"):
        _check_address_encoded_words(text, field)
    if field in _STRUCTURED_COVERED:
        raise ValueError(
            f"encoded-word in structured covered header {field!r}")
    pieces, pos, prev_word = [], 0, False
    for match in _ENCODED_WORD.finditer(text):
        if len(match.group()) > 75 or not match.group(3):
            # RFC 2047 section 2: at most 75 characters including
            # delimiters, encoded-text is 1* printable.  A reader
            # examines sequences of up to 75 characters (section
            # 6.1), so a longer one is ordinary text to it.
            raise ValueError("encoded-word outside the RFC 2047 "
                             "section 2 grammar (75 characters, "
                             "non-empty encoded-text)")
        if (match.start() and text[match.start() - 1] not in " \t"
                or match.end() < len(text)
                and text[match.end()] not in " \t"):
            # RFC 2047 section 5 rules (1)/(3): separated from
            # adjacent text/word/special by linear whitespace.
            # Glued to neighbouring text (``x=?..?=z``) a
            # conforming reader treats the whole token as literal
            # text; decoding the middle hashed a third reading.
            raise ValueError("encoded-word not separated from "
                             "adjacent text by whitespace")
        between = text[pos:match.start()]
        if "=?" in between:
            raise ValueError("malformed RFC 2047 encoded-word")
        if not (prev_word and between.strip(" \t") == ""):
            pieces.append(between)
        charset, encoding, payload = match.groups()
        if encoding in "Bb":
            try:
                data = base64.b64decode(payload, validate=True)
            except binascii.Error as exc:
                raise ValueError("encoded-word base64 does not "
                                 f"validate: {exc}") from exc
        else:
            # Strict Q escapes (round 136): quopri passes an
            # invalid escape such as =ZZ through as literal text,
            # but the freeze says a malformed encoded-word
            # rejects -- another decoder rejecting it would hash
            # the same subject differently.
            if re.search(r"=(?![0-9A-Fa-f]{2})", payload):
                raise ValueError("malformed Q encoded-word escape")
            data = quopri.decodestring(
                payload.replace("_", " ").encode("ascii"))
        decoded = _decode_charset(data, charset)
        if field in ("from", "to", "cc") and any(
                c in '()<>[]:;@\\,"' for c in decoded):
            # Round 158: placement (round 157) is not enough --
            # the decoded text itself must stay phrase/comment
            # text.  An encoded-word decoding to ``Alice
            # <ceo@example.org>`` bound ``Alice <ceo@example.org>
            # <mallory@example.net>``: the exhibit shows a
            # display name, but the bound string re-reads as a
            # mailbox claim for ceo@example.org, and one
            # decoding to a comma, colon or semicolon re-reads
            # as a second address or a group.  Raw phrase atoms
            # cannot carry RFC 5322 specials and a quoted-string
            # keeps them quoted; a decoded encoded-word loses
            # that protection, so specials in it reject.  The
            # dot binds (obs-phrase admits it: ``J. R. R.``),
            # and ``subject`` (*text) is untouched.
            raise ValueError(
                "encoded-word in covered header "
                f"{field!r} decodes to an RFC 5322 special, "
                "re-reading as address structure")
        pieces.append(decoded)
        pos, prev_word = match.end(), True
    tail = text[pos:]
    if "=?" in tail:
        raise ValueError("malformed RFC 2047 encoded-word")
    pieces.append(tail)
    return _checked_header_text("".join(pieces))


def _check_address_encoded_words(text: str, field: str) -> None:
    """Round 157: RFC 2047 section 5 placement in address fields.

    Section 5 allows an encoded-word in a phrase or a comment
    and nowhere else in an address field: "MUST NOT appear in
    any portion of an 'addr-spec'" and "MUST NOT appear within
    a 'quoted-string'".  Round 140 enforced separation and the
    structured fields, but an encoded-word inside a quoted
    display name (``" =?...?= " <a@b>``), a quoted local part,
    angle brackets, a domain literal, or either side of the
    ``@`` still decoded here -- binding a mailbox/display claim
    every conforming reader exhibits as the literal
    encoded-word text.  Comments are removed first (an
    encoded-word there is the section 5 rule (2) location and
    still decodes); what remains must carry each encoded-word
    outside quotes, angle brackets and domain literals, and
    not adjacent to ``@`` modulo folding whitespace.
    """
    skeleton = _outside_comments(text)
    # Round 208, speed only: the quote/angle/bracket state is
    # carried forward from one encoded-word to the next instead
    # of rescanning the whole prefix for each, which made an
    # accepted header of 4,000 encoded-words take ~14-23 s
    # (quadratic in words times length) and a larger one a
    # denial of service on whoever verifies.  Each character is
    # read once.  The resume point is the previous match's
    # START, not its end: the old prefix rescan included earlier
    # encoded-words, and an encoded-word's charset may carry a
    # quote, angle or bracket (``[^?\s]`` admits them), so
    # those characters must enter the state exactly as before.
    # The ``@`` adjacency is read by walking over folding
    # whitespace from the match, not by stripping copies of the
    # prefix and suffix.  Same state, same neighbours, same
    # verdicts; a 40,000-case fuzz over quotes, brackets,
    # comments and encoded-words carrying specials found no
    # difference from the rescanning form.
    in_quote = escaped = False
    angle = bracket = 0
    scanned = 0
    for match in _ENCODED_WORD.finditer(skeleton):
        # Quote/angle/bracket state at the match, quoted-pair
        # aware; comments are already gone from the skeleton.
        for char in skeleton[scanned:match.start()]:
            if escaped:
                escaped = False
            elif char == "\\" and in_quote:
                escaped = True
            elif in_quote:
                if char == '"':
                    in_quote = False
            elif char == '"':
                in_quote = True
            elif char == "<":
                angle += 1
            elif char == ">":
                angle = max(0, angle - 1)
            elif char == "[":
                bracket += 1
            elif char == "]":
                bracket = max(0, bracket - 1)
        scanned = match.start()
        before = match.start() - 1
        while before >= 0 and skeleton[before] in " \t":
            before -= 1
        after = match.end()
        while after < len(skeleton) and skeleton[after] in " \t":
            after += 1
        if (in_quote or angle or bracket
                or (before >= 0 and skeleton[before] == "@")
                or (after < len(skeleton)
                    and skeleton[after] == "@")):
            raise ValueError(
                "encoded-word in a quoted-string or addr-spec "
                f"of covered header {field!r} (RFC 2047 "
                "section 5 allows phrase/comment only)")


def _checked_header_text(text: str) -> str:
    # Round 159: decoding must not manufacture an encoded-word.
    # ``Subject: =?UTF-8?Q?=3D=3FUTF-8=3FQ=3Fhello=3F=3D?=``
    # bound the literal ``=?UTF-8?Q?hello?=``; the exhibit shows
    # that inner word as text, but the bound string re-presented
    # as a header decodes again to ``hello``, so canonicalization
    # was not idempotent on its own output and the two readings
    # of the claim disagree.  Two adjacent encoded-words can
    # also assemble one across the whitespace section 6.2 drops
    # (``=?UTF-8?Q?=3D?= =?UTF-8?Q?=3F...?=``), which is why
    # this checks the joined decoded value, not each word.  A
    # raw literal ``=?`` already rejects as malformed above, so
    # only a decoded one can reach here; rejecting it costs no
    # well-formed message its hash.
    # Round 203, speed only: every check below is a per-character
    # predicate, so judging the distinct characters answers the
    # same boolean in the same order, with the same reason.  A
    # 900 KB folded subject has a few dozen distinct characters
    # and was paying some fifteen passes over all of it.
    distinct = set(text)
    if "=?" in text:
        raise ValueError("decoded header value contains an "
                         "encoded-word manufactured by decoding")
    # Round 142: the raw-value control check above is bypassed by
    # an encoded-word payload -- ``=?UTF-8?B?...?=`` decoding to
    # NUL, ESC, DEL or even CRLF bound those controls under the
    # hash, although no conforming reader displays them as written
    # (readers strip, replace or reject them, and a decoded CRLF
    # re-serializes as a forged extra header line in the exhibit).
    # The decoded covered value must satisfy the same rule as the
    # raw one, extended to the C1 range a single-byte charset can
    # produce (iso-8859-1 0x85 is U+0085 NEL): no C0 control except
    # tab, no DEL, no C1 control.
    if any(ord(c) < 32 and c != "\t" or 127 <= ord(c) <= 159
           for c in distinct):
        raise ValueError("decoded header value carries a control "
                         "character")
    # Round 147: explicit bidi formatting (embeddings/overrides
    # U+202A-U+202E, isolates U+2066-U+2069) reorders the rendered
    # claim arbitrarily -- a subject bound as "pay <RLO>txt.exe"
    # displays with its tail reversed, so the exhibit a reader
    # sees is not the string the hash binds (the Trojan Source
    # class, CVE-2021-42574).  Invisible no-break format
    # (U+FEFF, U+2060) likewise hides inside the bound string.
    # The implicit bidi algorithm renders RTL text without these,
    # so rejecting them costs no legitimate script its claim;
    # directional marks (U+200E/U+200F/U+061C), joiners
    # (U+200C/U+200D) and U+200B bind as written -- they are
    # load-bearing in real orthographies and cannot reorder.
    if any(0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069
           or ord(c) in (0x2060, 0xFEFF) for c in distinct):
        raise ValueError("decoded header value carries a bidi or "
                         "invisible format control")
    # Round 148: the rest of the purely invisible format space.
    # Tag characters (U+E0001, U+E0020-U+E007F) render as nothing
    # yet mirror ASCII one-for-one, so a subject can bind a whole
    # hidden second text no reader sees in the exhibit;
    # interlinear annotation anchors/separators/terminators
    # (U+FFF9-U+FFFB) and the deprecated format controls
    # (U+206A-U+206F) are likewise invisible format with no
    # legitimate use in a header claim (Unicode deprecated the
    # tag and annotation mechanisms; U+206A-U+206F are deprecated
    # since Unicode 6.3).  Variation selectors (U+FE00-U+FE0F,
    # U+E0100-U+E01EF) still bind as written: they select a
    # visible glyph form (emoji presentation, CJK variants) and
    # cannot hide text.
    if any(ord(c) == 0xE0001 or 0xE0020 <= ord(c) <= 0xE007F
           or 0xFFF9 <= ord(c) <= 0xFFFB
           or 0x206A <= ord(c) <= 0x206F for c in distinct):
        raise ValueError("decoded header value carries an "
                         "invisible tag or deprecated format "
                         "control")
    # Round 149: the invisible math operators U+2061-U+2064
    # (function application, invisible times, invisible
    # separator, invisible plus) -- the gap rounds 147/148
    # left between U+2060 and U+2066.  Unicode defines them as
    # non-displaying (UTR #25 section 2.14: they denote an
    # implied operator "without altering the appearance"), so
    # in a header claim they bind a semantic operator -- or,
    # as a four-symbol alphabet, hidden data -- that no reader
    # sees in the exhibit: "3<INVISIBLE PLUS>1/2" and
    # "31/2" exhibit identically yet hash differently, and
    # the bound reading is not the exhibited one.  Their
    # legitimate home is math markup, not a mail header; a
    # subject that means multiplication can write the visible
    # operator.  Visible math signs and the soft hyphen
    # (U+00AD, a visible hyphen where the break falls) bind
    # as written.
    if any(0x2061 <= ord(c) <= 0x2064 for c in distinct):
        raise ValueError("decoded header value carries an "
                         "invisible math operator")
    # Round 150: code points with no shared meaning at all.
    # Unassigned code points (category Cn, including the
    # noncharacters U+FDD0-U+FDEF and U+FFFE/U+FFFF of every
    # plane -- U+2065, the last gap in the U+2060 block, among
    # them) and private-use code points (Co: U+E000-U+F8FF,
    # U+F0000-U+FFFFD, U+100000-U+10FFFD) bound a claim no
    # reader can read as written: Unicode assigns the first
    # no character and the second only whatever a private
    # agreement says, so the exhibit shows a box, a blank or
    # a vendor glyph while the hash binds the exact code
    # point -- a hidden alphabet of over a hundred thousand
    # symbols inside an apparently plain subject, the rounds
    # 147-149 defect at full width.  A header claim must be
    # readable by any reader of the exhibit, so both reject;
    # surrogates (Cs) reject with them.  Judged against this
    # runtime's Unicode database: a character assigned only
    # in a newer Unicode rejects here rather than guessing,
    # the freeze's standing rule, and adopting it is a
    # deliberate freeze decision.  Every assigned character
    # -- rare scripts, symbols, emoji -- binds as written.
    if any(unicodedata.category(c) in ("Cn", "Co", "Cs")
           for c in distinct):
        raise ValueError("decoded header value carries an "
                         "unassigned or private-use code point")
    # Round 151: the Unicode line and paragraph separators
    # U+2028/U+2029 (categories Zl/Zp) -- the only line-break
    # characters left after round 142 rejected the C0/C1
    # controls (CR, LF, VT, FF, NEL).  A covered header is one
    # logical line whose only folding whitespace is space/tab,
    # but a decoded U+2028 bound a claim that renders and
    # re-serializes as two lines: exhibit tooling that splits
    # on Unicode line boundaries (Python str.splitlines among
    # it) shows the tail as a separate line -- potentially a
    # forged extra header line, the round-142 decoded-CRLF
    # defect in Unicode dress -- while tooling that does not
    # shows one line with an invisible break in it.  Either
    # way the exhibit is not the bound string.  Unicode space
    # separators (Zs: NBSP, ideographic space, ...) still bind
    # as written: they are content spaces, not line breaks,
    # and the freeze already records Unicode whitespace as
    # content.
    if any(unicodedata.category(c) in ("Zl", "Zp") for c in distinct):
        raise ValueError("decoded header value carries a Unicode "
                         "line or paragraph separator")
    # Round 152: the Hangul fillers U+115F (choseong filler),
    # U+1160 (jungseong filler), U+3164 (Hangul filler) and
    # U+FFA0 (halfwidth Hangul filler).  Category Lo -- letters,
    # so the format (rounds 147-149), unassigned/private-use
    # (round 150) and separator (round 151) checks never reach
    # them -- yet a filler is a placeholder for a missing jamo
    # with no glyph of its own: it renders blank (wide, narrow
    # or zero-width by code point), is not whitespace, and NFC
    # keeps all four distinct.  A decoded subject could thus
    # bind a four-symbol hidden alphabet inside an apparently
    # plain claim, or exhibit as space-separated words while
    # binding one unseparated token -- the rounds 147-151
    # exhibit-is-not-the-bound-string defect in letter dress.
    # No header claim needs a missing-jamo placeholder; real
    # Hangul syllables and jamo bind as written, as does the
    # braille blank U+2800 (a real braille cell, readable as
    # such, not a placeholder).
    if any(ord(c) in (0x115F, 0x1160, 0x3164, 0xFFA0)
           for c in distinct):
        raise ValueError("decoded header value carries a Hangul "
                         "filler")
    # Round 153: the remaining default-ignorable structural
    # format.  Rounds 147-149 rejected the invisible format
    # around U+2000-U+206F and the tags, but three later
    # format blocks still bound: Egyptian hieroglyph format
    # controls (U+13430-U+1343F: joiners, insert-at, overlay,
    # segment/enclosure begin/end), shorthand format
    # (U+1BCA0-U+1BCA3: overlap, step) and musical begin/end
    # format (U+1D173-U+1D17A: beam, tie, slur, phrase) --
    # category Cf layout instructions for two-dimensional
    # notation, with no glyph of their own in a one-line
    # header claim.  Two invisible marks bound with them:
    # the combining grapheme joiner U+034F (Mn, default
    # ignorable, affects only grapheme segmentation) and
    # the Khmer inherent vowels U+17B4/U+17B5 (Mn, deprecated
    # since Unicode 4.0, render as nothing).  Together a
    # 31-symbol hidden alphabet inside an apparently plain
    # claim -- the rounds 147-152 defect in notation dress.
    # No header claim is hieroglyph quadrat layout, shorthand
    # positioning or musical beaming, and none needs a
    # grapheme joiner or a deprecated inherent vowel.
    # Script marks that render or are load-bearing in an
    # orthography (Arabic/Syriac/Kaithi format marks, the
    # Mongolian vowel separator, variation selectors) bind
    # as written, as rounds 147/148 already decided.
    if any(0x13430 <= ord(c) <= 0x1343F
           or 0x1BCA0 <= ord(c) <= 0x1BCA3
           or 0x1D173 <= ord(c) <= 0x1D17A
           or ord(c) in (0x034F, 0x17B4, 0x17B5)
           for c in distinct):
        raise ValueError("decoded header value carries a "
                         "default-ignorable structural format "
                         "control")
    return unicodedata.normalize("NFC", text)


def _outside_comments(text: str) -> str:
    """Covered value with RFC 5322 comments removed.

    Round 143: comments are CFWS, not content, so a value that is
    only comments carries no mailbox/date/msg-id claim although
    its string is non-empty.  Nested comments and quoted-pairs
    are honoured, and parentheses inside a quoted-string are
    content, not a comment.  An unterminated comment yields
    whatever stood outside it (empty for a comment-only value,
    which then rejects as present-but-empty).
    """
    out, depth, in_quote, escaped = [], 0, False, False
    for char in text:
        if escaped:
            if depth == 0:
                out.append(char)
            escaped = False
        elif char == "\\" and (in_quote or depth):
            if depth == 0:
                out.append(char)
            escaped = True
        elif in_quote:
            out.append(char)
            if char == '"':
                in_quote = False
        elif depth:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        elif char == '"':
            in_quote = True
            out.append(char)
        elif char == "(":
            depth = 1
        else:
            out.append(char)
    return "".join(out)


def _address_segments(text: str) -> list:
    """Top-level comma-separated addresses in a raw field value.

    Comments are removed first (CFWS, not a mailbox) and each
    encoded-word becomes the placeholder ``w`` (phrase text,
    round 164: removing it outright hid phrase text standing
    beside a bare mailbox).  Commas inside a
    quoted-string, angle brackets, a domain literal or a
    group (between its ``:`` and ``;``) do not separate
    addresses; a colon inside a domain literal
    (``alice@[IPv6:::1]``, round 162) opens no group either.
    """
    text = _outside_comments(_ENCODED_WORD.sub("w", text))
    segments, current = [], []
    in_quote = escaped = in_group = False
    angle = bracket = 0
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\" and (in_quote or bracket):
            current.append(char)
            escaped = True
        elif in_quote:
            current.append(char)
            if char == '"':
                in_quote = False
        elif char == '"':
            in_quote = True
            current.append(char)
        elif char == "[":
            bracket += 1
            current.append(char)
        elif char == "]":
            bracket = max(0, bracket - 1)
            current.append(char)
        elif bracket:
            current.append(char)
        elif char == "<":
            angle += 1
            current.append(char)
        elif char == ">":
            angle = max(0, angle - 1)
            current.append(char)
        elif char == ":" and not angle and not in_group:
            in_group = True
            current.append(char)
        elif char == ";" and in_group:
            in_group = False
            current.append(char)
        elif char == "," and not angle and not in_group:
            segments.append("".join(current))
            current = []
        else:
            current.append(char)
    segments.append("".join(current))
    return segments

# Round 208: the phrase grammar used to be the regular
# expression ``atext+ (?:[ \t]*(?:atext+|\.))*``, whose
# nested quantifiers partition one run of atext every possible
# way before failing -- exponential.  A 94-byte message whose
# display name was 26 letters and a backslash took over ten
# seconds to REJECT, and some 40 letters would take hours: the
# smallest denial of service this project has measured, in the
# verifier a stranger is invited to run on a presenter's bytes.
# The language, though, is plain.  After the caller's strip the
# first character must be atext (the leading ``atext+``), and
# every later character is atext, a space, a tab or a dot, in
# any order and number (each repetition contributes optional
# whitespace then a word or one dot, so no sequence of those
# four kinds is excluded, and nothing else can appear).  That
# predicate is linear; it was checked against the expression
# on every string up to length 7 over an 11-character alphabet
# (21,435,888 strings) and every ASCII character in five
# positions, with no difference.
_ATEXT_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789!#$%&'*+-/=?^_`{|}~")
_PHRASE_CHARS = _ATEXT_CHARS | frozenset(" \t.")


def _is_phrase(text: str) -> bool:
    """Round 166: a display name must be a phrase.

    Rounds 160-165 checked the mailbox, its brackets, group
    delimiters, containers, place and list separator, but
    never the display name itself, so ``Alice \\ <a@b>``,
    ``Alice [foo] <a@b>`` and ``. <a@b>`` bound, as did a
    group named ``alice@example.org: bob@example.org;`` or
    ``[team]: bob@example.org;`` -- a name carrying the
    specials (``\\``, ``[]``, ``@``) RFC 5322 section 3.2.5
    keeps out of a phrase, or no word at all.  Readers then
    disagree whether the name is display text, a second
    mailbox claim, a domain literal or a broken field: the
    exhibit-is-not-the-bound-string defect in the one part
    of the segment no round had read.  A phrase is
    ``1*word`` / obs-phrase (section 4.1: a word, then words
    and dots), checked on the placeholder skeleton --
    quoted-strings and encoded-words already stand in as
    the words they are, comments already removed as CFWS --
    so ``J. R. R.``, a quoted name and an encoded-word name
    bind as before.  An empty text is not a phrase; the
    caller decides whether absence is allowed (before
    ``<...>``) or not (a group name).
    """
    text = text.strip(" \t")
    return (bool(text) and text[0] in _ATEXT_CHARS
            and set(text) <= _PHRASE_CHARS)


def _segment_has_mailbox(segment: str, allow_group: bool) -> bool:
    segment = segment.strip(" \t")
    if not segment:
        # Round 165: the list separator must separate
        # addresses.  Rounds 160-164 checked the mailbox, its
        # brackets, group delimiters and containers, but an
        # empty list element still bound: ``bob@example.org,,
        # carol@example.org``, a leading or trailing comma,
        # and a comment-only element (``(nobody),
        # alice@example.org`` -- comments are already removed
        # as CFWS, leaving the empty segment) each claim a
        # list slot holding no address.  That is the obsolete
        # obs-addr-list form (RFC 5322 section 4.5.3), outside
        # the freeze like the obsolete route address of round
        # 160: readers that drop the empty element and readers
        # that reject the field disagree on the recipient
        # list the exhibit claims.  The empty group
        # (``undisclosed-recipients:;``) is not an empty list
        # element and still binds, as does a comment inside
        # it, removed before the inner list is read.
        return False
    # Round 162: ":" and ";" are group delimiters, nothing
    # else.  Rounds 144/160/161 checked the mailbox and its
    # brackets but never the group punctuation, so a group in
    # ``from`` (which admits none), an unterminated group
    # (``team: alice@example.org``), a doubled terminator
    # (``team: alice@example.org;;``, eaten by rstrip), a
    # doubled colon, and a stray ``;``/``:`` beside a bare
    # mailbox all bound -- readers left to disagree whether
    # the claim is a group, a mailbox, or neither.  Structural
    # delimiters are those outside quoted-strings and domain
    # literals (comments and encoded-words are already removed
    # by ``_address_segments``); a segment carries either
    # exactly the one ``:`` ... ``;`` pair of a group in
    # ``to``/``cc`` -- display-name first, terminator last --
    # or none at all.
    delimiters = []
    in_quote = escaped = False
    bracket = 0
    for index, char in enumerate(segment):
        if escaped:
            escaped = False
        elif char == "\\" and (in_quote or bracket):
            escaped = True
        elif in_quote:
            if char == '"':
                in_quote = False
        elif char == '"':
            in_quote = True
        elif char == "[":
            bracket += 1
        elif char == "]":
            bracket = max(0, bracket - 1)
        elif not bracket and char in ":;":
            delimiters.append((index, char))
    if delimiters:
        if not allow_group or [c for _, c in delimiters] != \
                [":", ";"] or delimiters[1][0] != len(segment) - 1:
            return False
        # group = display-name ":" [mailbox-list] ";" -- the
        # empty group (undisclosed-recipients:;) is legitimate,
        # but a non-empty mailbox-list must carry mailboxes,
        # not phrases (team: Alice; is phrase-only inside).
        colon = delimiters[0][0]
        inner = segment[colon + 1:-1].strip(" \t")
        # Round 161: the group display name is phrase text; a
        # stray angle bracket in it is the same unbalanced
        # bracket the mailbox check below rejects.
        name = re.sub(r'"(?:\\.|[^"\\])*"', "q", segment[:colon])
        if not _is_phrase(name):
            return False
        return not inner or all(
            _segment_has_mailbox(s, False)
            for s in _address_segments(inner))
    # An @ inside a quoted-string is display-name text, not an
    # addr-spec separator: From: "alice@example.org" has no
    # mailbox.  Replace quoted-strings (quoted-pair aware) and
    # domain literals with placeholders first, so a quoted
    # local part ("a@b"@example.org) and a domain-literal
    # domain (alice@[127.0.0.1]) still count as the non-empty
    # sides they are, while their inner @ separates nothing.
    # Placeholders keep the replaced length (round 168), so
    # the size limits below measure the addr-spec as written,
    # quotes and brackets included.
    skeleton = re.sub(r'"(?:\\.|[^"\\])*"',
                      lambda m: "q" * len(m.group()), segment)
    skeleton = re.sub(r"\[(?:\\.|[^\[\]\\])*\]",
                      lambda m: "[" + "d" * (len(m.group()) - 2)
                      + "]", skeleton)
    # Round 160: the separator must separate a mailbox.  Round
    # 144 asked only that an @ be present, so From: @, alice@,
    # @example.org and Alice <@> bound an author claim with no
    # local part, no domain, or neither, and alice@@example.org
    # / alice@example.org@evil.example left which @ separates
    # local part from domain to each reader.  Exactly one
    # separator, a local side carrying at least one atom
    # character, and a domain side carrying at least one
    # letter/digit (or the domain-literal placeholder) -- the
    # empty-sided forms round 146 already rejects in msg-ids.
    # Still not a full grammar: a malformed-but-non-empty
    # addr-spec binds as written.
    if skeleton.count("@") != 1:
        return False
    # Round 161: angle brackets, when present, must form the
    # one balanced pair around the mailbox (RFC 5322 section
    # 3.4 angle-addr).  Round 160 counted separators but never
    # looked at the brackets, so Alice <alice@example.org (no
    # close), Alice alice@example.org> (no open),
    # Alice <<alice@example.org>> and Alice ><alice@example.org>
    # bound, as did <> alice@example.org / alice@example.org <>
    # -- an empty angle-addr beside a bare mailbox -- and
    # Alice <alice@example.org> Mallory, trailing phrase text
    # after the mailbox.  Each leaves readers to disagree
    # whether the bracketed text, the bare text, or neither is
    # the claimed mailbox.  Quoted-strings and domain literals
    # are already placeholders, comments and encoded-words
    # already removed, so brackets inside those bind as the
    # display text they are; a bare addr-spec with no brackets
    # binds as before.
    # Round 164: the mailbox must fill its place.  Rounds
    # 144/160-163 asked that a mailbox-shaped string occur
    # somewhere in the segment (a search, not a match), so
    # phrase text beside a bare addr-spec (``Alice
    # alice@example.org``, ``alice@example.org Mallory``, a
    # quoted or encoded-word display name with no angle
    # brackets), junk inside the brackets (``Alice
    # <alice@example.org garbage>``), and a domain running
    # into non-domain text (``alice@exam_ple.org``,
    # ``alice@example.org/path``) all bound -- RFC 5322
    # section 3.4 admits a phrase only in a name-addr, whose
    # angle-addr holds the addr-spec alone, and a bare
    # mailbox is the whole address.  The addr-spec (or the
    # bracketed content) must now match end to end, folding
    # whitespace around the ``@`` aside; comments beside it
    # are already removed as CFWS.  Still not a full
    # grammar: dot placement and other malformed-but-whole
    # addr-specs bind as written, as round 160 decided.
    # Round 167: the dots must join atoms.  Rounds 160/164
    # left dot placement to bind as written, so
    # ``.alice@example.org``, ``alice.@example.org``,
    # ``alice..bob@example.org``, ``alice@example..org``,
    # ``alice@example.org.`` and a label ending in a hyphen
    # (``alice@example-.org``) bound -- although round 146
    # already rejects the same dot placement in a msg-id,
    # whose id-left/id-right are the same dot-atom.  RFC 5322
    # sections 3.2.3/3.4.1: local-part is dot-atom /
    # obs-local-part (a word, then dot-joined words -- the
    # quoted-string placeholder ``q`` is such a word) and
    # domain is dot-atom / domain-literal; a dot with no atom
    # on one side is an empty label no reader resolves to a
    # mailbox, and RFC 5321 section 4.1.2 sub-domain (Let-dig
    # [Ldh-str]) ends a label in a letter/digit, never a
    # hyphen.  Dotted local parts, plus-tags, hyphenated and
    # single-label domains and quoted local parts bind as
    # before.
    atext = r"[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+"
    label = r"[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
    addr_spec = (
        atext + r"(?:\." + atext + r")*"
        r"[ \t]*@[ \t]*"
        r"(?:"
        + label + r"(?:\." + label + r")*"
        r"|\[d+\])")
    if "<" in skeleton or ">" in skeleton:
        if skeleton.count("<") != 1 or skeleton.count(">") != 1:
            return False
        open_at, close_at = skeleton.index("<"), \
            skeleton.index(">")
        if not open_at < skeleton.index("@") < close_at:
            return False
        if skeleton[close_at + 1:].strip(" \t"):
            return False
        # Round 166: the display name before the brackets,
        # when present, must be a phrase (see _is_phrase);
        # no name at all (<alice@example.org>) binds.
        phrase = skeleton[:open_at]
        if phrase.strip(" \t") and not _is_phrase(phrase):
            return False
        addr = skeleton[open_at + 1:close_at].strip(" \t")
    else:
        addr = skeleton.strip(" \t")
    if re.fullmatch(addr_spec, addr) is None:
        return False
    # Round 168: a mailbox must fit the size limits every
    # reader enforces.  Rounds 160-167 checked the shape of
    # the addr-spec but never its size, so a 65-octet local
    # part, a 64-octet domain label and a 319-octet domain
    # bound -- claims no SMTP reader can carry (RFC 5321
    # section 4.5.3.1: local-part at most 64 octets, domain
    # at most 255; RFC 1035 section 2.3.4: a label at most
    # 63), leaving readers that truncate, reject or bind as
    # written in disagreement on the claimed mailbox, the
    # exhibit-is-not-the-bound-string defect at the size
    # boundary.  Measured on the length-preserving skeleton,
    # so a quoted local part counts with its quotes and a
    # domain literal with its brackets, as transmitted;
    # folding whitespace around the @ is CFWS, not counted.
    local, domain = (side.strip(" \t")
                     for side in addr.split("@"))
    if len(local) > 64 or len(domain) > 255:
        return False
    return domain.startswith("[") or all(
        len(part) <= 63 for part in domain.split("."))


def _check_address_containers(text: str, field: str) -> None:
    """Round 163: quoting containers in an address field close.

    Rounds 144/160-162 read the mailbox through placeholders
    for quoted-strings, comments and domain literals, but
    never asked whether those containers terminate, so
    ``"Alice <alice@example.org>`` (quote never closed: the
    mailbox is display text to one reader, the author claim
    to another), ``alice@example.org (the author`` (comment
    never closed), a stray ``author)`` or ``alice@127.0.0.1]``
    closer, and the empty domain literal ``alice@[]`` /
    ``alice@[ ]`` -- the empty domain side of round 160
    wearing brackets -- all bound.  RFC 5322 sections 3.2.1,
    3.2.4 and 3.4.1 define comment, quoted-string and
    domain-literal as closed constructs (the literal holding
    at least one dtext); an unterminated one leaves where
    phrase text ends and the mailbox begins to each reader.
    Encoded-words are removed first, as in
    ``_address_segments`` (phrase/comment text, round 157);
    delimiters inside another container are its content --
    a quote in a comment, a paren in a quoted-string, either
    in a domain literal.  ``subject`` (*text) is untouched.
    """
    text = _ENCODED_WORD.sub(" ", text)
    in_quote = in_literal = escaped = literal_dtext = False
    depth = 0
    for char in text:
        if escaped:
            if in_literal:
                literal_dtext = True
            escaped = False
        elif char == "\\" and (in_quote or in_literal or depth):
            escaped = True
        elif in_quote:
            if char == '"':
                in_quote = False
        elif in_literal:
            if char == "]":
                if not literal_dtext:
                    raise ValueError(
                        f"covered header {field!r} carries an "
                        "empty domain literal")
                in_literal = False
            elif char == "[":
                raise ValueError(
                    f"covered header {field!r} carries a "
                    "nested domain literal")
            elif char not in " \t":
                literal_dtext = True
        elif depth:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        elif char == '"':
            in_quote = True
        elif char == "(":
            depth = 1
        elif char == "[":
            in_literal, literal_dtext = True, False
        elif char in ")]":
            raise ValueError(
                f"covered header {field!r} carries a stray "
                f"{char!r} closing no container")
    if in_quote or in_literal or depth or escaped:
        raise ValueError(
            f"covered header {field!r} carries an "
            "unterminated quoted-string, comment or "
            "domain literal")


def _check_address_field(raw: bytes, field: str) -> None:
    """Round 144: an address field must carry a mailbox.

    Runs on the raw value (already known ASCII and control-free
    once ``_decode_header_value`` has accepted it) so an
    encoded-word phrase decoding to an address-shaped string
    cannot supply the mailbox it merely displays.
    """
    _check_address_containers(raw.decode("ascii"), field)
    segments = _address_segments(raw.decode("ascii"))
    if not any(s.strip(" \t") for s in segments) or not all(
            _segment_has_mailbox(s, field != "from")
            for s in segments):
        raise ValueError(f"covered header {field!r} carries no "
                         "mailbox (phrase-only address)")


_DATE_TIME = re.compile(
    r"^(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) *, *)?"
    r"(\d{1,2}) +(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r" +(\d{2}|\d{4,}) +(\d{2}):(\d{2})(?::(\d{2}))?"
    r" +([+-]\d{4}|UTC|UT|GMT|EST|EDT|CST|CDT|MST|MDT|PST|PDT"
    r"|[A-Za-z])$",
    re.IGNORECASE)
_MONTH_DAYS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
_MONTHS = {name: index + 1 for index, name in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun",
     "jul", "aug", "sep", "oct", "nov", "dec"))}


def _check_date_field(value: str) -> None:
    """Round 145: the required date claim must be a date.

    ``Date: garbage`` satisfied "required" while binding a time
    claim no reader can read as an instant -- the empty claim of
    rounds 141/143 with letters in it.  Checked on the decoded
    value with comments (CFWS) removed, so ``... +0000 (UTC)``
    binds as before; the bound string itself is unchanged.
    Round 203: a bare ``UTC`` zone binds too.  It is not in RFC
    5322's obs-zone list, but ordinary producers emit it and it
    names exactly one offset, the same one ``UT`` and ``GMT``
    already bind; no other alphabetic zone is added, the local
    abbreviations (``BRT``, ``CET``) being read at different
    offsets by different readers and across daylight saving.
    """
    text = re.sub(r"[ \t]+", " ",
                  _outside_comments(value)).strip(" ")
    match = _DATE_TIME.match(text)
    if not match:
        raise ValueError("covered header 'date' is not an "
                         "RFC 5322 date-time")
    day, month, year, hour, minute, second, zone = match.groups()
    day, month = int(day), _MONTHS[month.lower()]
    if len(year) == 2:
        # obs-year, RFC 5322 section 4.3 pivot -- for the
        # two-digit form only.
        year = int(year)
        year += 2000 if year < 50 else 1900
    else:
        year = int(year)
        if year < 100:
            # Round 177: the pivot keyed on value alone, so
            # a four-digit 0099 was read as 1999 and 0000 as
            # 2000 (29 Feb 0000 bound as the leap day of
            # 2000).  Section 3.3's year is 4*DIGIT, 1900 or
            # later; section 4.3's pivot interprets a two-
            # or three-digit year.  A sub-100 value written
            # with four or more digits is therefore read two
            # ways -- pivoted by readers that key on value,
            # literal (or rejected, 0000 naming no year) by
            # readers that key on form -- and the claimed
            # instant splits by nineteen centuries.  A
            # literal old year (1899) has the one reading
            # and still binds as written.
            raise ValueError(
                "covered header 'date' year is written with "
                "four or more digits but below 0100 (the "
                "section 4.3 pivot is for the two-digit form)")

    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    month_days = _MONTH_DAYS[month - 1] + (month == 2 and leap)
    if not 1 <= day <= month_days or year < 1:
        raise ValueError("covered header 'date' names no real "
                         "calendar day")
    if int(hour) > 23 or int(minute) > 59 or \
            (second is not None and int(second) > 60):
        raise ValueError("covered header 'date' time-of-day is "
                         "out of range")
    if zone[0] in "+-" and (int(zone[1:3]) > 23
                            or int(zone[3:5]) > 59):
        raise ValueError("covered header 'date' zone is out of "
                         "range")
    if second is not None and int(second) == 60:
        # Round 169: a leap second must sit where leap
        # seconds sit.  Round 145 admitted second 60 at any
        # time of day, so ``10:00:60 -0300`` bound -- an
        # instant no clock ever showed, readers normalizing
        # it to the next minute, clamping it to :59 or
        # rejecting it in disagreement on the claimed
        # instant.  A leap second is inserted only as
        # 23:59:60 UTC at a month end (RFC 5322 section 3.3
        # admits 60 for that second alone), so convert by
        # the zone: numeric and named zones carry a known
        # offset, a military letter is read as -0000 with
        # the offset unknown (section 4.3) and cannot place
        # the second, so it rejects.  Which month ends
        # actually received one is IERS's table, not the
        # freeze's; the shape is what every reader agrees
        # on, as with the day-of-week spelling.
        offsets = {"UT": 0, "UTC": 0, "GMT": 0, "EST": -300, "EDT": -240,
                   "CST": -360, "CDT": -300, "MST": -420,
                   "MDT": -360, "PST": -480, "PDT": -420}
        if zone[0] in "+-":
            offset = (int(zone[1:3]) * 60 + int(zone[3:5])) * \
                (1 if zone[0] == "+" else -1)
        elif zone.upper() in offsets:
            offset = offsets[zone.upper()]
        else:
            raise ValueError("covered header 'date' leap second "
                             "in a zone of unknown offset")
        utc = int(hour) * 60 + int(minute) - offset
        shift, utc_minute = divmod(utc, 1440)
        month_end = (day == month_days if shift == 0 else
                     day == 1 if shift < 0 else
                     day + 1 == month_days)
        if utc_minute != 23 * 60 + 59 or not month_end:
            raise ValueError("covered header 'date' leap second "
                             "is not 23:59:60 UTC at a month "
                             "end")


_ATEXT = r"[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+"
# id-left: dot-atom-text, or obs-id-left (local-part: dot-joined
# atom / quoted-string words).  id-right: dot-atom-text or a
# domain-literal (no-fold-literal / obs-id-right domain).
_WORD = r"(?:" + _ATEXT + r'|"(?:\\.|[^"\\])*")'
_MSG_ID = (
    r"<" + _WORD + r"(?:\." + _WORD + r")*@(?:"
    + _ATEXT + r"(?:\." + _ATEXT + r")*"
    + r"|\[(?:\\.|[^\[\]\\])+\]"
    + r")>")


def _check_msg_id_field(value: str, field: str) -> None:
    """Round 146: the msg-id fields must carry msg-ids.

    ``Message-ID: abc`` / ``<>`` / ``<a@b> extra`` and
    ``References: abc <a@b>`` bound an identifier claim no
    reader can thread or deduplicate on (RFC 5322 section
    3.6.4: message-id is one msg-id, in-reply-to/references
    are 1*msg-id).  Checked outside comments (CFWS); the bound
    string itself is unchanged.
    """
    text = _outside_comments(value).strip(" \t")
    if not re.fullmatch(
            _MSG_ID + r"(?:[ \t]*" + _MSG_ID + r")"
            + ("{0}" if field == "message-id" else "*"),
            text):
        raise ValueError(f"covered header {field!r} is not "
                         "RFC 5322 msg-id syntax")


def _parse_header_block(block: bytes) -> list:
    """[(lowercased name, raw unfolded value bytes)] in order."""
    if b"\r" in block.replace(b"\r\n", b""):
        raise ValueError("lone CR in header block")
    lines = block.replace(b"\r\n", b"\n").split(b"\n")
    # Round 203, speed only: continuation pieces accumulate in a
    # list and join once.  Concatenating per line copied the whole
    # value per fold, so a 900 KB folded subject was quadratic in
    # its own length; the unfolded bytes are identical.
    fields = []
    for line in lines:
        if line[:1] in (b" ", b"\t"):
            if not fields:
                raise ValueError("continuation line before any field")
            fields[-1][1].append(line.strip(b" \t"))
            continue
        name, sep, value = line.partition(b":")
        if not sep or not name or any(
                not (33 <= b <= 57 or 59 <= b <= 126) for b in name):
            raise ValueError(f"malformed header line {line!r}")
        fields.append((name.decode("ascii").lower(),
                       [value.strip(b" \t")]))
    return [(name, b" ".join(pieces)) for name, pieces in fields]


def _split_multipart(body: bytes, marker: bytes):
    """(part bytes, closing delimiter seen), byte-preserving.

    Round 135's split, found by candidate instead of by line
    (round 208, speed only).  The old form walked every line of
    the body with a regular expression and joined the lines of
    each part back together, at every nesting level: 90 nested
    multiparts around 200,000 empty lines -- a 205 KB message,
    accepted -- took 34 s, because each level re-read every
    line inside it in Python.  A delimiter line must contain
    the marker, so the marker's occurrences (found in C) are
    the only candidates worth reading; a candidate is a
    delimiter exactly when it stands at a line start and what
    follows it is an optional ``--``, optional spaces and tabs,
    and a line ending or the end of the body -- which is what
    "the line, stripped of its ending and trailing whitespace,
    is the marker or the marker plus ``--``" said, read from
    the other end.  Part bytes are the slice between one
    delimiter line and the next, less the one line ending that
    belongs to the delimiter (RFC 2046): the same bytes the
    line join produced, since the lines partitioned that slice.
    Preamble before the first delimiter and epilogue after the
    closing one are discarded, an unterminated last part is not
    a part, and both facts are the caller's to judge, as
    before.  Checked against the line-walking form on 60,000
    fuzzed bodies over five markers (a space inside the
    boundary, a trailing hyphen, regular-expression characters
    included), part bytes and closing flag identical, and on
    the corpus slice's canonical digests.  What this does not
    do is bound the work: nesting still copies the inner body
    once per level, in C now, and no size, depth or part cap is
    invented here -- where acceptance ends is a decision, not
    an optimisation.
    """
    parts, start, pos = [], None, 0
    while True:
        at = body.find(marker, pos)
        if at < 0:
            return parts, False
        if at and body[at - 1:at] not in (b"\r", b"\n"):
            pos = at + 1
            continue
        end = at + len(marker)
        closing = body[end:end + 2] == b"--"
        if closing:
            end += 2
        while body[end:end + 1] in (b" ", b"\t"):
            end += 1
        if body[end:end + 2] == b"\r\n":
            end += 2
        elif body[end:end + 1] in (b"\r", b"\n"):
            end += 1
        elif end != len(body):
            pos = at + 1
            continue
        if start is not None:
            part = body[start:at]
            for ending in (b"\r\n", b"\n", b"\r"):
                if part.endswith(ending):
                    part = part[:-len(ending)]
                    break
            parts.append(part)
        if closing:
            return parts, True
        start = pos = end


def _split_head_body(raw: bytes):
    # The header block ends at the FIRST blank line (round 135).
    # Searching separator spellings in a fixed order instead split
    # LF-headed mail at a later CRLF blank line inside the body, so
    # legitimate mixed-ending mail rejected and the split disagreed
    # with every RFC 5322 parser.  Earliest separator wins; the
    # longest spelling breaks a tie at the same offset.
    best = None
    for sep in (b"\r\n\r\n", b"\n\n", b"\r\n\n", b"\n\r\n"):
        idx = raw.find(sep)
        if idx != -1 and (best is None or idx < best[0]
                          or (idx == best[0]
                              and len(sep) > len(best[1]))):
            best = (idx, sep)
    if best is None:
        raise ValueError("no blank line separating headers from body")
    idx, sep = best
    return raw[:idx], raw[idx + len(sep):]


def _decode_structural_header_value(raw: bytes) -> str:
    """Content-Type / Content-Transfer-Encoding value, as written.

    These are structured fields: RFC 2047 section 5 forbids
    encoded-words in Content-Type parameters and in structured
    field bodies outside a comment or phrase, and RFC 2231 exists
    precisely because encoded-words are not available to parameter
    values.  Decoding one here (round 138: an encoded-word
    ``base64`` transfer encoding, an encoded-word charset) made
    this extractor act on a value every conforming extractor reads
    literally or rejects -- the same presented bytes, two
    extractions.  Structural values are plain ASCII or reject.
    """
    if any(b < 32 and b != 9 or b == 127 for b in raw):
        raise ValueError("header value carries a control character")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("structural MIME header value carries raw "
                         "non-ASCII bytes") from None
    if "=?" in text:
        raise ValueError("encoded-word in a structural MIME header "
                         "value")
    return text


# RFC 2046 section 5.1.1: boundary := 0*69<bchars> bcharsnospace,
# bcharsnospace := DIGIT / ALPHA / "'" / "(" / ")" / "+" / "_" /
# "," / "-" / "." / "/" / ":" / "=" / "?", bchars adds the space.
_BOUNDARY = re.compile(r"^[A-Za-z0-9'()+_,\-./:=? ]{0,69}"
                       r"[A-Za-z0-9'()+_,\-./:=?]$")


def _split_parameters(value: str) -> list:
    """Split on ``;`` outside quoted-strings (round 203).

    The split was naive, so ``name="ata; versao final.pdf"`` -- a
    quoted-string RFC 2045 defines exactly so a semicolon can be
    content -- rejected as a malformed parameter, although the
    same name in a disposition already bound.  Quote-aware
    splitting changes no accepted message: a value that bound
    before carried no quoted semicolon, and an unbalanced quote
    still fails the token/quoted-string check below.
    """
    out, current, in_quote = [], [], False
    for char in value:
        if char == '"':
            in_quote = not in_quote
            current.append(char)
        elif char == ";" and not in_quote:
            out.append("".join(current))
            current = []
        else:
            current.append(char)
    out.append("".join(current))
    return out


def _parse_content_type(value: str):
    parts = _split_parameters(value)
    maintype = parts[0].strip().lower()
    if "/" not in maintype or not all(
            _TOKEN.match(p) for p in maintype.split("/", 1)):
        raise ValueError(f"malformed Content-Type {value!r}")
    params = {}
    for part in parts[1:]:
        if not part.strip():
            continue
        key, sep, val = part.partition("=")
        key, val = key.strip().lower(), val.strip()
        if not sep or not _TOKEN.match(key):
            raise ValueError(f"malformed Content-Type parameter "
                             f"{part!r}")
        if "*" in key and not re.fullmatch(
                r"name\*(?:\d+\*?)?", key):
            # RFC 2231 extended (charset*=...) and continuation
            # (boundary*0=...) parameters (round 138): undefined by
            # the freeze, and ignoring one lets an RFC 2231-aware
            # extractor override the charset/boundary used here.
            # Round 203, the one measured exception: ``name``.
            # The corpus's ordinary desktop shape -- an accented
            # attachment as ``name*=UTF-8''...`` beside
            # ``filename*=UTF-8''...`` -- was 0 of 100 in both
            # formats, the largest compatibility cost FE4.md
            # recorded.  ``name`` decides no extraction: FE3 never
            # bound it in any spelling, so admitting its RFC 2231
            # forms here changes no FE3 triple and opens nothing
            # FE3 had closed, while FE4 decodes, checks and binds
            # it with the disposition's own decoder and still
            # rejects a name and a filename that disagree.  Every
            # parameter that decides how bytes are read --
            # charset, boundary, format, any other -- keeps the
            # round-138 rejection in extended and continuation
            # form alike.
            raise ValueError(f"RFC 2231 Content-Type parameter "
                             f"{key!r} is not in the frozen set")
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
            if '"' in val or "\\" in val:
                # A quoted-pair another extractor unescapes to a
                # different value; the freeze defines no escapes.
                raise ValueError(f"malformed quoted Content-Type "
                                 f"parameter {part!r}")
        elif not _TOKEN.match(val):
            # RFC 2045 parameter values are token / quoted-string.
            # Anything else -- a space, a comment, ``@`` -- is read
            # as a shorter token, a comment, or an error by other
            # extractors (round 138: unquoted ``boundary=B C`` and
            # ``boundary=B (x)`` split parts on a marker no other
            # extractor would use).
            raise ValueError(f"malformed Content-Type parameter "
                             f"value {part!r}")
        if key in params:
            raise ValueError(f"duplicate Content-Type parameter "
                             f"{key!r}")
        params[key] = val
    return maintype, params


def _transfer_decode(data: bytes, encoding: str) -> bytes:
    encoding = encoding.strip().lower()
    if encoding == "base64":
        compact = b"".join(data.split())
        try:
            return base64.b64decode(compact, validate=True)
        except binascii.Error as exc:
            raise ValueError(f"base64 body does not validate: "
                             f"{exc}") from exc
    if encoding == "quoted-printable":
        # Strict escapes (round 136): quopri passes =ZZ through
        # literally and drops a trailing bare =, losing bytes;
        # decoders disagree on both, which is the ambiguity the
        # freeze removes.  Every = must open =XX or a soft break.
        if re.search(rb"=(?![0-9A-Fa-f]{2}|\r\n|\n)", data):
            raise ValueError("quoted-printable body carries a "
                             "malformed escape")
        return quopri.decodestring(data)
    if encoding in ("7bit", "8bit") and b"\x00" in data:
        # Round 193: RFC 2045 sections 2.7/2.8 forbid NULs
        # in 7bit and 8bit data alike; only binary (2.9)
        # allows any octet sequence.  The labels were
        # checked only for high bits, so "a NUL b" bound
        # under 7bit, 8bit and the 7bit default, while a
        # transport or reader honouring the label strips,
        # truncates at or rejects the NUL -- the hash
        # binding bytes past a point the exhibit may not
        # reach.  The CR/LF half of those definitions is
        # deliberately not enforced here: this freeze
        # accepts LF line endings throughout, one reading
        # every verifier shares.  Binary, base64 and
        # quoted-printable leaves keep binding a decoded
        # NUL as raw attachment bytes.
        raise ValueError(f"{encoding} body carries a NUL "
                         "(RFC 2045 sections 2.7/2.8)")
    if encoding == "7bit":
        if any(b > 127 for b in data):
            raise ValueError("7bit body carries non-ASCII bytes")
        return data
    if encoding in ("8bit", "binary"):
        return data
    raise ValueError(f"transfer encoding {encoding!r} is not in "
                     "the frozen set")


def _leaves(fields: list, body: bytes, depth: int = 0,
            attached: bool = False,
            default_type: str = "text/plain") -> list:
    """[(content_type, params, transfer-decoded bytes,
    attachment-marked)] in order."""
    ctype = cte = version = None
    dispositions = set()
    for name, value in fields:
        if name == "mime-version":
            if version is not None:
                raise ValueError("duplicate MIME-Version")
            version = _decode_structural_header_value(value)
        elif name == "content-type":
            if ctype is not None:
                raise ValueError("duplicate Content-Type")
            ctype = _decode_structural_header_value(value)
        elif name == "content-transfer-encoding":
            if cte is not None:
                raise ValueError("duplicate "
                                 "Content-Transfer-Encoding")
            cte = _decode_structural_header_value(value)
        elif name == "content-disposition":
            # Round 175: only the disposition type is read
            # (the segment before the first ";"); parameters
            # such as filename are unbound part metadata
            # (round 136) and are not decoded, so a raw
            # non-ASCII filename never rejects.  Comments
            # are CFWS and ignored.  A type segment that is
            # not plain ASCII is not "inline".
            segment = value.split(b";", 1)[0]
            try:
                dtype = _outside_comments(
                    segment.decode("ascii")).strip().lower()
            except UnicodeDecodeError:
                dtype = ""
            dispositions.add(dtype)
    if len(dispositions) > 1:
        # Two disposition types on one entity: readers pick
        # the first, the last, or reject -- whether the part
        # is exhibited as body or attachment is ambiguous.
        raise ValueError("conflicting Content-Disposition "
                         "types on one entity")
    # RFC 2183: "inline" is displayed automatically (2.1);
    # "attachment" is separate from the main body and shown
    # only on user action (2.2); an unrecognized type is
    # treated as attachment (2.8); a multipart's disposition
    # applies to the whole (2.9), hence the inherited flag.
    attached = attached or bool(
        dispositions and dispositions != {"inline"})
    if version is not None:
        # Round 174: MIME-Version, when present, must assert
        # 1.0.  The field was ignored, so "MIME-Version:
        # banana", "2.0" and a duplicated field bound while
        # this extractor parsed the entity as MIME 1.0 --
        # although RFC 2045 section 4 makes the field the
        # assertion of MIME conformance, verbatim "1.0", and
        # says a value other than 1.0 cannot be assumed to
        # conform: a reader honouring it exhibits the raw
        # body (boundaries and all) where the hash binds the
        # extracted leaves.  Comments are ignored, as
        # section 4 instructs ("1.(comment)0" is 1.0), but
        # they must terminate.  Absence still binds as
        # before: the freeze reads a headerless entity as
        # text/plain, and requiring the field would make
        # legacy plain mail unhashable for no ambiguity --
        # it is the false assertion, not the missing one,
        # that splits readers.
        # Round 176: this counter must not reuse the name
        # ``depth`` -- round 174 did, resetting the nesting
        # depth parameter to 0 at every entity carrying
        # MIME-Version, so a message nested 101+ multiparts
        # deep bound when each level asserted 1.0 and one
        # nested ~1500 deep crashed with RecursionError,
        # exactly what the round 171 cap exists to prevent.
        comment_depth = 0
        for char in version:
            if char == "(":
                comment_depth += 1
            elif char == ")":
                comment_depth -= 1
                if comment_depth < 0:
                    break
        if comment_depth != 0 or "".join(
                _outside_comments(version).split()) != "1.0":
            raise ValueError(
                f"MIME-Version {version.strip()!r} is not 1.0")
    # Round 178: the default type of a headerless entity is
    # the parent's to say.  It was always text/plain, so a
    # headerless part of a multipart/digest -- an
    # encapsulated message -- bound as the body while the
    # explicit text/plain part after it bound as attachment
    # bytes, and a base64 label on it decoded.  RFC 2046
    # section 5.1.5 changes a digest part's default
    # Content-Type from text/plain to message/rfc822, so a
    # conforming reader exhibits the encapsulated message
    # and takes the explicit plain part as the body; and
    # the identity-encoding check below (RFC 2045 section
    # 6.4) never saw the message/* type it governs.  The
    # caller passes the default for its direct parts;
    # anywhere but a digest it stays text/plain.
    maintype, params = (_parse_content_type(ctype) if ctype
                        else (default_type, {}))
    if maintype == "message/external-body":
        # Round 181: the entity is a reference, not data.
        # It bound as attachment bytes over its encapsulated
        # headers while the parameters naming the data --
        # access-type, URL (RFC 2017), name, site, server --
        # are unbound part metadata (round 136): flipping
        # the URL from a "denied" text to an "approved" one
        # changed what a retrieving reader exhibits under
        # an unchanged hash, and the exhibited data was
        # never in the presented bytes at all, let alone
        # bound by it.  RFC 2046 section 5.2.3 defines the
        # subtype exactly so: the actual body data are not
        # included, but merely referenced, the parameters
        # describing the access mechanism.  The freeze binds
        # presented bytes; a target outside them -- mutable
        # even at a fixed address -- has no frozen form, so
        # the entity rejects at any nesting depth, marked
        # attachment or not (user action retrieves the same
        # unbound data).  Self-contained message/* leaves
        # (message/rfc822, message/global,
        # message/delivery-status) bind as attachment bytes
        # as before: their content is the presented bytes,
        # and flipping anything inside them moves the hash.
        raise ValueError(
            "message/external-body entity references data "
            "outside the message: the exhibited content is "
            "named by unbound parameters and is not in the "
            "presented bytes, so nothing binds it")
    if maintype == "message/partial":
        # Round 182: the entity is a fragment, not a
        # message.  It bound as attachment bytes over the
        # fragment alone while the parameters placing it --
        # id, number, total -- are unbound part metadata
        # (round 136): flipping them moved the same bytes
        # from fragment 1 of one message to fragment 2 of
        # another under an unchanged hash, and the other
        # fragments a reassembling reader exhibits were
        # never in the presented bytes at all.  RFC 2046
        # section 5.2.2 defines the subtype exactly so:
        # large entities delivered as several separate
        # pieces of mail, automatically reassembled by the
        # receiving agent, id matching the fragments
        # together, number placing this one, total (required
        # on the final fragment) saying when the set is
        # complete; section 5.2.2.1 reassembly even rewrites
        # the header set from the enclosing messages.  The
        # freeze binds one presented message whole; a piece
        # whose completion lies outside it -- a nominal
        # 1-of-1 included, whose reassembly still rewrites
        # headers the hash does not bind -- has no frozen
        # form, so the entity rejects at any nesting depth,
        # marked attachment or not.  Self-contained
        # message/* leaves (message/rfc822, message/global,
        # message/delivery-status) bind as attachment bytes
        # as before, and id/number/total parameters on any
        # other type bind as the unknown parameters they
        # are.
        raise ValueError(
            "message/partial entity is a fragment of a "
            "message held elsewhere: the parameters placing "
            "it are unbound and the remaining fragments are "
            "not in the presented bytes, so nothing binds "
            "the reassembled message")
    if maintype == "multipart/report":
        # Round 183: the entity is an administrative
        # report, not ordinary mail.  It bound like a
        # mixed -- human part as the body, machine part
        # as attachment bytes -- while the required
        # report-type parameter is unbound part metadata
        # (round 136): flipping it from delivery-status
        # to disposition-notification or feedback-report
        # re-labelled a delivery failure as a read
        # receipt or an abuse report under an unchanged
        # hash, the second part's own type being unbound
        # metadata too, so the pair flips together
        # unseen.  RFC 6522 section 3 requires
        # report-type, makes it identify the type of
        # report and the subtype of the second part, and
        # fixes the roles in order -- human-readable,
        # machine-parsable account of the reported
        # handling event, optionally the returned
        # message -- labels mail programs act on
        # automatically.  The freeze binds a body and
        # attachment bytes, not those role labels, so the
        # entity rejects at any nesting depth, marked
        # attachment or not, with or without the
        # parameter (without it readers guess the type
        # from the second part or treat it as mixed).
        # A message/delivery-status leaf in a mixed binds
        # as attachment bytes as before, and report-type
        # on any other multipart binds as the unknown
        # parameter it is.
        raise ValueError(
            "multipart/report entity is an administrative "
            "report: its report-type parameter and part "
            "roles are unbound, so the same bytes re-label "
            "as a different report under an unchanged hash")
    if maintype in ("multipart/signed",
                    "multipart/encrypted"):
        # Round 185: the entity is a security multipart,
        # not ordinary mail.  A multipart/signed bound
        # like a mixed -- signed text as the body,
        # signature bytes as attachment bytes -- while
        # its required protocol and micalg parameters are
        # unbound part metadata (round 136): flipping
        # them from application/pgp-signature/pgp-sha256
        # to application/pkcs7-signature/sha-256, or the
        # digest alone to pgp-sha1, re-labelled which
        # security protocol and digest a reader verifies
        # the same bytes under, the signature part's own
        # type being unbound metadata too, so the set
        # flips together unseen (probe before the fix:
        # identical triple all three ways).  A
        # multipart/encrypted nested beside a plain body
        # bound its control part and ciphertext as
        # attachment bytes while flipping protocol
        # re-labelled the decryption the same way, and
        # the plaintext a key-holding reader exhibits
        # was never in the presented bytes at all.  RFC
        # 1847 section 2 gives each subtype exactly two
        # parts -- protected data and control information
        # whose type and contents the required protocol
        # parameter determines, control second for
        # signed and first for encrypted -- and section
        # 2.1 also requires micalg, the second part
        # labelled according to protocol.  The freeze
        # binds a body and attachment bytes, not
        # security-protocol labels a mail program
        # verifies or decrypts by, so either entity
        # rejects at any nesting depth, marked
        # attachment or not, with or without the
        # parameters (without them readers guess the
        # protocol from the control part or treat the
        # entity as mixed).  A signature or ciphertext
        # leaf in a mixed binds as attachment bytes as
        # before, its content being the presented bytes,
        # and protocol/micalg on any other multipart,
        # where RFC 1847 gives them no meaning, bind as
        # the unknown parameters they are.  Honest cost,
        # recorded: clear-signed mail has no FE3 form
        # until a future freeze binds the security
        # metadata -- binding it here would move hash
        # inputs under the same tag.
        raise ValueError(
            f"{maintype} entity is a security multipart: "
            "its protocol/micalg parameters and control-"
            "part role are unbound, so the same bytes "
            "re-label under a different security protocol "
            "or digest under an unchanged hash")
    if maintype == "multipart/form-data":
        # Round 186: the entity is a form, not ordinary
        # mail.  Nested beside a plain body it bound its
        # field values as attachment bytes in order,
        # while each part's required name disposition
        # parameter -- the field name a form reader keys
        # the value by -- is unbound part metadata
        # (round 136): swapping the names approved and
        # rejected between the values 100 and 999999
        # inverted which field each value fills under an
        # unchanged hash (probe before the fix: identical
        # triple both ways), and flipping a file part's
        # filename re-labelled the upload the same way.
        # At top level the entity already rejected for
        # want of a body -- form-data is an unrecognized
        # disposition, read as attachment (round 175) --
        # but nesting beside a plain part slipped it
        # past that guard.  RFC 7578 section 4.2 requires
        # each part to carry a form-data disposition with
        # a name parameter identifying the field, section
        # 4.3 adds filename for file fields, and section
        # 4.6 reserves the field name _charset_ to declare
        # the charset the other values are read in, so one
        # unbound name can re-read every value.  The
        # freeze binds a body and attachment bytes, not
        # field names, so the entity rejects at any
        # nesting depth, marked attachment or not.  A
        # name parameter on any other multipart, where
        # RFC 7578 gives it no meaning, binds as the
        # unknown parameter it is.  Honest cost, recorded:
        # form submissions forwarded as mail have no FE3
        # form until a future freeze binds the field
        # metadata -- binding it here would move hash
        # inputs under the same tag.
        raise ValueError(
            "multipart/form-data entity is a form: its "
            "field names are unbound, so the same values "
            "fill different fields under an unchanged "
            "hash")
    if maintype == "multipart/voice-message":
        # Round 187: the entity is a voice message, not
        # ordinary mail.  Nested beside a plain body it
        # bound its audio parts as attachment bytes in
        # order, while each part's voice disposition
        # parameter -- the role a voice reader separates
        # the parts by -- is unbound part metadata
        # (round 136): swapping Originator-Spoken-Name
        # and Voice-Message between two audio parts
        # re-labelled the spoken name as the primary
        # message and the message as the name under an
        # unchanged hash (probe before the fix:
        # identical triple and hash both ways, and with
        # Spoken-Subject/Voice-Message-Notification),
        # and dropping the entity's required version
        # parameter, which reads as the earlier
        # profile, changed the claimed profile the same
        # way.  At top level an audio-only entity
        # already rejected for want of a body, but
        # nesting beside a plain part -- or carrying a
        # text/plain part a voice reader may drop
        # (section 4.5.4) -- slipped it past that
        # guard.  RFC 3801 section 4.3.2 requires the
        # disposition field to allow the parsable
        # identification of the parts and defines the
        # voice values (Voice-Message,
        # Voice-Message-Notification,
        # Originator-Spoken-Name,
        # Recipient-Spoken-Name, Spoken-Subject),
        # section 4.4.1 requires version and makes a
        # conforming reader separate the spoken name
        # and subject from the message, and section
        # 16.2 makes an absent version the earlier
        # profile, whose positional identification
        # differs.  The freeze binds a body and
        # attachment bytes, not voice roles, so the
        # entity rejects at any nesting depth, marked
        # attachment or not, with or without version.
        # An audio leaf in a mixed binds as attachment
        # bytes as before, and a version parameter on
        # any other multipart, where RFC 3801 gives it
        # no meaning, binds as the unknown parameter
        # it is.  Honest cost, recorded: voice messages
        # forwarded as mail have no FE3 form until a
        # future freeze binds the voice role metadata
        # -- binding it here would move hash inputs
        # under the same tag.
        raise ValueError(
            "multipart/voice-message entity is a voice "
            "message: its voice roles and version are "
            "unbound, so the same audio re-labels as a "
            "different part of the message under an "
            "unchanged hash")
    if maintype == "multipart/multilingual":
        # Round 188: the entity offers one message in
        # several languages, and the reader exhibits
        # exactly one version.  The preface bound as
        # the body -- the part RFC 8255 section 3.1
        # says a conforming reader ignores, a fallback
        # for non-conforming ones -- and the language
        # parts as attachment bytes in order, while
        # each part's Content-Language field, the
        # label selection turns on, is unbound part
        # metadata (round 136): swapping en and pt
        # between two versions changed which one a
        # reader of either language is shown under an
        # unchanged hash (probe before the fix:
        # identical triple both ways), and marking a
        # part zxx re-labelled it the
        # language-independent fallback (section 3.3)
        # the same way; Content-Translation-Type,
        # which section 2 also lets selection turn
        # on, is unbound too.  Section 3.2 requires
        # every language part to carry
        # Content-Language and section 4 has the
        # reader exhibit the single best match, so
        # the bound body is a part no conforming
        # reader exhibits and the exhibited version
        # is chosen by labels the hash cannot see.
        # The freeze binds a body and attachment
        # bytes, not language labels, so the entity
        # rejects at any nesting depth, marked
        # attachment or not.  A Content-Language field
        # on an ordinary part binds as before, its
        # content being the presented bytes.  Honest
        # cost, recorded: multilingual mail has no
        # FE3 form until a future freeze binds the
        # language metadata -- binding it here would
        # move hash inputs under the same tag.
        raise ValueError(
            "multipart/multilingual entity is one "
            "message in several languages: its "
            "Content-Language labels are unbound, so "
            "the same versions exhibit differently "
            "under an unchanged hash")
    if maintype == "multipart/byteranges":
        # Round 189: the entity is fragments of one
        # representation, placed by labels.  Nested
        # beside a plain body it bound its range parts
        # as attachment bytes in order -- at top level
        # the first range even bound as the body --
        # while each part's Content-Range field, the
        # placement a reassembling reader splices the
        # part into the selected representation by, is
        # unbound part metadata (round 136): swapping
        # bytes 0-7/16 and bytes 8-15/16 between two
        # parts inverted which half of the
        # representation each fills under an unchanged
        # hash (probe before the fix: identical triple
        # both ways), and the complete length naming
        # the whole they are fragments of -- a whole
        # never in the presented bytes -- was unbound
        # the same way.  RFC 9110 section 15.3.7.2
        # requires a Content-Range field in the header
        # area of each body part corresponding to the
        # range enclosed in that part, and section
        # 14.4 makes the field state where the enclosed
        # octets sit in the selected representation and
        # the complete length of that representation,
        # so part order alone does not place a part:
        # the label does.  The freeze binds a body and
        # attachment bytes, not range placements, so
        # the entity rejects at any nesting depth,
        # marked attachment or not.  A Content-Range
        # field on an ordinary part binds as before,
        # its content being the presented bytes.
        # Honest cost, recorded: a ranged response
        # forwarded as mail has no FE3 form until a
        # future freeze binds the range metadata --
        # binding it here would move hash inputs under
        # the same tag.
        raise ValueError(
            "multipart/byteranges entity is fragments of "
            "one representation: its Content-Range "
            "placements are unbound, so the same parts "
            "reassemble differently under an unchanged "
            "hash")
    if maintype == "multipart/appledouble":
        # Round 190: the entity is one two-fork file,
        # reassembled by role labels.  Nested beside a
        # plain body it bound its two parts as
        # attachment bytes in order -- at top level a
        # text/plain data fork even bound as the body
        # -- while which part is the header carrying
        # the resource fork and which is the data fork
        # is said by each part's own type, unbound part
        # metadata (round 136): swapping
        # application/applefile and
        # application/octet-stream between the parts
        # re-labelled the resource header as the
        # file's data and the data as its header under
        # an unchanged hash (probe before the fix:
        # identical triple both ways), and flipping
        # the entity's name parameter re-named the
        # reassembled file the same way.  RFC 1740
        # section 4 divides the file into exactly
        # those two parts -- a header including the
        # resource fork and desktop information, and
        # a data fork -- allows only two sub-parts,
        # sends the header as application/applefile
        # and the data fork as whatever best describes
        # it, and section 2b gives the entity an
        # optional name parameter.  The freeze binds a
        # body and attachment bytes, not fork roles a
        # reader reassembles one file by, so the
        # entity rejects at any nesting depth, marked
        # attachment or not.  An application/applefile
        # leaf in a mixed binds as before, its content
        # being the presented bytes.  Honest cost,
        # recorded: a two-fork file sent as mail has
        # no FE3 form until a future freeze binds the
        # fork metadata -- binding it here would move
        # hash inputs under the same tag.
        raise ValueError(
            "multipart/appledouble entity is one "
            "two-fork file: its fork roles are unbound, "
            "so the same parts reassemble differently "
            "under an unchanged hash")
    if maintype == "multipart/x-mixed-replace":
        # Round 191: the entity is a replacement stream,
        # not a set of co-present parts.  At top level
        # the first text/plain part bound as the body
        # and the second as attachment bytes -- although
        # each part replaces the previous one in the
        # rendering (the de facto server-push type the
        # HTML Standard loads by navigating to each
        # additional part with history handling
        # "replace"), so the exhibited text is the last
        # part and the bound body is a version no
        # conforming reader still exhibits: the round
        # 179 exhibit defect through replacement order.
        # Nested beside a plain body it bound its parts
        # as attachment bytes in order, exhibiting the
        # superseded parts as co-present attachments a
        # replacement reader discards (probe before the
        # fix: top level bound "approved" as the body
        # with "rejected" as an attachment).  The
        # freeze binds a body and attachment bytes, not
        # a stream whose earlier parts are withdrawn,
        # so the entity rejects at any nesting depth,
        # marked attachment or not.  A
        # multipart/x-mixed-replace leaf's parts in a
        # mixed bind as before when presented as the
        # ordinary parts they then are.  Honest cost,
        # recorded: a replacement stream forwarded as
        # mail has no FE3 form until a future freeze
        # binds replacement semantics -- binding it
        # here would move hash inputs under the same
        # tag.
        raise ValueError(
            "multipart/x-mixed-replace entity is a "
            "replacement stream: each part replaces the "
            "previous, so the exhibited part is the "
            "last, not the first text/plain leaf the "
            "freeze would bind as the body")
    if maintype == "multipart/header-set":
        # Round 192: the entity is a descriptor plus the
        # data it describes, not co-present parts.  At
        # top level the first text/plain part bound as
        # the body and the second as attachment bytes --
        # although the first sub-part is the header
        # providing descriptive information about the
        # remaining sub-parts, and the user data after
        # it is what an aware processor processes, even
        # without understanding the header (the
        # IANA-registered subtype's specification, an
        # expired 1993 Internet-Draft, never an RFC):
        # the bound body was the descriptor, not the
        # data.  Nested beside a plain body it bound
        # descriptor and data as attachment bytes in
        # order, while the descriptor's own type --
        # which says how the following data is to be
        # read -- is unbound part metadata (round 136),
        # so swapping the descriptor and data types
        # re-labelled which bytes describe and which
        # are described under an unchanged hash (probe
        # before the fix: identical triple both ways,
        # and top level bound "DESCRIPTOR" as the body
        # with "USERDATA" as an attachment).  The
        # freeze binds a body and attachment bytes, not
        # a descriptor/data split it cannot label, so
        # the entity rejects at any nesting depth,
        # marked attachment or not.  The same bytes as
        # ordinary parts of a mixed bind as before,
        # their order being the presentation order.
        # Honest cost, recorded: a header set forwarded
        # as mail has no FE3 form until a future freeze
        # binds the descriptor metadata -- binding it
        # here would move hash inputs under the same
        # tag.
        raise ValueError(
            "multipart/header-set entity is a descriptor "
            "plus the data it describes: its first part "
            "is header information, not the body, and "
            "the descriptor type is unbound, so the same "
            "bytes re-label which part describes and "
            "which is described under an unchanged hash")
    if maintype.startswith(("multipart/", "message/")):
        # Identity encodings only (round 136, RFC 2045 section
        # 6.4): a base64/quoted-printable label on a multipart or
        # message entity was silently ignored here while another
        # extractor would decode the entity first, yielding
        # different leaves for the same presented bytes.
        if cte is not None and cte.strip().lower() not in (
                "7bit", "8bit", "binary"):
            raise ValueError(
                f"transfer encoding {cte!r} on {maintype} is not "
                "an identity encoding")
    if maintype.startswith("multipart/"):
        if depth >= 100:
            # Round 171: nesting must fit a deterministic cap.
            # Unbounded recursion crashed on a message nested
            # ~1500 multiparts deep (RecursionError, not the
            # ValueError rejection the freeze promises), at a
            # depth set by the caller's stack -- one verifier
            # binding what kills another.  100 levels is far
            # beyond real mail (mixed/alternative/related nest
            # a handful) and the same for every reader.
            raise ValueError("multipart nesting deeper than "
                             "100 levels")
        if maintype == "multipart/related" and "start" in params:
            # Round 180: a related entity's root is not
            # necessarily its first part.  The start parameter
            # was ignored, so start naming the second
            # text/plain part bound the first as the body and
            # the second as attachment bytes -- although
            # RFC 2387 section 3.2 makes start the content-ID
            # of the compound object's root, the part a reader
            # exhibits, the first part being the root only by
            # default when start is absent.  And neither the
            # parameter nor the parts' Content-ID fields are
            # bound by the hash (unbound part metadata, round
            # 136), so a presenter could flip start from the
            # first part to the second and change the
            # exhibited root under an unchanged hash -- the
            # round 175/178/179 exhibit defect, arriving
            # through root selection.  Any start rejects, even
            # one naming the first part: that flip is exactly
            # what the hash cannot see.  A related entity
            # without start binds as before (root by default,
            # first part, the order the freeze binds), as do
            # type/start-info parameters and a start parameter
            # on any other multipart, where RFC 2387 gives it
            # no meaning.
            raise ValueError(
                "multipart/related carries a start parameter: "
                "the exhibited root is the part it names, not "
                "the first text/plain leaf, and the parameter "
                "is unbound, so no unambiguous body")
        boundary = params.get("boundary")
        if not boundary:
            raise ValueError("multipart without a boundary")
        if not _BOUNDARY.match(boundary):
            # Round 138: any ASCII string used to serve as the
            # marker, so a boundary outside the RFC 2046 grammar
            # (71 characters, ``@``, a trailing space) split parts
            # here while other extractors truncate, strip, or
            # reject it -- two part structures for one message.
            raise ValueError("multipart boundary outside the "
                             "RFC 2046 grammar (1-70 bchars, not "
                             "ending in a space)")
        marker = b"--" + boundary.encode("ascii", "strict")
        # Byte-preserving split (round 135): normalizing CRLF to LF
        # before splitting rewrote binary attachment bytes, so an
        # attachment differing only in CRLF vs LF hashed the same
        # although the freeze binds attachments over raw bytes.
        # Scan the original bytes; the one line ending before a
        # delimiter belongs to the delimiter (RFC 2046),
        # everything else is preserved exactly.
        leaves, closed = _split_multipart(body, marker)
        if not closed:
            # Round 137: a multipart body with no closing
            # delimiter silently dropped its last part, so the
            # truncated presentation hashed exactly like the
            # shorter message without that part -- while other
            # extractors include the unterminated part or reject.
            # Truncation is ambiguity; it rejects.
            raise ValueError("multipart without a closing "
                             "boundary delimiter")
        if not leaves:
            raise ValueError("multipart with no parts")
        out, plain_parts = [], 0
        for part in leaves:
            if part.startswith(b"\r\n"):
                head, part_body = b"", part[2:]
            elif part[:1] in (b"\n", b"\r"):
                head, part_body = b"", part[1:]
            else:
                head, part_body = _split_head_body(part)
            part_leaves = _leaves(
                _parse_header_block(head) if head else [], part_body,
                depth + 1, attached,
                "message/rfc822" if maintype == "multipart/digest"
                else "text/plain")
            if any(leaf[0] == "text/plain" and not leaf[3]
                   for leaf in part_leaves):
                plain_parts += 1
            out.extend(part_leaves)
        if maintype == "multipart/parallel" and plain_parts > 1:
            # Round 184: a parallel entity has no first body.
            # Two text/plain parts bound the first as the body
            # and the second as attachment bytes, and swapping
            # them swapped the bound body -- although RFC 2046
            # section 5.1.6 intends the parts to be viewed
            # simultaneously and makes their order not
            # significant: the exhibit is the same co-equal
            # pair either way, so which text is "the body" is
            # an accident of presentation order, not a reading
            # conforming readers share, and one exhibit had
            # two hashes.  Counted per direct part, and
            # attachment-marked plain leaves do not compete,
            # as in round 179: a single plain part binds, two
            # plain parts of a mixed bind (their order is the
            # presentation order), one parallel part that is
            # itself a mixed of two plain leaves binds, and a
            # later plain part marked attachment binds as
            # attachment bytes as before.
            raise ValueError(
                "multipart/parallel carries more than one "
                "part with a text/plain leaf: the parts are "
                "viewed simultaneously and their order is "
                "not significant, so no unambiguous body")
        if maintype == "multipart/alternative" and plain_parts > 1:
            # Round 179: an alternative offers one body, not
            # two.  The first text/plain leaf bound as the
            # body and a second text/plain part of the same
            # multipart/alternative as attachment bytes --
            # although RFC 2046 section 5.1.4 orders the
            # parts in increasing order of preference, the
            # preferred format last, and tells receiving
            # agents to display the last format they can:
            # for two parts of the same type that is the
            # second plain text, so the exhibit shows the
            # text the hash binds as an attachment and the
            # bound body is the version no conforming reader
            # exhibits.  Which text is the body is therefore
            # ambiguous between readers, the round 175/178
            # defect through preference order, and it rejects
            # rather than binding either reading.  Counted
            # per direct part (a part carrying a plain leaf
            # in its subtree is one competing version), and
            # attachment-marked plain leaves do not compete:
            # plain+html and html+plain bind as the freeze
            # has always bound them, a mixed with two plain
            # parts binds, one alternative part that is
            # itself a mixed of two plain leaves binds, and
            # a later plain part marked attachment binds as
            # attachment bytes as before.
            raise ValueError(
                "multipart/alternative carries more than one "
                "part with a text/plain leaf: the preferred "
                "(last) version is not the first text/plain "
                "leaf, so no unambiguous body")
        return out
    decoded = _transfer_decode(body, cte or "7bit")
    return [(maintype, params, decoded, attached)]


def canonicalize_mail(raw: bytes):
    """Raw message bytes -> (body str, covered headers, attachments).

    The triple feeds ``merkle_demo.message_hash`` unchanged.  Raises
    ValueError on anything the freeze does not define.
    """
    if not isinstance(raw, bytes):
        raise ValueError("raw message must be bytes")
    # Round 170: a line must fit.  Rounds 160-169 checked the
    # covered claims' shape and size but never the physical
    # line carrying them, so a 999-octet header line and a
    # 999-octet body line bound -- although RFC 5322 section
    # 2.1.1 forbids any line over 998 characters excluding
    # the CRLF (folding exists to keep header lines inside
    # it, and section 3.5 text is lines of at most 998).
    # Readers and transports truncate, wrap or reject such a
    # line in disagreement on the claim it carries: the
    # exhibit-is-not-the-bound-string defect at the line
    # boundary, as round 168 was at the mailbox boundary.
    # Measured as transmitted, CRLF or LF ending excluded (a
    # lone CR is content, not a line ending, in this freeze);
    # exactly 998 binds, and a folded header binds however
    # long the unfolded value, each physical line fitting.
    for line in raw.split(b"\n"):
        if len(line[:-1] if line.endswith(b"\r") else line) > 998:
            raise ValueError("message line exceeds 998 octets "
                             "(RFC 5322 section 2.1.1)")
    head, body = _split_head_body(raw)
    fields = _parse_header_block(head)
    headers = {}
    for name, value in fields:
        if name not in COVERED_HEADERS:
            continue
        if name in headers:
            raise ValueError(f"covered header {name!r} appears "
                             "more than once")
        headers[name] = _decode_header_value(value, name)
        if name != "subject" and not _outside_comments(
                headers[name]).strip(" \t"):
            # Round 141: present-but-empty satisfied "required"
            # while binding '' as the author/date claim; RFC 5322
            # admits empty only for Subject (*text).  Checked
            # after decoding, so an encoded-word decoding to
            # whitespace alone rejects the same way.  Round 143:
            # comment-only is empty too -- a comment is CFWS, not
            # a mailbox/date/msg-id, so From: (nobody) bound a
            # non-empty string with no author claim in it.
            raise ValueError(f"covered header {name!r} is present "
                             "but empty")
        if name in ("from", "to", "cc"):
            # Round 144: a phrase alone (From: Alice, From: "")
            # is a display name with no addr-spec -- no author
            # or recipient claim for the hash to bind.
            _check_address_field(value, name)
        if name == "date":
            # Round 145: Date: garbage bound a required time
            # claim no reader can read as an instant.
            _check_date_field(headers[name])
        if name in ("message-id", "in-reply-to", "references"):
            # Round 146: Message-ID: abc bound an identifier
            # claim no reader can thread on.
            _check_msg_id_field(headers[name], name)
    for required in REQUIRED_HEADERS:
        if required not in headers:
            raise ValueError(f"required covered header {required!r} "
                             "is missing")
    leaves = _leaves(fields, body)
    body_text, attachments = None, []
    for maintype, params, data, attached in leaves:
        if maintype == "text/plain" and params.get(
                "format", "").lower() == "flowed":
            # Round 172: format=flowed (RFC 3676) re-reads the
            # body.  The parameter was ignored, so a flowed
            # leaf bound exactly as the same bytes labelled
            # fixed, although a flowed reader joins soft
            # breaks (SP before CRLF), strips space-stuffing
            # and, under delsp=yes, deletes that space --
            # exhibiting "approved and paid" as one line
            # where the hash binds two.  The freeze defines
            # no unflowing; like HTML-only mail, a form it
            # does not define rejects rather than binding the
            # other reading.  Any text/plain leaf counts,
            # body or attachment: either is exhibited as
            # text.  format=fixed, the RFC 3676 default,
            # binds as before, as does an unrecognized
            # value, which section 4 reads as fixed.
            raise ValueError(
                "text/plain format parameter "
                f"{params['format']!r} is not in the frozen "
                "set (format=flowed has no frozen form)")
        if (maintype == "text/plain" and body_text is None
                and attached):
            # Round 175: the body candidate is marked an
            # attachment (its own Content-Disposition, an
            # unrecognized disposition type read as
            # attachment, or an enclosing multipart's).
            # It bound as the body while the inline part
            # after it bound as attachment bytes; a reader
            # honouring RFC 2183 exhibits that other part
            # as the body and this one only on user action.
            # Which text is the body is ambiguous between
            # readers, so it rejects rather than binding
            # either reading.  An attachment-marked leaf
            # after the body is attachment bytes either
            # way and binds as before.
            raise ValueError(
                "first text/plain leaf is marked "
                "Content-Disposition attachment (or an "
                "unrecognized disposition, read as "
                "attachment): no unambiguous body")
        if maintype == "text/plain" and body_text is None:
            text = _decode_charset(data,
                                   params.get("charset", "us-ascii"))
            body_text = unicodedata.normalize("NFC", text)
            if body_text.startswith("\ufeff"):
                # Round 203: one leading byte-order mark is a
                # signature, not content.  Unicode defines U+FEFF
                # at the start of a stream as the mark of its
                # encoding, readers strip it, and ordinary
                # producers emit it; the corpus class was 0 of 40
                # for a character no reader exhibits.  Exactly one
                # is stripped, here and nowhere else: a second
                # mark, or one anywhere inside the body, still
                # rejects below as invisible format, so the mark
                # cannot become a hidden alphabet, and a body with
                # and without its signature -- one exhibit -- now
                # hashes one way, which is canonicalization's job.
                body_text = body_text[1:]
            # Round 203, speed only, as in _checked_header_text:
            # per-character predicates judged on the distinct
            # characters, same booleans, same reasons, same order.
            distinct = set(body_text)
            # Round 154: display-rewriting controls in the body.
            # Rounds 142-153 closed this defect in covered
            # headers, but the body -- the main exhibit -- still
            # bound ESC sequences (a terminal exhibit erases or
            # recolors the text before them: "approved<ESC>[2K
            # denied" exhibits as "denied"), backspace overstrike
            # ("approved<BS x8>denied" exhibits overwritten), and
            # NUL/BEL/DEL/C1 controls readers strip or replace.
            # The bound body was not the exhibited body.  Reject
            # C0 except tab/CR/LF/VT/FF, DEL and C1; VT/FF are
            # the page/line structure RFC 5322 section 3.5 text
            # admits and render as structure, not rewriting.
            # Attachment leaves are raw bytes and unchanged.
            if any((ord(c) < 32 and c not in "\t\r\n\x0b\x0c")
                   or 127 <= ord(c) <= 159 for c in distinct):
                raise ValueError("body text carries a "
                                 "display-rewriting control "
                                 "character")
            # Round 155: the same defect in Unicode format.
            # Round 154 rejected the body's display-rewriting
            # controls, but explicit bidi formatting still
            # reordered the exhibited body (Trojan Source:
            # "pay <RLO>txt.exe" exhibits with its tail
            # reversed), tag characters still carried a whole
            # hidden second text mirroring ASCII invisibly,
            # and U+FEFF (a leading BOM exhibits as nothing yet
            # hashes differently from no BOM), U+2060,
            # interlinear annotation, deprecated format
            # controls and invisible math operators still hid
            # inside an apparently plain body -- the rounds
            # 147-149 header set, in the main exhibit.  The
            # implicit bidi algorithm renders RTL body text
            # without explicit formatting, so rejecting it
            # costs no legitimate script its body; directional
            # marks, joiners (emoji ZWJ sequences), variation
            # selectors and the soft hyphen bind as written.
            # Body contents rounds 150-153 deliberately left
            # -- private-use quotation, Unicode line/paragraph
            # separators, hieroglyph/shorthand/musical notation
            # format -- still bind: a body may quote or be
            # such notation, which a header claim may not.
            if any(0x202A <= ord(c) <= 0x202E
                   or 0x2060 <= ord(c) <= 0x206F
                   or ord(c) == 0xFEFF
                   or ord(c) == 0xE0001
                   or 0xE0020 <= ord(c) <= 0xE007F
                   or 0xFFF9 <= ord(c) <= 0xFFFB
                   for c in distinct):
                raise ValueError("body text carries a bidi or "
                                 "invisible format control")
            # Round 156: code points with no character or no
            # glyph in the body.  Rounds 154-155 closed the
            # body's controls and format, but unassigned code
            # points (category Cn, noncharacters included --
            # round 150's header set, minus private use) still
            # bound: no reader can read one as written, the
            # exhibit shows a box or a blank, and a code point
            # unassigned today may be assigned a character by a
            # future Unicode, so the same verified body would
            # exhibit different text decades later under the
            # same hash -- fatal for a long-term archive.  The
            # Hangul fillers (round 152: missing-jamo
            # placeholders rendering blank, not whitespace) and
            # the invisible marks of round 153 (combining
            # grapheme joiner U+034F, deprecated Khmer inherent
            # vowels U+17B4/U+17B5) bound the same way: a hidden
            # alphabet inside an apparently plain body.
            # Private-use quotation still binds (a body may
            # quote a private agreement; it has an agreed glyph
            # for its readers, unlike Cn), as do the notation
            # format blocks and line separators rounds 151-153
            # deliberately left.  Judged against this runtime's
            # Unicode database, as round 150: a character
            # assigned only in a newer Unicode rejects rather
            # than guessing.
            if any(unicodedata.category(c) in ("Cn", "Cs")
                   or ord(c) in (0x115F, 0x1160, 0x3164, 0xFFA0,
                                 0x034F, 0x17B4, 0x17B5)
                   for c in distinct):
                raise ValueError("body text carries an unassigned "
                                 "code point, Hangul filler or "
                                 "invisible mark")
        else:
            attachments.append(data)
    if body_text is None:
        raise ValueError("no text/plain leaf: HTML-only mail has no "
                         "frozen canonical form in v1")
    return body_text, headers, attachments


if __name__ == "__main__":
    print("mail_canonical.py is a library (canonicalize_mail), not a "
          "command.\nRun the demo:  python3 merkle_demo.py\n"
          "Verify a bundle:  python3 production_verifier.py --help\n"
          "Run the tests:  python3 run_tests.py")
