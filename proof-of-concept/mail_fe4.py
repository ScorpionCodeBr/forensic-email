#!/usr/bin/env python3
"""FE4: the same message, with its exhibited MIME metadata bound.

FE3 (``mail_canonical.py``, round 133 and the rounds that hardened
it) freezes a presented message to ``(body, covered headers,
attachment bytes)`` and ``merkle_demo.message_hash`` hashes exactly
that triple.  What a reader *exhibits* is more than that triple:
the attachment list shows a name, a type and a disposition for
every part, and none of them is in the FE3 hash.  The defect is
concrete and is reproduced by a test in ``test_mail_fe4.py``: take a
signed message whose attachment is ``invoice.pdf``, re-label the
same bytes ``invoice.pdf.exe`` (or ``application/pdf`` to
``text/html``, or ``inline`` to ``attachment``, or
``multipart/mixed`` to ``multipart/alternative``), and the FE3 hash
-- therefore any signature or anchor over it -- still verifies.
Rounds 175-193 closed this class one subtype at a time by
*rejecting* the entities whose unbound metadata changed the
exhibit; the ordinary attachment could not be rejected, so its
name stayed a declared limit.  FE4 closes it by binding the
metadata instead.

FE4 is a new format, not an edit to the freeze.  This module does
not modify ``mail_canonical.py`` or ``merkle_demo.py``: FE3 hashes,
rejections and the golden vector are byte-identical whether or not
FE4 exists, and a raw non-ASCII ``filename`` that FE3 accepts
(round 175: parameters are not even decoded there) still accepts
under FE3 while rejecting here.  An FE4 digest starts from the FE3
extraction -- ``canonicalize_mail`` runs first and every FE3
rejection is an FE4 rejection -- then walks the MIME tree again
collecting the metadata, and *fails closed* if the two walks ever
disagree about the leaves.  The tree, not a flat attachment list,
is bound, because the containers are exhibited too: ``mixed`` vs
``alternative`` vs ``related``, nesting, child order and a
multipart's own disposition (RFC 2183 section 2.9) all change what
a reader shows.

The formula (``framed`` is the round-33 8-byte length prefix;
counts are 8-byte big-endian; see FE4.md for the full grammar):

    FE4 = SHA-256("FE4" || framed(canonical body)
                  || framed(covered headers)
                  || framed(entity tree)
                  || freshness flag [|| B_F] || framed(salt))

Every entity in the tree encodes its content type, all of its
Content-Type parameters (except the syntactic ``boundary``, and
except the body leaf's ``charset``, whose decoded text is already
bound), its Content-Disposition type and all of its parameters,
and Content-ID / Content-Description / Content-Language /
Content-Location when present.  A non-body leaf encodes the
SHA-256 of its transfer-decoded bytes; the body leaf encodes its
role, its text being bound at the top.  Unknown parameters bind
as written rather than being whitelisted away: a parameter some
reader acts on is exactly the one a presenter would flip.

Ambiguity rejects, as everywhere in this project.  The decisions,
each with its evidence and its honest cost, are in FE4.md; in
short: RFC 2231 extended and continuation parameters are decoded
properly in Content-Disposition (a Portuguese ``relatório.pdf``
is ordinary mail, not an edge case), while in
Content-Type they keep the FE3 explicit rejection; encoded-words
and raw non-ASCII in a disposition reject (RFC 2047 section 5
forbids the first in parameters, the second has no agreed
charset); ``name`` and ``filename`` present and different reject
(readers split over which one is the exhibited name); a displayed
filename carries no control, bidi or invisible format character
(the Trojan Source class in the attachment list), no path
separator or colon (RFC 2183 section 2.3: a terminal component
only, and readers strip paths differently), is not empty, blank,
dot- or space-terminated, a reserved device name, or longer than
255 UTF-8 bytes.

What FE4 still does not bind is listed honestly in FE4.md
(uncovered headers such as Reply-To, transport dressing, multipart
preamble/epilogue, external content an HTML part references, how a
reader sanitizes a name on save, homoglyphs).  And the standing
limit is unchanged: a hash binds the presented bytes; it does not
show who wrote them, that they were ever sent, or -- without an
anchor -- when they existed.
"""

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field

from mail_canonical import (
    _CHARSET_ALIASES,
    _TOKEN,
    _check_date_field,
    _check_msg_id_field,
    _checked_header_text,
    _decode_charset,
    _decode_header_value,
    _decode_structural_header_value,
    _outside_comments,
    _parse_content_type,
    _parse_header_block,
    _split_head_body,
    _transfer_decode,
    canonicalize_mail,
)
from merkle_demo import _framed, canonical_body, covered_headers

# One decoded parameter: (language tag or "", text).  The charset
# is deliberately absent: the decoded text is bound, so the same
# name sent as UTF-8 and as ISO-8859-1 hashes one way, exactly as
# FE3 normalizes the body charset.  The language stays, because
# RFC 2231 carries it for display and two languages can render the
# same code points differently.
Param = tuple


@dataclass
class Entity:
    content_type: str
    ct_params: dict = field(default_factory=dict)
    disposition: tuple | None = None      # (type, {name: Param})
    content_id: str | None = None
    description: str | None = None
    language: str | None = None
    location: str | None = None
    children: list | None = None          # multipart only
    data: bytes | None = None             # leaf only, decoded
    is_body: bool = False

    @property
    def filename(self):
        """The exhibited file name, or None.  ``filename`` and
        ``name`` cannot disagree (that rejects), so either is it."""
        if self.disposition and "filename" in self.disposition[1]:
            return self.disposition[1]["filename"][1]
        if "name" in self.ct_params:
            return self.ct_params["name"][1]
        return None


@dataclass
class FE4Message:
    body: str
    headers: dict
    tree: Entity

    def leaves(self) -> list:
        out = []

        def visit(node):
            if node.children is None:
                out.append(node)
            else:
                for child in node.children:
                    visit(child)

        visit(self.tree)
        return out

    def summary(self) -> dict:
        """Human-readable, recomputed-from-the-message summary.

        Carried in a signed bundle for legibility; a verifier must
        recompute it and compare, never trust the carried copy.
        """
        return {
            "from": self.headers.get("from"),
            "to": self.headers.get("to"),
            "date": self.headers.get("date"),
            "subject": self.headers.get("subject"),
            "parts": [
                {
                    "role": "body" if leaf.is_body else "part",
                    "content_type": leaf.content_type,
                    "filename": leaf.filename,
                    "disposition": (leaf.disposition[0]
                                    if leaf.disposition else None),
                    "size_bytes": (None if leaf.is_body
                                   else len(leaf.data)),
                    "content_id": leaf.content_id,
                }
                for leaf in self.leaves()
            ],
        }


# ---------------------------------------------------------------------------
# Displayed file names
# ---------------------------------------------------------------------------

_RESERVED_DEVICE_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{n}" for n in range(1, 10)}
    | {f"lpt{n}" for n in range(1, 10)})


def _check_filename(value: str, what: str) -> str:
    """One exhibited file name, or a ValueError saying why not.

    ``_checked_header_text`` already rejected controls, explicit
    bidi formatting (a right-to-left override in
    ``invoice<RLO>fdp.exe`` exhibits a reversed tail: Trojan
    Source in the attachment list), tag and invisible format
    characters, unassigned and private-use code points, and
    normalized to NFC -- the rounds 142-153 header rules, applied
    to the name a reader exhibits beside the attachment.  What
    remains is specific to a *file* name:

    - empty or blank names, and a leading/trailing space or a
      trailing dot: common filesystems and readers trim them, so
      ``invoice.pdf ``, ``invoice.pdf.`` and ``invoice.pdf`` save
      as one file while exhibiting as three, and ``.`` / ``..``
      are not files at all;
    - a tab, and any remaining format character (category Cf)
      except the zero-width joiner/non-joiner, which are
      load-bearing in real orthographies and emoji sequences --
      a zero-width space or soft hyphen inside a name is an
      invisible alphabet;
    - ``/``, ``\\`` and ``:``: RFC 2183 section 2.3 says the
      filename is a terminal component only and path information
      should not be respected, but readers strip, replace or
      reject a path in disagreement (``../../invoice.pdf``
      exhibits and saves differently per reader), and a colon is
      a drive or an alternate-data-stream separator on one major
      platform and an ordinary character on another.  Binding a
      path as written would bind a name no reader exhibits as
      written, so it rejects.  Cost, honestly: a legitimate
      Linux name carrying a colon has no FE4 form;
    - reserved device names (``CON``, ``NUL.txt``, ...), which
      one platform cannot create as files at all;
    - more than 255 UTF-8 bytes, past which filesystems truncate
      in disagreement about where the extension went.

    Homoglyphs (a Cyrillic letter in an otherwise Latin name),
    double extensions and the implicit bidi algorithm's rendering
    of a genuinely right-to-left name are *not* rejected: the
    exact code points bind, and no rule here pretends to judge
    whether a name is deceptive.  ``< > " | ? *`` bind as written;
    a reader that cannot save them sanitizes on save, which FE4
    does not model (FE4.md, unbound list).
    """
    if not value or not value.strip(" \t"):
        raise ValueError(f"{what} is present but empty")
    if value != value.strip(" ") or value.endswith("."):
        raise ValueError(
            f"{what} {value!r} has a leading/trailing space or a "
            "trailing dot, which readers and filesystems trim in "
            "disagreement")
    if "\t" in value or any(
            unicodedata.category(c) == "Cf"
            and ord(c) not in (0x200C, 0x200D) for c in value):
        raise ValueError(
            f"{what} {value!r} carries a tab or an invisible "
            "format character")
    if any(c in value for c in "/\\:"):
        raise ValueError(
            f"{what} {value!r} carries a path separator or colon "
            "(RFC 2183 section 2.3: a filename is a terminal "
            "component only)")
    if value.split(".", 1)[0].lower() in _RESERVED_DEVICE_NAMES:
        raise ValueError(
            f"{what} {value!r} is a reserved device name")
    if len(value.encode("utf-8")) > 255:
        raise ValueError(
            f"{what} is longer than 255 UTF-8 bytes, past which "
            "filesystems truncate in disagreement")
    return value


# ---------------------------------------------------------------------------
# Content-Disposition: RFC 2183 grammar, RFC 2231 parameter values
# ---------------------------------------------------------------------------

_PARAM_KEY = re.compile(
    r"^([!#$%&'+.\-^_`|~0-9A-Za-z]+)(?:\*(\d+)(\*)?|(\*))?$")
_LANGUAGE_TAG = re.compile(r"^[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*$")
_DATE_PARAMS = ("creation-date", "modification-date", "read-date")


def _check_balanced(text: str, what: str) -> None:
    """Quotes and comments must terminate.  An unterminated one is
    read as content, as comment, or as an error per reader."""
    depth, in_quote, escaped = 0, False, False
    for char in text:
        if escaped:
            escaped = False
        elif char == "\\" and (in_quote or depth):
            escaped = True
        elif in_quote:
            if char == '"':
                in_quote = False
        elif depth:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        elif char == '"':
            in_quote = True
        elif char == "(":
            depth = 1
        elif char == ")":
            raise ValueError(f"{what} carries an unbalanced comment")
    if in_quote or depth:
        raise ValueError(f"{what} carries an unterminated "
                         "quoted-string or comment")


def _split_outside_quotes(text: str, sep: str) -> list:
    out, current, in_quote = [], [], False
    for char in text:
        if char == '"':
            in_quote = not in_quote
            current.append(char)
        elif char == sep and not in_quote:
            out.append("".join(current))
            current = []
        else:
            current.append(char)
    out.append("".join(current))
    return out


def _param_value_text(raw: str, what: str) -> str:
    """One RFC 2045 parameter value: token or quoted-string.

    The FE3 Content-Type rule, kept: no escapes inside a quoted
    string (a quoted-pair another extractor unescapes to a
    different value; the freeze defines none), and an unquoted
    value is a token or it is not a value.
    """
    raw = raw.strip(" \t")
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1]
        if '"' in inner or "\\" in inner:
            raise ValueError(
                f"{what} carries a quote or escape inside a "
                "quoted-string; FE4 defines no escapes")
        return inner
    if not _TOKEN.match(raw):
        raise ValueError(f"{what} value {raw!r} is neither a token "
                         "nor a quoted-string (RFC 2045)")
    return raw


def _percent_decode(text: str, what: str) -> bytes:
    out, i = bytearray(), 0
    while i < len(text):
        if text[i] == "%":
            digits = text[i + 1:i + 3]
            if len(digits) != 2 or not re.fullmatch(
                    r"[0-9A-Fa-f]{2}", digits):
                raise ValueError(
                    f"{what} carries a malformed RFC 2231 percent "
                    "escape")
            out.append(int(digits, 16))
            i += 3
        else:
            out.extend(text[i].encode("ascii"))
            i += 1
    return bytes(out)


def _decode_extended_bytes(data: bytes, charset: str, what: str) -> str:
    if not charset:
        # RFC 2231 section 4 permits a blank charset when it is
        # not relevant; it must not indicate a default.  Blank is
        # therefore only a reading when the bytes are ASCII --
        # non-ASCII bytes with no charset are the raw-8-bit
        # ambiguity again, wearing percent escapes.
        if any(b > 127 for b in data):
            raise ValueError(
                f"{what} is RFC 2231 extended with a blank charset "
                "and non-ASCII bytes")
        return data.decode("ascii")
    return _decode_charset(data, charset)


def _split_charset_language(text: str, what: str):
    parts = text.split("'", 2)
    if len(parts) != 3:
        raise ValueError(
            f"{what} is RFC 2231 extended without the "
            "charset'language'value delimiters")
    charset, language, rest = parts
    if language and not _LANGUAGE_TAG.match(language):
        raise ValueError(f"{what} carries a malformed RFC 2231 "
                         f"language tag {language!r}")
    return charset, language.lower(), rest


def _decode_disposition_params(segments: list,
                               field="Content-Disposition") -> dict:
    """``; key=value`` segments -> {name: (language, text)}.

    RFC 2231 in full for this field: a plain parameter, a single
    extended one (``filename*=UTF-8''...``), and continuations
    (``filename*0*=``, ``filename*1*=``, ``filename*2=``), mixed
    encoded and unencoded segments included.  What rejects, each
    because readers disagree about it: a parameter given twice,
    or in two forms at once (a plain ASCII fallback beside the
    extended value is exhibited per reader, which is the defect
    FE4 exists to remove -- the honest cost is that a mailer
    sending both has no FE4 form); continuation gaps, leading
    zeroes, or a sequence not starting at 0 (RFC 2231 section 3
    forbids all three); an encoded later segment with no charset
    declared in the first (section 4.1: charset and language
    appear only at the beginning, and the first segment must be
    encoded if they are given); more than 100 segments.
    """
    grouped = {}
    for segment in segments:
        if not segment.strip(" \t"):
            continue            # a trailing ";" is ordinary mail
        key, sep, raw = segment.partition("=")
        key = key.strip(" \t").lower()
        match = _PARAM_KEY.match(key)
        if not sep or not match:
            raise ValueError(
                f"malformed {field} parameter "
                f"{segment.strip()!r}")
        base, index, segment_star, star = match.groups()
        what = f"{field} parameter {key!r}"
        value = _param_value_text(raw, what)
        entry = grouped.setdefault(base, {})
        form = ("plain" if index is None and not star else
                "extended" if star else "continuation")
        slot = form if form != "continuation" else int(index)
        if form == "continuation" and str(int(index)) != index:
            raise ValueError(
                f"{what} has a leading zero in its RFC 2231 "
                "continuation count")
        if slot in entry:
            raise ValueError(f"{what} appears more than once")
        entry[slot] = (bool(segment_star), value)

    params = {}
    for base, entry in grouped.items():
        what = f"{field} parameter {base!r}"
        forms = {k if isinstance(k, str) else "continuation"
                 for k in entry}
        if len(forms) > 1:
            raise ValueError(
                f"{what} is given in more than one form "
                f"({', '.join(sorted(forms))}); readers split over "
                "which one is exhibited")
        if "plain" in entry:
            language, text = "", entry["plain"][1]
        elif "extended" in entry:
            charset, language, rest = _split_charset_language(
                entry["extended"][1], what)
            text = _decode_extended_bytes(
                _percent_decode(rest, what), charset, what)
        else:
            indices = sorted(entry)
            if indices != list(range(len(indices))):
                raise ValueError(
                    f"{what} continuations do not run 0, 1, 2, ... "
                    "without gaps (RFC 2231 section 3)")
            if len(indices) > 100:
                raise ValueError(f"{what} has more than 100 RFC "
                                 "2231 continuation segments")
            first_encoded, first = entry[0]
            if not first_encoded and any(
                    entry[i][0] for i in indices):
                raise ValueError(
                    f"{what} has an encoded continuation segment "
                    "but declares no charset in the first segment "
                    "(RFC 2231 section 4.1)")
            if first_encoded:
                charset, language, rest = _split_charset_language(
                    first, what)
                data = _percent_decode(rest, what)
                for i in indices[1:]:
                    encoded, segment = entry[i]
                    data += (_percent_decode(segment, what)
                             if encoded
                             else segment.encode("ascii"))
                text = _decode_extended_bytes(data, charset, what)
            else:
                language = ""
                text = "".join(entry[i][1] for i in indices)
        params[base] = (language, _checked_header_text(text))

    if "filename" in params:
        language, text = params["filename"]
        params["filename"] = (language, _check_filename(
            text, "Content-Disposition filename"))
    if "size" in params:
        language, text = params["size"]
        if not re.fullmatch(r"\d+", text):
            raise ValueError("Content-Disposition size is not "
                             "1*DIGIT (RFC 2183 section 2)")
        # Approximate by definition (section 2.7), so it binds as
        # a claim and is not checked against the real length; the
        # spelling normalizes, 007 and 7 being one claim.
        params["size"] = (language, str(int(text)))
    for name in _DATE_PARAMS:
        if name in params:
            try:
                _check_date_field(params[name][1])
            except ValueError:
                raise ValueError(
                    f"Content-Disposition {name} is not an "
                    "RFC 5322 date-time") from None
    return params


def _parse_disposition(raw: bytes) -> tuple:
    if any(b < 32 and b != 9 or b == 127 for b in raw):
        raise ValueError("Content-Disposition carries a control "
                         "character")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        # FE3 accepts this (round 175: parameters are not decoded
        # there) and still does.  FE4 binds the name, and raw
        # 8-bit bytes have no agreed charset, so the name one
        # reader exhibits is not the name another does.
        raise ValueError(
            "Content-Disposition carries raw non-ASCII bytes; "
            "RFC 2231 (filename*=UTF-8''...) is the FE4 form"
        ) from None
    _check_balanced(text, "Content-Disposition")
    text = _outside_comments(text)      # comments are CFWS
    if "\\" in text:
        # A token cannot carry one and a quoted-string escape is
        # defined by neither freeze; rejecting it here, before any
        # splitting, keeps an escaped quote from being read as a
        # boundary by one parser and as content by another.
        raise ValueError("Content-Disposition carries a backslash; "
                         "FE4 defines no escapes")
    if "=?" in text:
        # RFC 2047 section 5: an encoded-word must not appear in
        # a parameter value, and RFC 2231 exists precisely
        # because of it.  A conforming reader exhibits the
        # literal text, a lax one decodes it -- two names.
        raise ValueError(
            "encoded-word in Content-Disposition (RFC 2047 "
            "section 5 forbids it in parameters; RFC 2231 is the "
            "FE4 form)")
    segments = _split_outside_quotes(text, ";")
    dtype = segments[0].strip(" \t").lower()
    if not _TOKEN.match(dtype):
        raise ValueError(
            f"Content-Disposition type {segments[0].strip()!r} is "
            "not a token (RFC 2183 section 2)")
    return dtype, _decode_disposition_params(segments[1:])


# ---------------------------------------------------------------------------
# The tree walk
# ---------------------------------------------------------------------------

def _canonical_charset(value: str) -> str:
    name = value.strip().lower().replace("_", "-")
    return _CHARSET_ALIASES.get(name, name)


def _entity_fields(fields: list) -> dict:
    """The bound per-entity header fields, each at most once."""
    bound = ("content-disposition", "content-id",
             "content-description", "content-language",
             "content-location")
    seen = {}
    for name, value in fields:
        if name not in bound:
            continue
        if name in seen:
            # FE3 tolerates repeated dispositions of one type
            # (only the type is read there); two filenames, two
            # content-IDs or two descriptions on one entity are
            # exhibited per reader.
            raise ValueError(f"duplicate {name} on one entity")
        seen[name] = value
    out = {}
    if "content-disposition" in seen:
        out["disposition"] = _parse_disposition(
            seen["content-disposition"])
    if "content-id" in seen:
        text = _outside_comments(_decode_structural_header_value(
            seen["content-id"])).strip(" \t")
        try:
            _check_msg_id_field(text, "message-id")
        except ValueError:
            # RFC 2045 section 7 says a Content-ID is a msg-id, but
            # a major mailer emits <f_abc123>, with no @ at all --
            # caught by signing a realistic message as a user, not
            # by reading the RFC.  The identifier is an exact
            # string a cid: reference either matches or does not,
            # so an angle-bracketed printable token is one reading,
            # not two; what still rejects is a bare word, empty
            # brackets, whitespace or a second identifier.
            if not re.fullmatch(r"<[^<>\s]+>", text):
                raise ValueError(
                    "Content-ID is not one angle-bracketed "
                    "identifier (RFC 2045 section 7)") from None
        out["content_id"] = text
    if "content-description" in seen:
        # *text, like Subject: encoded-words are the frozen form
        # and the decoded text passes the same display checks.
        text = _decode_header_value(
            seen["content-description"], "subject").strip(" \t")
        if not text:
            raise ValueError("Content-Description is present but "
                             "empty")
        out["description"] = text
    if "content-language" in seen:
        text = _decode_structural_header_value(
            seen["content-language"])
        tags = [tag.strip(" \t").lower()
                for tag in text.split(",")]
        if not tags or any(not _LANGUAGE_TAG.match(tag)
                           for tag in tags):
            raise ValueError("Content-Language is not a list of "
                             "language tags (RFC 3282)")
        if len(set(tags)) != len(tags):
            raise ValueError("Content-Language repeats a tag")
        out["language"] = ",".join(tags)
    if "content-location" in seen:
        text = _decode_structural_header_value(
            seen["content-location"]).strip(" \t")
        if not text or any(c in " \t" for c in text):
            raise ValueError("Content-Location is empty or carries "
                             "whitespace (RFC 2557: one URI)")
        out["location"] = text
    return out


def _walk(fields: list, body: bytes, leaves: list,
          default_type: str = "text/plain") -> Entity:
    """One entity, mirroring ``mail_canonical._leaves`` structure.

    Only called on a message ``canonicalize_mail`` already
    accepted, so the FE3 rejections (security multiparts, nesting
    cap, boundary grammar, identity encodings on containers, ...)
    have already run; this walk re-reads the same structure for
    its metadata and the caller checks the leaves agree.
    """
    ctype = cte = None
    for name, value in fields:
        if name == "content-type":
            ctype = _decode_structural_header_value(value)
        elif name == "content-transfer-encoding":
            cte = _decode_structural_header_value(value)
    maintype, raw_params = (_parse_content_type(ctype) if ctype
                            else (default_type, {}))
    # Only a multipart's boundary is syntactic dressing.  A
    # ``boundary`` parameter on a leaf means nothing to MIME, but
    # unknown parameters bind as written, and this is one.
    boundary = (raw_params.pop("boundary", None)
                if maintype.startswith("multipart/") else None)
    # Round 203: RFC 2231 ``name`` in Content-Type, decoded by the
    # disposition's own decoder so the two fields can never drift:
    # extended and continuation forms, a plain fallback beside the
    # extended value rejecting as two forms, gaps and leading
    # zeroes rejecting, the charset unbound and the language bound.
    # FE3 admits only this parameter's RFC 2231 forms (it decides
    # no extraction); here the decoded name is checked as an
    # exhibited file name and must still agree with ``filename``
    # below, so the accented attachment ordinary producers emit
    # binds with its name in the hash, never around it.
    name_keys = [key for key in raw_params
                 if key == "name" or key.startswith("name*")]
    decoded_name = None
    if any("*" in key for key in name_keys):
        segments = []
        for key in name_keys:
            value = raw_params.pop(key)
            segments.append(f"{key}={value}" if _TOKEN.match(value)
                            else f'{key}="{value}"')
        language, text = _decode_disposition_params(
            segments, field="Content-Type")["name"]
        decoded_name = (language, _check_filename(
            text, "Content-Type name"))
    params = {}
    for key, value in raw_params.items():
        value = _checked_header_text(value)
        if key == "charset":
            value = _canonical_charset(value)
        if key == "name":
            value = _check_filename(value, "Content-Type name")
        params[key] = ("", value)
    if decoded_name is not None:
        params["name"] = decoded_name
    entity = Entity(content_type=maintype, ct_params=params,
                    **_entity_fields(fields))
    if (entity.disposition
            and "filename" in entity.disposition[1]
            and "name" in params
            and entity.disposition[1]["filename"][1]
            != params["name"][1]):
        # ``name`` is the deprecated RFC 1521 suggested file name
        # (RFC 2046 section 4.5.1 deprecates it in favour of
        # Content-Disposition) and ``filename`` its replacement,
        # but readers in the wild split three ways: filename
        # first, name first, name only.  Two different names on
        # one part are two exhibits under one hash, so they
        # reject; the same name in both places, the ordinary
        # belt-and-braces mailer, binds with both slots present.
        # Cost: an ASCII fallback in ``name`` beside an accented
        # ``filename`` has no FE4 form.
        raise ValueError(
            "Content-Type name and Content-Disposition filename "
            "disagree; readers split over which name is exhibited")

    if maintype.startswith("multipart/"):
        marker = b"--" + boundary.encode("ascii", "strict")
        parts, current = [], None
        for match in re.finditer(rb"[^\r\n]*(?:\r\n|\n|\r|$)", body):
            line = match.group()
            if not line:
                continue
            content = line.rstrip(b"\r\n") \
                if line.startswith(marker) else b""
            if content.rstrip(b" \t") in (marker, marker + b"--"):
                if current is not None:
                    part = b"".join(current)
                    for ending in (b"\r\n", b"\n", b"\r"):
                        if part.endswith(ending):
                            part = part[:-len(ending)]
                            break
                    parts.append(part)
                current = [] if content.rstrip(b" \t") == marker \
                    else None
                if content.rstrip(b" \t") == marker + b"--":
                    break
            elif current is not None:
                current.append(line)
        entity.children = []
        for part in parts:
            if part.startswith(b"\r\n"):
                head, part_body = b"", part[2:]
            elif part[:1] in (b"\n", b"\r"):
                head, part_body = b"", part[1:]
            else:
                head, part_body = _split_head_body(part)
            entity.children.append(_walk(
                _parse_header_block(head) if head else [], part_body,
                leaves,
                "message/rfc822" if maintype == "multipart/digest"
                else "text/plain"))
        return entity

    entity.data = _transfer_decode(body, cte or "7bit")
    leaves.append(entity)
    return entity


def canonicalize_mail_fe4(raw: bytes) -> FE4Message:
    """Raw message bytes -> FE4Message, or ValueError.

    FE3 first, in full: every FE3 rejection is an FE4 rejection
    with FE3's reason, and the body and covered headers are FE3's
    exactly.  Then the metadata walk, then the agreement check
    that keeps the two walks from ever drifting apart silently.
    """
    body_text, headers, attachments = canonicalize_mail(raw)
    head, body = _split_head_body(raw)
    leaves: list = []
    tree = _walk(_parse_header_block(head), body, leaves)
    body_leaf = next((leaf for leaf in leaves
                      if leaf.content_type == "text/plain"), None)
    if body_leaf is None:
        raise ValueError("FE4 extraction found no text/plain leaf "
                         "where FE3 found a body")
    body_leaf.is_body = True
    if [leaf.data for leaf in leaves if not leaf.is_body] \
            != list(attachments):
        raise ValueError("FE4 extraction disagrees with the FE3 "
                         "leaves; refusing to hash either reading")
    ids = []

    def collect(node):
        if node.content_id:
            ids.append(node.content_id)
        for child in node.children or []:
            collect(child)

    collect(tree)
    if len(set(ids)) != len(ids):
        # A cid: reference to a duplicated Content-ID resolves to
        # the first part, the last, or neither, per reader.
        raise ValueError("a Content-ID appears on more than one "
                         "entity; a cid: reference to it is "
                         "ambiguous")
    return FE4Message(body=body_text, headers=headers, tree=tree)


# ---------------------------------------------------------------------------
# The hash
# ---------------------------------------------------------------------------

def _count(n: int) -> bytes:
    return n.to_bytes(8, "big")


def _encode_params(params: dict) -> bytes:
    parts = [_count(len(params))]
    for name in sorted(params):
        language, text = params[name]
        parts.append(_framed(name.encode("ascii"))
                     + _framed(language.encode("ascii"))
                     + _framed(text.encode("utf-8")))
    return b"".join(parts)


def _optional(text) -> bytes:
    return (b"\x00" if text is None
            else b"\x01" + _framed(text.encode("utf-8")))


def encode_entity(node: Entity) -> bytes:
    """One entity, injectively.  Every variable-length field is
    length-prefixed, every run carries its count, presence is an
    explicit flag, and parameters sort by name (MIME parameters
    are not order-sensitive, RFC 2231 section 3), so no bytes can
    be shifted between fields, no value can forge a following
    field, and absent never collides with empty."""
    params = dict(node.ct_params)
    if node.is_body:
        # The decoded body text is bound at the top of the hash;
        # binding its charset too would make the same text hash
        # differently per transport encoding, the dressing FE3
        # exists to see through.  A non-body text part keeps its
        # charset: its bytes bind raw, and the charset says how
        # they are exhibited.
        params.pop("charset", None)
    parts = [
        b"M" if node.children is not None else b"L",
        _framed(node.content_type.encode("ascii")),
        _encode_params(params),
    ]
    if node.disposition is None:
        parts.append(b"\x00")
    else:
        dtype, disp_params = node.disposition
        parts.append(b"\x01" + _framed(dtype.encode("ascii"))
                     + _encode_params(disp_params))
    parts += [_optional(node.content_id), _optional(node.description),
              _optional(node.language), _optional(node.location)]
    if node.children is not None:
        parts.append(_count(len(node.children)))
        parts += [_framed(encode_entity(child))
                  for child in node.children]
    elif node.is_body:
        parts.append(b"B")
    else:
        parts.append(b"P" + hashlib.sha256(node.data).digest())
    return b"".join(parts)


def message_hash_fe4(message, salt: bytes,
                     freshness_block_hash: bytes | None = None) -> bytes:
    """FE4 digest of an FE4Message (or of raw message bytes).

        SHA-256("FE4" || framed(body) || framed(headers)
                || framed(tree) || freshness flag [|| B_F]
                || framed(salt))

    The tag is FE4's own: an FE3 digest never verifies as FE4 and
    an FE4 signature is never an FE3 one, so a presenter cannot
    downgrade a signed message to the format whose names are
    unbound.  The salt is exactly 32 bytes, as issued; the
    freshness form is FE3's, so the CronoHash issuance window
    works over FE4 unchanged.
    """
    if isinstance(message, bytes):
        message = canonicalize_mail_fe4(message)
    if not isinstance(salt, bytes) or len(salt) != 32:
        raise ValueError("FE4 salt must be 32 bytes")
    if freshness_block_hash is not None and (
            not isinstance(freshness_block_hash, bytes)
            or len(freshness_block_hash) != 32):
        raise ValueError("freshness block hash must be 32 bytes")
    data = (
        b"FE4"
        + _framed(canonical_body(message.body))
        + _framed(covered_headers(message.headers))
        + _framed(encode_entity(message.tree))
        + (b"\x01" + freshness_block_hash
           if freshness_block_hash is not None else b"\x00")
        + _framed(salt)
    )
    return hashlib.sha256(data).digest()


if __name__ == "__main__":
    print("mail_fe4.py is a library (canonicalize_mail_fe4, "
          "message_hash_fe4), not a command.\n"
          "Sign or verify your own e-mail:  python3 cronohash.py "
          "--help\nThe format:  FE4.md\n"
          "Run the tests:  python3 run_tests.py")
