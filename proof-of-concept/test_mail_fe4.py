"""FE4: exhibited MIME metadata bound, FE3 untouched.

The first test is the defect and the correction in one place: the
same signed bytes re-labelled ``invoice.pdf.exe`` verify under FE3
and do not verify under FE4.  The rest pin the decisions in FE4.md
-- what binds, what rejects as ambiguous, what stays transport
dressing -- and the FE3 golden vector, so FE4 can never drift the
freeze it builds on.
"""

from mail_canonical import canonicalize_mail
from mail_fe4 import (Entity, canonicalize_mail_fe4, encode_entity,
                      message_hash_fe4)
from merkle_demo import message_hash

SALT = b"\x01" * 32
B_F = b"\x02" * 32

HEAD = (b"From: Alice <alice@example.org>\r\n"
        b"To: bob@example.org\r\n"
        b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
        b"Subject: Invoice\r\n")


def _part(headers, body=b"%PDF-1.4"):
    return b"\r\n".join(headers) + b"\r\n\r\n" + body


PLAIN = _part([b"Content-Type: text/plain; charset=utf-8"],
              b"See attached.")


def _multipart(parts, subtype=b"mixed", boundary=b"B", extra=b""):
    return (HEAD + b"Content-Type: multipart/" + subtype
            + b"; boundary=" + boundary + b"\r\n" + extra + b"\r\n"
            + b"".join(b"--" + boundary + b"\r\n" + p + b"\r\n"
                       for p in parts)
            + b"--" + boundary + b"--\r\n")


def _att(disposition=b'attachment; filename="invoice.pdf"',
         ctype=b"application/pdf", body=b"%PDF-1.4", extra=()):
    headers = [b"Content-Type: " + ctype]
    if disposition is not None:
        headers.append(b"Content-Disposition: " + disposition)
    headers += list(extra)
    return _part(headers, body)


def _msg(attachment=None, **kw):
    return _multipart([PLAIN, attachment or _att()], **kw)


def _fe3(raw):
    body, headers, attachments = canonicalize_mail(raw)
    return message_hash(body, headers, attachments, SALT)


def _fe4(raw):
    return message_hash_fe4(raw, SALT)


def _rejects(raw):
    try:
        canonicalize_mail_fe4(raw)
    except ValueError:
        return
    raise AssertionError(f"accepted {raw!r}")


def test_rename_to_exe_passes_fe3_and_fails_fe4():
    signed = _msg()
    relabelled = _msg(_att(b'attachment; filename="invoice.pdf.exe"'))
    # The declared FE3 limit, reproduced: names are not in the hash.
    assert _fe3(signed) == _fe3(relabelled)
    assert _fe4(signed) != _fe4(relabelled)


def test_type_disposition_and_unknown_type_bind():
    base = _fe4(_msg())
    assert _fe4(_msg(_att(ctype=b"text/html"))) != base
    assert _fe4(_msg(_att(b'inline; filename="invoice.pdf"'))) != base
    # Absent is not inline: RFC 2183 section 2 leaves presentation
    # to the reader when the field is missing.
    assert _fe4(_msg(_att(None))) != _fe4(_msg(_att(b"inline")))
    # An unrecognized type reads as attachment in FE3, but FE4 binds
    # the type as written.
    assert _fe4(_msg(_att(b'x-weird; filename="invoice.pdf"'))) != base
    assert _fe3(_msg(_att(b'x-weird; filename="invoice.pdf"'))) \
        == _fe3(_msg())


def test_order_container_and_nesting_bind():
    first = _att(b'attachment; filename="a.pdf"', body=b"AAAA")
    second = _att(b'attachment; filename="b.pdf"', body=b"AAAA")
    assert _fe4(_multipart([PLAIN, first, second])) \
        != _fe4(_multipart([PLAIN, second, first]))
    # mixed exhibits both parts; alternative exhibits the preferred
    # one.  Same leaves, different exhibit, different hash.
    assert _fe4(_msg()) != _fe4(_msg(subtype=b"alternative"))
    inner = _part(
        [b"Content-Type: multipart/mixed; boundary=C"],
        b"--C\r\n" + _att() + b"\r\n--C--")
    assert _fe4(_multipart([PLAIN, inner])) != _fe4(_msg())
    # A multipart's own disposition applies to the whole (RFC 2183
    # section 2.9) and binds.  Inline at the top: an attachment
    # container around the body is an FE3 rejection already.
    assert _fe4(_msg(extra=b"Content-Disposition: inline\r\n")) \
        != _fe4(_msg())


def test_content_id_description_language_location_bind():
    base = _fe4(_msg())
    for extra in (b"Content-ID: <img1@example.org>",
                  b"Content-Description: the signed invoice",
                  b"Content-Language: pt-BR",
                  b"Content-Location: invoice.pdf"):
        assert _fe4(_msg(_att(extra=[extra]))) != base, extra
    # Swapping two Content-IDs swaps which part a cid: reference in
    # an HTML sibling exhibits.
    one = _att(b'inline; filename="a.png"', ctype=b"image/png",
               body=b"PNG1", extra=[b"Content-ID: <a@example.org>"])
    two = _att(b'inline; filename="b.png"', ctype=b"image/png",
               body=b"PNG2", extra=[b"Content-ID: <b@example.org>"])
    swapped = _att(b'inline; filename="a.png"', ctype=b"image/png",
                   body=b"PNG1",
                   extra=[b"Content-ID: <b@example.org>"])
    other = _att(b'inline; filename="b.png"', ctype=b"image/png",
                 body=b"PNG2", extra=[b"Content-ID: <a@example.org>"])
    assert _fe4(_multipart([PLAIN, one, two])) \
        != _fe4(_multipart([PLAIN, swapped, other]))
    # A duplicated Content-ID resolves per reader: reject.
    _rejects(_multipart([PLAIN, one, one]))
    # A major mailer emits <f_abc123>, no @ at all, although
    # RFC 2045 section 7 says msg-id -- caught by signing a
    # realistic message as a user.  An exact angle-bracketed
    # identifier is one reading; a bare word or two identifiers
    # still reject.
    assert canonicalize_mail_fe4(_msg(_att(
        extra=[b"Content-ID: <f_abc123>"]))).leaves()[1] \
        .content_id == "<f_abc123>"
    for bad in (b"Content-ID: f_abc123", b"Content-ID: <>",
                b"Content-ID: <a@b> <c@d>"):
        _rejects(_msg(_att(extra=[bad])))


def test_parameters_bind_and_dressing_does_not():
    base = _msg()
    # Unknown parameters bind as written, in both fields: the one a
    # reader acts on is the one a presenter would flip.
    assert _fe4(_msg(_att(ctype=b"application/pdf; x-mode=fast"))) \
        != _fe4(base)
    assert _fe4(_msg(_att(
        b'attachment; filename="invoice.pdf"; x-mode=fast'))) \
        != _fe4(base)
    # A non-body text part keeps its charset: raw bytes plus the
    # label that says how they are exhibited.
    text_att = lambda cs: _att(  # noqa: E731
        b'attachment; filename="notes.txt"',
        ctype=b"text/plain; charset=" + cs, body=b"caf\xc3\xa9",
        extra=[b"Content-Transfer-Encoding: 8bit"])
    assert _fe4(_msg(text_att(b"utf-8"))) \
        != _fe4(_msg(text_att(b"iso-8859-1")))
    # ...but the charset spelling is dressing.
    assert _fe4(_msg(text_att(b"UTF8"))) == _fe4(_msg(text_att(b"utf-8")))
    # The body charset is dressing too: the decoded text is bound.
    iso = _multipart([
        _part([b"Content-Type: text/plain; charset=iso-8859-1",
               b"Content-Transfer-Encoding: quoted-printable"],
              b"Aprova=E7=E3o."), _att()])
    utf8 = _multipart([
        _part([b"Content-Type: text/plain; charset=utf-8",
               b"Content-Transfer-Encoding: 8bit"],
              "Aprovação.".encode("utf-8")), _att()])
    assert _fe4(iso) == _fe4(utf8)
    # Boundary string, transfer encoding, parameter order, quoting,
    # comments, header casing and transport headers are dressing.
    dressed = _multipart(
        [PLAIN,
         _part([b"content-disposition: attachment (the file); "
                b'size=008; filename=invoice.pdf',
                b"CONTENT-TYPE: Application/PDF",
                b"Content-Transfer-Encoding: base64"],
               b"JVBERi0xLjQ=")],
        boundary=b"ZZZZ", extra=b"Received: from mx.example.org\r\n")
    plain_size = _msg(_att(
        b'attachment; filename="invoice.pdf"; size=8'))
    assert _fe4(dressed) == _fe4(plain_size)


def test_body_leaf_metadata_binds():
    # The body is an entity too: its name and disposition exhibit.
    named = _multipart([
        _part([b'Content-Type: text/plain; charset=utf-8; '
               b'name="letter.txt"',
               b'Content-Disposition: inline; '
               b'filename="letter.txt"'], b"See attached."),
        _att()])
    assert _fe4(named) != _fe4(_msg())
    # Stricter than the exhibit, honestly: format=fixed written out
    # is not the absent default.  FE4 binds parameters as presented
    # rather than modelling every parameter's default.
    fixed = _multipart([
        _part([b"Content-Type: text/plain; charset=utf-8; "
               b"format=fixed"], b"See attached."), _att()])
    assert _fe4(fixed) != _fe4(_msg())


def test_rfc2231_extended_and_continuations():
    extended = _msg(_att(
        b"attachment; filename*=UTF-8''relat%C3%B3rio.pdf"))
    assert canonicalize_mail_fe4(extended).leaves()[1].filename \
        == "relatório.pdf"
    # The same name in ISO-8859-1, and split over continuations with
    # a plain last segment, is the same name and the same hash.
    assert _fe4(_msg(_att(
        b"attachment; filename*=ISO-8859-1''relat%F3rio.pdf"))) \
        == _fe4(extended)
    assert _fe4(_msg(_att(
        b"attachment; filename*0*=UTF-8''relat%C3%B3; "
        b'filename*1="rio.pdf"'))) == _fe4(extended)
    assert _fe4(_msg(_att(
        b"attachment; filename*0*=UTF-8''relat%C3%B3; "
        b"filename*1*=rio%2Epdf"))) == _fe4(extended)
    # Plain continuations, and a quoted semicolon in a name.
    assert canonicalize_mail_fe4(_msg(_att(
        b'attachment; filename*0="very-long-"; '
        b'filename*1="invoice.pdf"'))).leaves()[1].filename \
        == "very-long-invoice.pdf"
    assert canonicalize_mail_fe4(_msg(_att(
        b'attachment; filename="a;b.pdf"'))).leaves()[1].filename \
        == "a;b.pdf"
    # The display language binds; the charset spelling does not.
    assert _fe4(_msg(_att(
        b"attachment; filename*=UTF-8'pt'relat%C3%B3rio.pdf"))) \
        != _fe4(extended)


def test_rfc2231_ambiguity_rejects():
    for disposition in (
            # A plain fallback beside the extended value: exhibited
            # per reader.
            b"attachment; filename=relatorio.pdf; "
            b"filename*=UTF-8''relat%C3%B3rio.pdf",
            b"attachment; filename=a.pdf; filename=b.pdf",
            b"attachment; filename*0=a; filename*2=c",     # gap
            b"attachment; filename*1=a",                    # no 0
            b"attachment; filename*00=a",                   # zero
            b"attachment; filename*0=a; filename*1*=b",     # no cs
            b"attachment; filename*=''relat%C3%B3rio.pdf",  # blank
            b"attachment; filename*=UTF-8''a%ZZ.pdf",       # escape
            b"attachment; filename*=UTF-8a.pdf",            # no ''
            b"attachment; filename*=x-unknown''a.pdf",      # charset
            b"attachment; filename",                        # no =
            b"attachment; filename=a b.pdf",                # unquoted
            ):
        _rejects(_msg(_att(disposition)))
    # In Content-Type, every RFC 2231 parameter that decides how
    # bytes are read keeps the FE3 explicit rejection: never
    # silently ignored, in either format.  Round 203 measured the
    # one exception, ``name`` -- it decides no extraction, and the
    # ordinary accented attachment was 0 of 100 without it -- and
    # test_mail_corpus.py carries its decoding and its attacks.
    for ctype in (b"text/plain; charset*=UTF-8''utf-8",
                  b"application/pdf; boundary*0=abc",
                  b"text/plain; format*=UTF-8''flowed"):
        raw = _msg(_att(ctype=ctype))
        _rejects(raw)
        try:
            canonicalize_mail(raw)
        except ValueError:
            pass
        else:
            raise AssertionError("FE3 accepted a 2231 Content-Type")


def test_displayed_filename_attacks_reject():
    for disposition in (
            # Trojan Source in the attachment list: a right-to-left
            # override reverses the exhibited tail.
            b"attachment; filename*=UTF-8''invoice%E2%80%AEfdp.exe",
            b"attachment; filename*=UTF-8''a%1Bb.pdf",    # ESC
            b"attachment; filename*=UTF-8''a%00b.pdf",    # NUL
            b"attachment; filename*=UTF-8''a%E2%80%8Bb.pdf",  # ZWSP
            b"attachment; filename*=UTF-8''a%09b.pdf",    # tab
            b'attachment; filename=""',
            b'attachment; filename="   "',
            b'attachment; filename="invoice.pdf "',
            b'attachment; filename="invoice.pdf."',
            b'attachment; filename=".."',
            b'attachment; filename="../../invoice.pdf"',
            b'attachment; filename="C:invoice.pdf"',
            b'attachment; filename="invoice.txt:hidden"',
            b"attachment; filename=CON.txt",
            b'attachment; filename="=?UTF-8?Q?invoice.pdf?="',
            b"attachment; filename=" + b"a" * 252 + b".pdf",
            ):
        _rejects(_msg(_att(disposition)))
    # A backslash path is an escape to one parser and content to
    # another.
    _rejects(_msg(_att(b'attachment; filename="dir\\invoice.pdf"')))
    # Raw non-ASCII: FE3 accepts it still (round 175, parameters
    # are not decoded there) and FE4 rejects it -- the new format
    # is stricter without moving the old one.
    raw = _msg(_att('attachment; filename="relatório.pdf"'
                    .encode("utf-8")))
    canonicalize_mail(raw)                      # FE3: accepted
    _rejects(raw)                               # FE4: no charset
    # Genuinely right-to-left and accented names bind as written.
    hebrew = _msg(_att(
        ("attachment; filename*=UTF-8''"
         + "".join(f"%{b:02X}" for b in "חשבונית.pdf".encode()))
        .encode("ascii")))
    assert canonicalize_mail_fe4(hebrew).leaves()[1].filename \
        == "חשבונית.pdf"


def test_name_and_filename_must_agree():
    both = _msg(_att(ctype=b'application/pdf; name="invoice.pdf"'))
    assert canonicalize_mail_fe4(both).leaves()[1].filename \
        == "invoice.pdf"
    # Both slots present is not one slot present.
    assert _fe4(both) != _fe4(_msg())
    _rejects(_msg(_att(ctype=b'application/pdf; name="other.pdf"')))
    _rejects(_msg(_att(ctype=b'application/pdf; name="Invoice.pdf"')))
    # name alone still binds (the deprecated slot readers use).
    name_only = lambda n: _msg(_att(  # noqa: E731
        b"attachment", ctype=b'application/pdf; name="' + n + b'"'))
    assert _fe4(name_only(b"invoice.pdf")) \
        != _fe4(name_only(b"invoice.exe"))
    # Two dispositions on one entity, even of one type.
    _rejects(_msg(_att(extra=[
        b'Content-Disposition: attachment; filename="x.pdf"'])))


def test_disposition_claims_are_checked():
    dated = _msg(_att(
        b'attachment; filename="invoice.pdf"; '
        b'modification-date="Wed, 12 Feb 1997 16:29:51 -0500"'))
    assert _fe4(dated) != _fe4(_msg())
    _rejects(_msg(_att(
        b'attachment; filename="invoice.pdf"; '
        b'modification-date="yesterday"')))
    _rejects(_msg(_att(
        b'attachment; filename="invoice.pdf"; size=big')))
    # Size is approximate by definition (RFC 2183 section 2.7): a
    # wrong size binds as the claim it is, it does not reject.
    assert _fe4(_msg(_att(
        b'attachment; filename="invoice.pdf"; size=9999'))) \
        != _fe4(_msg())


def test_encoding_is_injective():
    # Bytes cannot shift between neighbouring fields.
    ab_c = _msg(_att(b'attachment; filename="ab"',
                     extra=[b"Content-Description: c"]))
    a_bc = _msg(_att(b'attachment; filename="a"',
                     extra=[b"Content-Description: bc"]))
    assert _fe4(ab_c) != _fe4(a_bc)
    # Nor between a parameter name and its value, nor across a
    # parameter count, nor between an absent and an empty field.
    leaf = lambda **kw: Entity("application/pdf", data=b"X", **kw)  # noqa: E731
    assert encode_entity(leaf(ct_params={"a": ("", "bc")})) \
        != encode_entity(leaf(ct_params={"ab": ("", "c")}))
    assert encode_entity(leaf(ct_params={"a": ("", "b"),
                                         "c": ("", "d")})) \
        != encode_entity(leaf(ct_params={"a": ("", "bc")}))
    assert encode_entity(leaf()) \
        != encode_entity(leaf(description=""))
    assert encode_entity(leaf(ct_params={"a": ("pt", "b")})) \
        != encode_entity(leaf(ct_params={"a": ("", "ptb")}))
    # Nor between two attachments' bytes, and a body leaf never
    # collides with a part carrying the body's bytes.
    two = lambda a, b: _multipart([  # noqa: E731
        PLAIN, _att(b"attachment", body=a),
        _att(b"attachment", body=b)])
    assert _fe4(two(b"AB", b"C")) != _fe4(two(b"A", b"BC"))
    assert encode_entity(Entity("text/plain", data=b"hi",
                                is_body=True)) \
        != encode_entity(Entity("text/plain", data=b"hi"))


def test_fe3_rejections_and_golden_are_untouched():
    # HTML-only mail, a security multipart and format=flowed have
    # no FE3 form, therefore no FE4 form.
    _rejects(HEAD + b"Content-Type: text/html\r\n\r\n<p>hi</p>\r\n")
    _rejects(_msg(subtype=b"signed"))
    _rejects(_multipart([
        _part([b"Content-Type: text/plain; format=flowed"], b"hi"),
        _att()]))
    plain = (b"From: Alice <alice@example.org>\r\n"
             b"To: bob@example.org\r\n"
             b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"Subject: Approved\r\n"
             b"Message-ID: <m1@example.org>\r\n\r\nYes.\r\n")
    body, headers, attachments = canonicalize_mail(plain)
    assert message_hash(body, headers, attachments, SALT, B_F).hex() \
        == ("5d945b209e15357cdf481274a6af234fe4be5b08f10b0715002e9b5"
            "29c2633d4")
    # The same message in FE4 is a different digest under its own
    # tag: no downgrade in either direction.
    assert message_hash_fe4(plain, SALT, B_F) \
        != message_hash(body, headers, attachments, SALT, B_F)


def test_freshness_salt_and_encapsulated_message():
    assert message_hash_fe4(_msg(), SALT, B_F) != _fe4(_msg())
    for salt in (b"", b"\x01" * 31, b"\x01" * 33, "x" * 32):
        try:
            message_hash_fe4(_msg(), salt)
        except ValueError:
            continue
        raise AssertionError(f"accepted salt {salt!r}")
    # A message/rfc822 leaf binds byte-exactly, inner names included.
    inner = lambda name: (  # noqa: E731
        b"From: c@example.org\r\nContent-Type: application/pdf\r\n"
        b"Content-Disposition: attachment; filename=" + name
        + b"\r\n\r\n%PDF")
    wrapped = lambda name: _msg(_att(  # noqa: E731
        b"attachment", ctype=b"message/rfc822", body=inner(name)))
    assert _fe4(wrapped(b"a.pdf")) != _fe4(wrapped(b"a.exe"))


def test_what_fe4_still_does_not_bind():
    # The honest unbound list in FE4.md, pinned so the claim cannot
    # drift wider than the code.  Each variant exhibits something a
    # presenter can still change under an FE4 signature.
    base = _fe4(_msg())
    variants = [
        # Uncovered top-level headers: Reply-To redirects the
        # answer, Sender and X-* say who and how urgent.
        _msg(extra=b"Reply-To: mallory@example.net\r\n"),
        _msg(extra=b"Sender: mallory@example.net\r\n"
                   b"X-Priority: 1\r\n"),
        _msg(extra=b"MIME-Version: 1.0\r\n"),
        # Unknown per-part headers and Content-MD5 (an integrity
        # claim over bytes the hash already binds; flipping it
        # manufactures a warning, not a different exhibit).
        _msg(_att(extra=[b"X-Scanned-By: nobody"])),
        _msg(_att(extra=[b"Content-MD5: Q2hlY2sgSW50ZWdyaXR5IQ=="])),
        # Multipart preamble and epilogue, which RFC 2046 tells
        # readers to ignore and some readers show anyway.
        _msg().replace(b"\r\n\r\n--B\r\n", b"\r\n\r\nPREAMBLE\r\n--B\r\n")
              .replace(b"--B--\r\n", b"--B--\r\nEPILOGUE\r\n"),
        # Comments, which are CFWS in every field FE4 reads.
        _msg(_att(b'attachment (trust me); filename="invoice.pdf"')),
    ]
    for variant in variants:
        assert _fe4(variant) == base, variant
    # A boundary parameter on a leaf is not dressing, it is an
    # unknown parameter, and unknown parameters bind.
    assert _fe4(_msg(_att(ctype=b"application/pdf; boundary=X"))) \
        != base
    # Homoglyphs are bound exactly and judged not at all: a
    # Cyrillic look-alike is a different name and a different
    # hash, but nothing here calls it deceptive.
    cyrillic = _msg(_att(
        ("attachment; filename*=UTF-8''"
         + "".join(f"%{b:02X}" for b in "invoicе.pdf".encode()))
        .encode("ascii")))
    assert _fe4(cyrillic) != base
    # NFC, as everywhere in the freeze: e plus a combining acute
    # is the same exhibited name as the precomposed letter.
    decomposed = _msg(_att(
        ("attachment; filename*=UTF-8''"
         + "".join(f"%{b:02X}"
                   for b in "relato\u0301rio.pdf".encode()))
        .encode("ascii")))
    precomposed = _msg(_att(
        b"attachment; filename*=UTF-8''relat%C3%B3rio.pdf"))
    assert _fe4(decomposed) == _fe4(precomposed)


def test_golden_vector_fe4():
    # Frozen vector: any change that moves this hash is a new
    # format (a new tag), never a silent edit to FE4.
    assert _fe4(_msg()).hex() == GOLDEN_FE4_HASH


GOLDEN_FE4_HASH = ("10624877f0ffe7f7ea46f433c3db0a96172c17f0901aa6319"
                   "4a54ba2db120c86")
