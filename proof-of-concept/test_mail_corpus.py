#!/usr/bin/env python3
"""Round 203: ordinary mail diversity, measured and kept measured.

The corpus table itself lives in the round log and regenerates with
``python3 mail_corpus.py``; these tests pin the shape of that table
(every class, a fixed slice, exact counts) so a future hardening
round that silently makes ordinary mail unhashable fails here, and
they carry the adversarial half of every loosening round 203 made:
RFC 2231 ``name`` in Content-Type, a quoted semicolon, charset
aliases, a bare UTC zone, one leading byte-order mark.
"""

import base64
import hashlib

import mail_corpus
from mail_canonical import canonicalize_mail
from mail_fe4 import canonicalize_mail_fe4, message_hash_fe4

HEAD = (b"From: Ana Souza <ana@example.org>\r\n"
        b"To: bruno@example.net\r\n"
        b"Date: Thu, 17 Dec 2026 21:00:00 -0300\r\n"
        b"Subject: Relatorio\r\nMIME-Version: 1.0\r\n")


def _rejects(raw, fe4=True):
    fn = canonicalize_mail_fe4 if fe4 else canonicalize_mail
    try:
        fn(raw)
    except ValueError as exc:
        return str(exc)
    raise AssertionError("accepted what should reject")


def _with_attachment(ctype, disposition):
    return (HEAD + b'Content-Type: multipart/mixed; boundary="B"\r\n'
            b"\r\n--B\r\nContent-Type: text/plain; charset=utf-8\r\n"
            b"\r\nSegue o documento.\r\n--B\r\n"
            b"Content-Type: " + ctype + b"\r\n"
            b"Content-Transfer-Encoding: base64\r\n"
            b"Content-Disposition: " + disposition + b"\r\n\r\n"
            + base64.b64encode(b"%PDF-1.7 conteudo")
            + b"\r\n--B--\r\n")


def _fe4(raw):
    return message_hash_fe4(canonicalize_mail_fe4(raw), b"s" * 32)


# (FE3, FE4) of the first eight messages of every class.  The full
# counts are the round log's; this slice is the tripwire.
_EXPECTED = {
    "unwrapped 8-bit long lines": (0, 0),
    "HTML-only": (0, 0),
    "attachment, encoded-word name": (0, 0),
    "attachment, raw UTF-8 name": (4, 0),
    "attachment, plain+extended fallback": (8, 0),
    "encoded-word headers": (4, 4),
    "format=flowed": (0, 0),
    "delivery report": (0, 0),
    "security multipart": (0, 0),
    "windows-1252 bytes, iso label": (0, 0),
}


def test_corpus_classes_keep_their_measured_shape():
    for label, (count, builder) in mail_corpus.CLASSES.items():
        if "large" in label:
            raw = builder(mail_corpus._rng(label, 0), 0)
            assert len(raw) > 1024 * 1024
            canonicalize_mail_fe4(raw)
            continue
        got = [0, 0]
        for index in range(8):
            raw = builder(mail_corpus._rng(label, index), index)
            for slot, fn in enumerate((canonicalize_mail,
                                       canonicalize_mail_fe4)):
                try:
                    fn(raw)
                except ValueError:
                    pass
                else:
                    got[slot] += 1
        assert tuple(got) == _EXPECTED.get(label, (8, 8)), \
            (label, got)


def test_corpus_is_deterministic_and_fictional():
    def digest():
        h = hashlib.sha256()
        for label, index, raw in mail_corpus.generate(limit=2):
            h.update(label.encode())
            h.update(raw)
        return h.hexdigest()
    assert digest() == digest()
    assert sum(n for n, _ in mail_corpus.CLASSES.values()) > 2000
    for _label, _index, raw in mail_corpus.generate(limit=2):
        # Fictional people on example domains in every head.
        head = raw.split(b"\r\n\r\n", 1)[0]
        assert b"example" in head


def test_rfc2231_name_binds_and_its_attacks_reject():
    both = _with_attachment(
        b"application/pdf; name*=UTF-8''relat%C3%B3rio.pdf",
        b"attachment; filename*=UTF-8''relat%C3%B3rio.pdf")
    assert canonicalize_mail_fe4(both).leaves()[1].filename \
        == "relatório.pdf"
    # Name alone binds, and flipping it moves the FE4 hash -- the
    # name is in the hash, never around it.  FE3, which never bound
    # a name in any spelling, keeps its declared limit.
    alone = _with_attachment(
        b"application/pdf; name*=UTF-8''relat%C3%B3rio.pdf",
        b"attachment")
    flipped = _with_attachment(
        b"application/pdf; name*=UTF-8''relat%C3%B3rio.pdf.exe",
        b"attachment")
    assert _fe4(alone) != _fe4(flipped)
    assert canonicalize_mail(alone) == canonicalize_mail(flipped)
    # Continuations and a charset respelling are the same name.
    split = _with_attachment(
        b"application/pdf; name*0*=UTF-8''relat%C3%B3; "
        b'name*1="rio.pdf"', b"attachment")
    assert _fe4(split) == _fe4(alone)
    iso = _with_attachment(
        b"application/pdf; name*=ISO-8859-1''relat%F3rio.pdf",
        b"attachment")
    assert _fe4(iso) == _fe4(alone)
    for ctype, disposition in (
            # A name and a filename that disagree: two exhibits.
            (b"application/pdf; name*=UTF-8''relat%C3%B3rio.pdf",
             b"attachment; filename=outro.pdf"),
            # Trojan Source, a path, a control, in the new spelling.
            (b"application/pdf; name*=UTF-8''invoice%E2%80%AEfdp.exe",
             b"attachment"),
            (b"application/pdf; name*=UTF-8''..%2F..%2Finvoice.pdf",
             b"attachment"),
            (b"application/pdf; name*=UTF-8''a%1Bb.pdf",
             b"attachment"),
            # A plain fallback beside the extended value, a gap, a
            # blank charset over non-ASCII, a malformed escape.
            (b"application/pdf; name=relatorio.pdf; "
             b"name*=UTF-8''relat%C3%B3rio.pdf", b"attachment"),
            (b"application/pdf; name*0=a; name*2=c", b"attachment"),
            (b"application/pdf; name*=''relat%C3%B3rio.pdf",
             b"attachment"),
            (b"application/pdf; name*=UTF-8''a%ZZ.pdf",
             b"attachment")):
        _rejects(_with_attachment(ctype, disposition))
    # Everything that decides how bytes are read still rejects in
    # extended form, in FE3 first.
    for ctype in (b"text/plain; charset*=UTF-8''utf-8",
                  b"application/pdf; boundary*0=abc",
                  b"text/plain; format*=UTF-8''flowed",
                  b"application/pdf; title*=UTF-8''x"):
        _rejects(_with_attachment(ctype, b"attachment"), fe4=False)


def test_quoted_semicolon_is_content_not_a_separator():
    raw = _with_attachment(
        b'application/pdf; name="ata; versao final.pdf"',
        b'attachment; filename="ata; versao final.pdf"')
    assert canonicalize_mail_fe4(raw).leaves()[1].filename \
        == "ata; versao final.pdf"
    # The parameters after it are still parameters, and a duplicate
    # or a malformed one after a quoted semicolon still rejects.
    _rejects(_with_attachment(
        b'application/pdf; name="a;b.pdf"; name="c.pdf"',
        b"attachment"), fe4=False)
    _rejects(_with_attachment(
        b'application/pdf; name="a;b.pdf"; charset*=UTF-8\'\'utf-8',
        b"attachment"), fe4=False)
    _rejects(_with_attachment(
        b'application/pdf; name="unterminated.pdf',
        b"attachment"), fe4=False)


def test_charset_aliases_name_one_charset_each():
    def mail(label, data):
        return (HEAD + b"Content-Type: text/plain; charset="
                + label + b"\r\nContent-Transfer-Encoding: 8bit"
                b"\r\n\r\n" + data)
    text = "Relatório de dezembro, ção e orçamento.\r\n"
    for alias, real in ((b"iso8859-1", "iso-8859-1"),
                        (b"latin-1", "iso-8859-1"),
                        (b"cp1252", "windows-1252"),
                        (b"iso8859-15", "iso-8859-15")):
        data = text.encode(real)
        assert canonicalize_mail(mail(alias, data))[0] == text
        assert _fe4(mail(alias, data)) \
            == _fe4(mail(real.encode(), data))
    # No disputed label came with them.
    for label in (b"ansi", b"default", b"latin", b"x-user-defined",
                  b"unknown-8bit", b"utf-7"):
        _rejects(mail(label, b"texto\r\n"), fe4=False)


def test_bare_utc_binds_and_local_abbreviations_do_not():
    def mail(zone):
        return (b"From: ana@example.org\r\nDate: Thu, 17 Dec 2026 "
                b"21:00:00 " + zone + b"\r\n\r\nCorpo.\r\n")
    assert canonicalize_mail(mail(b"UTC"))[1]["date"].endswith("UTC")
    canonicalize_mail(b"From: ana@example.org\r\n"
                      b"Date: Wed, 31 Dec 2025 23:59:60 UTC\r\n"
                      b"\r\nCorpo.\r\n")
    # Read at different offsets by different readers, and across
    # daylight saving: still no frozen form.
    for zone in (b"BRT", b"CET", b"IST", b"UTC-3", b"+00:00"):
        _rejects(mail(zone), fe4=False)


def test_one_leading_byte_order_mark_is_a_signature():
    def mail(data):
        return (HEAD + b"Content-Type: text/plain; charset=UTF-8\r\n"
                b"Content-Transfer-Encoding: 8bit\r\n\r\n" + data)
    body = "Relatório aprovado.\r\n".encode("utf-8")
    marked = mail(b"\xef\xbb\xbf" + body)
    assert canonicalize_mail(marked) == canonicalize_mail(mail(body))
    assert _fe4(marked) == _fe4(mail(body))
    # A second mark, or one inside, is invisible format again.
    _rejects(mail(b"\xef\xbb\xbf\xef\xbb\xbf" + body), fe4=False)
    _rejects(mail(b"aprovado\xef\xbb\xbf.\r\n"), fe4=False)


def test_html_only_refuses_and_bound_html_cannot_be_swapped():
    # The council decision of round 203, kept by test: HTML-only
    # has no FE3/FE4 form, however ordinary -- simple, remote
    # images, hidden CSS, a script -- because the body slot of both
    # digests is decoded text and no canonical rendering exists.
    # What does bind is the HTML beside a plain body: its bytes are
    # in the hash, so a swapped exhibit fails.
    for index in range(8):
        raw = mail_corpus.CLASSES["HTML-only"][1](
            mail_corpus._rng("HTML-only", index), index)
        assert "HTML-only" in _rejects(raw)
    def alternative(html):
        return (HEAD + b"Content-Type: multipart/alternative; "
                b'boundary="B"\r\n\r\n--B\r\n'
                b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                b"Valor aprovado: R$ 100,00.\r\n--B\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n\r\n"
                + html + b"\r\n--B--\r\n")
    honest = alternative(b"<p>Valor aprovado: R$ 100,00.</p>")
    swapped = alternative(b"<p>Valor aprovado: R$ 900,00.</p>")
    hidden = alternative(
        b'<p style="display:none">R$ 100,00</p><p>R$ 900,00</p>')
    assert _fe4(honest) != _fe4(swapped)
    assert _fe4(honest) != _fe4(hidden)


def test_speed_paths_change_no_reading():
    # Round 203's two optimizations, judged by what they must not
    # change: a bad character at the very end of a long body or
    # subject rejects with its own reason (distinct characters),
    # and a content line that merely begins like the boundary is
    # content (the marker fast path).
    long_body = (HEAD + b"Content-Type: text/plain; charset=utf-8"
                 b"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
                 + ("linha comum de relatório\r\n" * 4000).encode()
                 + "fim\u202eoculto\r\n".encode())
    assert "bidi" in _rejects(long_body, fe4=False)
    subject = b" ".join([b"relatorio"] * 2000)
    folded = b"\r\n ".join(subject[n:n + 70]
                           for n in range(0, len(subject), 70))
    raw = (b"From: ana@example.org\r\n"
           b"Date: Thu, 17 Dec 2026 21:00:00 -0300\r\n"
           b"Subject: " + folded + b" =?UTF-8?B?"
           + base64.b64encode("fim\u202e".encode()) + b"?=\r\n"
           b"\r\nCorpo.\r\n")
    _rejects(raw, fe4=False)
    tricky = (HEAD + b'Content-Type: multipart/mixed; boundary="B"'
              b"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n"
              b"--B nao e delimitador\r\n--BX tambem nao\r\n"
              b"texto final\r\n--B--\r\n")
    body, _headers, _atts = canonicalize_mail(tricky)
    assert "--B nao e delimitador" in body
    assert "--BX tambem nao" in body
    assert canonicalize_mail_fe4(tricky).body == body
