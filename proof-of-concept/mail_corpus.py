#!/usr/bin/env python3
"""A reproducible synthetic corpus of ordinary mail, and its measure.

Round 203.  Until this round every document in this repository said,
honestly, that real-world mail diversity was unmeasured: the freeze
was hardened against attacks one at a time, and nobody had counted
how much ordinary honest mail FE3 and FE4 accept without complaint.
This module is that count's instrument.

No personal mail is in it, and no downloaded corpus either.  A public
test corpus would need a clear licence and a privacy story for every
message in it; instead every message here is generated, from a fixed
seed, in the shapes ordinary producers emit -- webmail and desktop
and mobile clients, bulk and transactional senders, mailing lists,
calendar systems, legacy software in the charsets Brazilian mail
actually uses -- with fictional people on example domains and no
company named anywhere.  The shapes are the point, not the prose:
multipart skeletons, transfer encodings, header spellings, filename
forms, line lengths and the known producer quirks (an RFC 2231
``name*=`` beside ``filename*=``, an encoded-word filename, raw
UTF-8 in a disposition, a byte-order mark, windows-1252 bytes under
an iso-8859-1 label, unwrapped 8-bit paragraphs, ``format=flowed``,
HTML-only bulk mail, a delivery report, a security multipart).
RFC-shaped examples are one class of their own.

What a synthetic corpus can and cannot say, stated before the
numbers: it measures the shapes it was told about, at the rates it
was told, so its aggregate acceptance rate is a property of this
corpus, not of the world's mail.  The per-class table is the result;
the aggregate is only its sum.  A class at 0% is a real finding about
that shape; a claim like "x% of real mail" would need a licensed,
representative sample this project does not have, and is not made.

Usage:
    python3 mail_corpus.py                 # the table, markdown
    python3 mail_corpus.py --json          # the same, machine-read
    python3 mail_corpus.py --performance   # timing cases, not tests

Deterministic: the same seed generates byte-identical messages, so
the table in the round log can be regenerated from this repository
alone.  Generation uses only the standard library.
"""

import base64
import hashlib
import json
import random
import re
import sys
import time
from email.header import Header
from email.quoprimime import body_encode as _qp_encode

SEED = 20261217

_NAMES = ("Ana Souza", "Bruno Lima", "Carla Menezes", "Diego Ramos",
          "Elisa Prado", "Fábio Nunes", "Gisele Barros",
          "Heitor Sales", "Inês Duarte", "João Pedro Alves",
          "Lúcia Ferreira", "Marcos Vieira", "Natália Rocha",
          "Otávio Pinto", "Paula Ribeiro", "Rafael Costa",
          "Sílvia Mendes", "Tiago Barbosa", "Vera Lúcia Santos",
          "André Carvalho")
_DOMAINS = ("example.org", "example.net", "example.com",
            "mail.example.org", "empresa.example.net")
_SUBJECTS = ("Relatório mensal de dezembro",
             "Reunião de quinta-feira às 14h",
             "Contrato assinado e anexos",
             "Confirmação de recebimento",
             "Orçamento atualizado — revisão 3",
             "Ata da assembleia e providências",
             "Boleto com vencimento em janeiro",
             "Resposta ao ofício nº 42/2026",
             "Planilha de custos do trimestre",
             "Convite: apresentação do projeto",
             "Documentos para análise jurídica",
             "Férias em janeiro e substituições")
_SENTENCES = (
    "Segue em anexo o relatório com os números fechados do mês.",
    "A reunião ficou marcada para quinta-feira, às quatorze horas.",
    "O valor total é de R$ 1.234,56, com vencimento em dez dias.",
    "Conferi as cláusulas terceira e quarta e não encontrei óbice.",
    "A documentação completa está na pasta compartilhada da equipe.",
    "Peço a gentileza de confirmar o recebimento desta mensagem.",
    "O prazo para manifestação termina na próxima segunda-feira.",
    "Atualizei a planilha com as despesas de novembro e dezembro.",
    "A assinatura do contrato depende apenas da revisão final.",
    "Encaminho a ata assinada e a lista de presença da assembleia.",
    "Qualquer dúvida, estou à disposição pelo telefone do escritório.",
    "O índice de reajuste aplicado foi o previsto no contrato.",
    "As certidões vencem no fim do mês e já pedi a renovação.",
    "O parecer conclui pela regularidade do procedimento adotado.")
_ZONES = ("-0300", "-0300", "-0300", "-0400", "-0200", "+0000",
          "-0800", "+0100", "+0530", "+0900")
_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def _rng(label, index):
    return random.Random(f"{SEED}:{label}:{index}")


def _person(rng):
    name = rng.choice(_NAMES)
    local = re.sub(r"[^a-z ]", "", name.lower().translate(
        str.maketrans("áâãéêíóôõúüç", "aaaeeiooouuc"))).replace(
            " ", ".")
    return name, f"{local}@{rng.choice(_DOMAINS)}"


def _encoded(text, charset="utf-8"):
    """RFC 2047, folded by the standard library like a real client."""
    if charset.startswith("iso-"):
        text = text.replace("\u2014", "-").replace("\u2705", "")
    return Header(text, charset).encode().replace("\n", "\r\n")


def _address(rng, charset="utf-8"):
    name, addr = _person(rng)
    if all(ord(c) < 128 for c in name):
        return f"{name} <{addr}>"
    return f"{_encoded(name, charset)} <{addr}>"


def _date(rng, zone=None, weekday=True, comment=""):
    day = rng.randint(1, 28)
    month = rng.choice(("Jan", "Mar", "Jun", "Sep", "Nov", "Dec"))
    stamp = (f"{day:02d} {month} 2026 {rng.randint(0, 23):02d}:"
             f"{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d} "
             f"{zone or rng.choice(_ZONES)}{comment}")
    return f"{rng.choice(_WEEKDAYS)}, {stamp}" if weekday else stamp


def _message_id(rng):
    token = hashlib.sha256(
        str(rng.random()).encode()).hexdigest()[:24]
    return f"<{token}@{rng.choice(_DOMAINS)}>"


def _paragraph(rng, sentences=None):
    count = sentences or rng.randint(2, 6)
    return " ".join(rng.choice(_SENTENCES) for _ in range(count))


def _text_body(rng, paragraphs=None):
    count = paragraphs or rng.randint(1, 5)
    parts = ["Prezados,", ""]
    for _ in range(count):
        parts += [_paragraph(rng), ""]
    parts += ["Atenciosamente,", rng.choice(_NAMES)]
    return "\r\n".join(parts) + "\r\n"


def _wrap(text, width=72):
    out = []
    for line in text.split("\r\n"):
        while len(line) > width:
            cut = line.rfind(" ", 0, width)
            if cut <= 0:
                break
            out.append(line[:cut])
            line = line[cut + 1:]
        out.append(line)
    return "\r\n".join(out)


def _qp(text, charset="utf-8"):
    return _qp_encode(text.encode(charset).decode("latin-1"),
                      maxlinelen=76).encode("ascii")


def _b64(data):
    return base64.encodebytes(data).replace(b"\n", b"\r\n")


def _binary(rng, size, magic=b"%PDF-1.7\r\n"):
    return magic + rng.randbytes(max(0, size - len(magic)))


def _headers(rng, subject=None, extra=(), charset="utf-8",
             date=None, to=None, message_id=True):
    lines = [f"From: {_address(rng, charset)}",
             f"To: {to or _address(rng, charset)}",
             f"Date: {date or _date(rng)}"]
    if message_id:
        lines.append(f"Message-ID: {_message_id(rng)}")
    if subject is None:
        subject = rng.choice(_SUBJECTS)
    if subject is not False:
        lines.append("Subject: " + (
            subject if all(ord(c) < 128 for c in subject)
            else _encoded(subject, charset)))
    lines += list(extra)
    return lines


def _assemble(header_lines, body):
    head = "\r\n".join(header_lines).encode("utf-8")
    if isinstance(body, str):
        body = body.encode("utf-8")
    return head + b"\r\n\r\n" + body


def _plain_part(rng, charset="utf-8", encoding="quoted-printable",
                label=None, text=None, extra_params=""):
    text = _wrap(text or _text_body(rng))
    if encoding == "quoted-printable":
        data = _qp(text, charset)
    elif encoding == "base64":
        data = _b64(text.encode(charset))
    else:
        data = text.encode(charset)
    head = (f"Content-Type: text/plain; charset={label or charset}"
            f"{extra_params}\r\n"
            f"Content-Transfer-Encoding: {encoding}")
    return head.encode("ascii") + b"\r\n\r\n" + data


def _html(rng, heavy=False, remote=True, style=True, script=False):
    rows = ""
    if heavy:
        rows = "".join(
            f'<tr><td style="padding:8px;border:1px solid #ddd">'
            f"Item {n}</td><td>R$ {n * 137},00</td>"
            f"<td>{rng.choice(_SENTENCES)}</td></tr>"
            for n in range(1, rng.randint(12, 30)))
    image = ('<img src="https://example.org/banner.png" width="600">'
             if remote else "")
    css = ("<style>body{font-family:sans-serif;color:#222}"
           ".oculto{display:none}</style>" if style else "")
    return ("<!DOCTYPE html>\r\n<html><head><meta charset=\"utf-8\">"
            f"{css}</head><body>{image}<h1>"
            f"{rng.choice(_SUBJECTS)}</h1>"
            + "".join(f"<p>{_paragraph(rng)}</p>"
                      for _ in range(rng.randint(2, 5)))
            + f"<table>{rows}</table>"
            '<p><a href="https://example.org/documento?id='
            f'{rng.randint(100000, 999999)}">Abrir documento</a></p>'
            + ("<script>var x = 1;</script>" if script else "")
            + "</body></html>\r\n")


def _html_part(rng, encoding="quoted-printable", **kw):
    text = _html(rng, **kw)
    data = (_qp(text) if encoding == "quoted-printable"
            else _b64(text.encode("utf-8")))
    return (b"Content-Type: text/html; charset=UTF-8\r\n"
            b"Content-Transfer-Encoding: "
            + encoding.encode("ascii") + b"\r\n\r\n" + data)


def _multipart(rng, subtype, parts, params="", preamble=True):
    boundary = ("----=_Part_" + hashlib.sha256(
        str(rng.random()).encode()).hexdigest()[:24])
    body = (b"This is a multi-part message in MIME format.\r\n"
            if preamble else b"")
    for part in parts:
        body += f"--{boundary}\r\n".encode("ascii") + part
        if not part.endswith(b"\r\n"):
            body += b"\r\n"
    body += f"--{boundary}--\r\n".encode("ascii")
    ctype = (f'Content-Type: multipart/{subtype};{params} '
             f'boundary="{boundary}"')
    return ctype, body


def _message(rng, ctype, body, **kw):
    extra = list(kw.pop("extra", ())) + ["MIME-Version: 1.0", ctype]
    return _assemble(_headers(rng, extra=extra, **kw), body)


def _attachment(rng, ctype_params, disposition, size=None,
                maintype="application/pdf", magic=b"%PDF-1.7\r\n"):
    data = _binary(rng, size or rng.randint(4_000, 90_000), magic)
    head = (f"Content-Type: {maintype}{ctype_params}\r\n"
            "Content-Transfer-Encoding: base64\r\n"
            f"Content-Disposition: {disposition}")
    return head.encode("utf-8") + b"\r\n\r\n" + _b64(data)


def _with_attachment(rng, attachment, alternative=False):
    first = _plain_part(rng)
    if alternative:
        ctype, alt = _multipart(
            rng, "alternative", [first, _html_part(rng)])
        first = ctype.encode("ascii") + b"\r\n\r\n" + alt
    ctype, body = _multipart(rng, "mixed", [first, attachment])
    return _message(rng, ctype, body)


# ---------------------------------------------------------------------------
# The classes.  One function per shape; the index picks the variant a
# producer of that shape is known to emit, the rng the content.

def _c_plain_utf8_qp(rng, i):
    part = _plain_part(rng)
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(rng, extra=["MIME-Version: 1.0"])
                     + head.decode().split("\r\n"), body)


def _c_plain_iso(rng, i):
    encoding = "quoted-printable" if i % 2 else "8bit"
    part = _plain_part(rng, "iso-8859-1", encoding,
                       label='"ISO-8859-1"' if i % 3 else "iso-8859-1")
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(rng, charset="iso-8859-1",
                              extra=["MIME-Version: 1.0"])
                     + head.decode().split("\r\n"), body)


def _c_plain_windows1252(rng, i):
    text = _text_body(rng).replace(
        "Prezados,", "Prezados,").replace(
        "R$ 1.234,56", "R$ 1.234,56 — “valor fechado”")
    part = _plain_part(rng, "windows-1252",
                       "quoted-printable" if i % 2 else "8bit",
                       label="Windows-1252", text=text)
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(rng, charset="windows-1252",
                              extra=["MIME-Version: 1.0"])
                     + head.decode().split("\r\n"), body)


def _c_charset_aliases(rng, i):
    # Labels ordinary producers write for allowlisted charsets.
    label, charset = (("iso8859-1", "iso-8859-1"),
                      ("ISO8859-1", "iso-8859-1"),
                      ("latin-1", "iso-8859-1"),
                      ("cp1252", "windows-1252"),
                      ("utf_8", "utf-8"),
                      ("iso8859-15", "iso-8859-15"))[i % 6]
    part = _plain_part(rng, charset, "quoted-printable", label=label)
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(rng, extra=["MIME-Version: 1.0"])
                     + head.decode().split("\r\n"), body)


def _c_plain_us_ascii(rng, i):
    text = ("Dear all,\r\n\r\nThe report is attached to the shared "
            "folder and the meeting is on Thursday at two.\r\n"
            "Please confirm receipt.\r\n\r\nRegards,\r\n"
            f"{rng.choice(('Ana Souza', 'Bruno Lima'))}\r\n")
    return _assemble(_headers(
        rng, subject="Monthly report and Thursday meeting",
        extra=["MIME-Version: 1.0",
               "Content-Type: text/plain; charset=us-ascii",
               "Content-Transfer-Encoding: 7bit"]), text)


def _c_legacy_no_mime(rng, i):
    # Pre-MIME shape still emitted by old scripts: no MIME-Version,
    # no Content-Type, GMT, a comment in the date.
    return _assemble(_headers(
        rng, subject="Backup concluido sem erros",
        date=_date(rng, zone="GMT" if i % 2 else "+0000",
                   comment=" (UTC)" if i % 2 == 0 else "")),
        "A rotina terminou sem erros.\r\nRegistros: "
        f"{rng.randint(1000, 99999)}\r\n")


def _c_long_lines_8bit(rng, i):
    # An unwrapped 8-bit paragraph, as some web and script producers
    # emit it: one logical line far past 998 octets.
    text = " ".join(_paragraph(rng, 6) for _ in range(4)) + "\r\n"
    return _assemble(_headers(rng, extra=[
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=UTF-8",
        "Content-Transfer-Encoding: 8bit"]), text.encode("utf-8"))


def _c_alternative(rng, i):
    ctype, body = _multipart(rng, "alternative",
                             [_plain_part(rng), _html_part(rng)])
    return _message(rng, ctype, body)


def _c_html_only(rng, i):
    # Bulk and transactional HTML with no plain alternative:
    # remote images, a style block with a hidden class, sometimes
    # a script tag a reader will strip, sometimes inline images.
    if i % 4 == 3:
        image = _attachment(
            rng, '; name="banner.png"', "inline", size=8_000,
            maintype="image/png", magic=b"\x89PNG\r\n\x1a\n")
        image = image.replace(
            b"Content-Disposition: inline",
            b"Content-Disposition: inline\r\n"
            b"Content-ID: <banner1@example.org>")
        ctype, body = _multipart(
            rng, "related", [_html_part(rng, heavy=True), image],
            params=' type="text/html";')
        return _message(rng, ctype, body)
    part = _html_part(rng, heavy=bool(i % 2), script=i % 5 == 4,
                      encoding="base64" if i % 3 else
                      "quoted-printable")
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(rng, extra=["MIME-Version: 1.0"])
                     + head.decode().split("\r\n"), body)


def _c_attachment_ascii(rng, i):
    name, maintype, magic = (
        ("relatorio.pdf", "application/pdf", b"%PDF-1.7\r\n"),
        ("planilha.xlsx", "application/vnd.openxmlformats-"
         "officedocument.spreadsheetml.sheet", b"PK\x03\x04"),
        ("documentos.zip", "application/zip", b"PK\x03\x04"),
        ("foto.jpg", "image/jpeg", b"\xff\xd8\xff\xe0"),
        ("dados.csv", "text/csv", b"mes;valor\r\n"))[i % 5]
    disposition = f'attachment; filename="{name}"'
    if i % 3 == 0:
        disposition += f"; size={rng.randint(1000, 99999)}"
    return _with_attachment(rng, _attachment(
        rng, f'; name="{name}"', disposition, maintype=maintype,
        magic=magic), alternative=bool(i % 2))


def _accented(rng, i):
    return ("relatório.pdf", "contrato assinado ç.pdf",
            "orçamento 2026.xlsx", "certidão negativa.pdf",
            "ata da reunião.pdf", "planilha de custos ç.xlsx")[i % 6]


def _rfc2231(name):
    from urllib.parse import quote
    return "UTF-8''" + quote(name, safe="!#$&+-.^_`|~")


def _c_attachment_2231_both(rng, i):
    # The ordinary desktop shape for a non-ASCII name: the extended
    # form in Content-Type name and in the disposition alike.
    name = _accented(rng, i)
    return _with_attachment(rng, _attachment(
        rng, f"; name*={_rfc2231(name)}",
        f"attachment; filename*={_rfc2231(name)}"),
        alternative=bool(i % 2))


def _c_attachment_2231_disposition(rng, i):
    name = _accented(rng, i)
    if i % 3 == 2:      # a long name split over continuations
        disposition = ("attachment; filename*0*=UTF-8''"
                       "relat%C3%B3rio%20final%20do%20trimestre; "
                       'filename*1=" de dezembro.pdf"')
    else:
        disposition = f"attachment; filename*={_rfc2231(name)}"
    return _with_attachment(rng, _attachment(rng, "", disposition))


def _c_attachment_encoded_word(rng, i):
    name = _accented(rng, i)
    word = Header(name, "utf-8").encode()
    return _with_attachment(rng, _attachment(
        rng, f'; name="{word}"', f'attachment; filename="{word}"'))


def _c_attachment_raw_utf8(rng, i):
    name = _accented(rng, i)
    params = f'; name="{name}"' if i % 2 else ""
    return _with_attachment(rng, _attachment(
        rng, params, f'attachment; filename="{name}"'))


def _c_attachment_fallback(rng, i):
    # A plain ASCII fallback beside the extended value.
    return _with_attachment(rng, _attachment(
        rng, "", 'attachment; filename="relatorio.pdf"; '
        f"filename*={_rfc2231(_accented(rng, i))}"))


def _c_attachment_punctuation(rng, i):
    name = ("relatorio (final) v2.pdf", "contrato, aditivo 1.pdf",
            "ata; versao final.pdf",
            "orcamento [revisado].pdf")[i % 4]
    return _with_attachment(rng, _attachment(
        rng, f'; name="{name}"', f'attachment; filename="{name}"'))


def _c_inline_related(rng, i):
    images = []
    for n in range(rng.randint(1, 3)):
        image = _attachment(
            rng, f'; name="imagem{n}.png"', "inline", size=6_000,
            maintype="image/png", magic=b"\x89PNG\r\n\x1a\n")
        # A Content-ID with no @ is a major producer's spelling.
        token = hashlib.sha256(
            str(rng.random()).encode()).hexdigest()[:16]
        cid = (f"<ii_{token}>" if i % 2
               else f"<imagem{n}@example.org>")
        images.append(image.replace(
            b"Content-Disposition: inline",
            b"Content-Disposition: inline\r\nContent-ID: "
            + cid.encode()))
    ctype, alt = _multipart(rng, "alternative",
                            [_plain_part(rng),
                             _html_part(rng, remote=False)])
    inner = ctype.encode() + b"\r\n\r\n" + alt
    ctype, body = _multipart(rng, "related", [inner] + images,
                             params=' type="multipart/alternative";')
    return _message(rng, ctype, body)


def _c_calendar(rng, i):
    ics = ("BEGIN:VCALENDAR\r\nPRODID:-//Example//Calendar//PT\r\n"
           "VERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\n"
           "UID:" + hashlib.sha256(
               str(rng.random()).encode()).hexdigest()[:24]
           + "@example.org\r\n"
           "DTSTAMP:20261217T210000Z\r\nDTSTART:20261218T170000Z\r\n"
           "DTEND:20261218T180000Z\r\n"
           "SUMMARY:Reunião de planejamento\r\n"
           "LOCATION:Sala 3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
    calendar = (b"Content-Type: text/calendar; charset=UTF-8; "
                b"method=REQUEST\r\nContent-Transfer-Encoding: "
                b"quoted-printable\r\n\r\n" + _qp(ics))
    if i % 2:
        ctype, body = _multipart(rng, "alternative",
                                 [_plain_part(rng), calendar])
    else:
        invite = _attachment(
            rng, '; name="convite.ics"',
            'attachment; filename="convite.ics"', size=900,
            maintype="text/calendar", magic=b"BEGIN:VCALENDAR\r\n")
        ctype, body = _multipart(rng, "mixed",
                                 [_plain_part(rng), invite])
    return _message(rng, ctype, body,
                    subject="Convite: reunião de planejamento")


def _c_forwarded(rng, i):
    inner = _assemble(_headers(rng, extra=[
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=UTF-8",
        "Content-Transfer-Encoding: quoted-printable"]),
        _qp(_wrap(_text_body(rng))))
    forwarded = (b"Content-Type: message/rfc822\r\n"
                 b"Content-Disposition: attachment; "
                 b'filename="mensagem.eml"\r\n\r\n' + inner)
    ctype, body = _multipart(rng, "mixed",
                             [_plain_part(rng), forwarded])
    return _message(rng, ctype, body,
                    subject="Enc: " + rng.choice(_SUBJECTS))


def _c_reply_thread(rng, i):
    references = " ".join(_message_id(rng)
                          for _ in range(rng.randint(2, 9)))
    folded = _fold(references)
    quoted = "\r\n".join(
        "> " + line for line in _wrap(_text_body(rng)).split("\r\n"))
    text = (_text_body(rng, 2) + "\r\nEm 17 de dezembro de 2026, "
            "escreveu:\r\n" + quoted + "\r\n")
    part = _plain_part(rng, text=text)
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(
        rng, subject="Re: " + rng.choice(_SUBJECTS),
        extra=[f"In-Reply-To: {_message_id(rng)}",
               f"References: {folded}", "MIME-Version: 1.0"])
        + head.decode().split("\r\n"), body)


def _fold(value, width=72):
    lines, current = [], ""
    for word in value.split(" "):
        if current and len(current) + 1 + len(word) > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    lines.append(current)
    return "\r\n ".join(lines)


def _c_mailing_list(rng, i):
    extra = ["List-Id: Discussão <lista.example.org>",
             "List-Post: <mailto:lista@example.org>",
             "List-Unsubscribe: <https://example.org/sair?id=42>",
             "Precedence: list", "X-BeenThere: lista@example.org"]
    text = _text_body(rng) + (
        "\r\n_______________________________________________\r\n"
        "Lista de discussão\r\nPara sair, veja o rodapé no site.\r\n")
    part = _plain_part(rng, text=text)
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(
        rng, subject="[lista] " + rng.choice(_SUBJECTS),
        to="lista@example.org",
        extra=extra + ["MIME-Version: 1.0"])
        + head.decode().split("\r\n"), body)


def _transport(rng):
    signature = base64.b64encode(rng.randbytes(180)).decode()
    return [
        "Received: from mail.example.org (mail.example.org "
        "[192.0.2.10]) by mx.example.net with ESMTPS id abc123 "
        "for <destino@example.net>; Thu, 17 Dec 2026 21:00:00 -0300",
        "Received: by mail.example.org with local; "
        "Thu, 17 Dec 2026 21:00:00 -0300",
        "Authentication-Results: mx.example.net; dkim=pass "
        "header.d=example.org; spf=pass; dmarc=pass",
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; "
        "d=example.org; s=seletor;\r\n h=from:to:subject:date; "
        "bh=" + base64.b64encode(rng.randbytes(32)).decode() +
        ";\r\n b=" + _fold(signature, 64).replace("\r\n ", "\r\n\t"),
        "X-Mailer: cliente de correio 4.2",
        "List-Unsubscribe: <https://example.org/sair?u="
        + hashlib.sha256(str(rng.random()).encode()).hexdigest()
        + ">, <mailto:sair@example.org>",
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click"]


def _c_notification(rng, i):
    ctype, body = _multipart(
        rng, "alternative",
        [_plain_part(rng), _html_part(rng, heavy=True,
                                      encoding="base64")])
    return _message(rng, ctype, body, extra=_transport(rng),
                    subject="Aviso: " + rng.choice(_SUBJECTS))


def _c_invoice(rng, i):
    # A payment slip: heavy table HTML, a plain alternative with a
    # long digit line, the document itself attached.
    digits = "".join(rng.choice("0123456789") for _ in range(47))
    text = (_text_body(rng, 2) + f"\r\nLinha digitável:\r\n{digits}"
            "\r\nVencimento: 10/01/2027\r\nValor: R$ 1.234,56\r\n")
    ctype, alt = _multipart(
        rng, "alternative",
        [_plain_part(rng, text=text),
         _html_part(rng, heavy=True, encoding="base64")])
    inner = ctype.encode() + b"\r\n\r\n" + alt
    slip = _attachment(rng, '; name="boleto.pdf"',
                       'attachment; filename="boleto.pdf"')
    ctype, body = _multipart(rng, "mixed", [inner, slip])
    return _message(rng, ctype, body, extra=_transport(rng),
                    subject="Boleto com vencimento em janeiro")


def _c_many_recipients(rng, i):
    to = _fold(", ".join(_address(rng)
                         for _ in range(rng.randint(8, 24))), 68)
    cc = _fold(", ".join(_address(rng)
                         for _ in range(rng.randint(2, 8))), 68)
    ctype, body = _multipart(rng, "alternative",
                             [_plain_part(rng), _html_part(rng)])
    return _message(rng, ctype, body, to=to, extra=[f"Cc: {cc}"])


def _c_encoded_headers(rng, i):
    subject = ("Relatório de dezembro — análise, orçamento e "
               "providências da reunião de quinta-feira passada",
               "Confirmação ✅ documento recebido e arquivado",
               "Orçamento nº 42/2026 — revisão final aprovada",
               "Ata da assembleia geral extraordinária de "
               "dezembro, com todas as deliberações")[i % 4]
    charset = ("utf-8", "utf-8", "iso-8859-1", "utf-8")[i % 4]
    part = _plain_part(rng)
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(rng, subject=subject, charset=charset,
                              extra=["MIME-Version: 1.0"])
                     + head.decode().split("\r\n"), body)


def _c_dates(rng, i):
    zone, comment, weekday = (
        ("-0300", " (-03)", True), ("+0000", " (UTC)", True),
        ("UTC", "", True), ("GMT", "", False),
        ("-0400", "", True), ("+0530", "", True),
        ("Z", "", True), ("-0300", "", False))[i % 8]
    part = _plain_part(rng)
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(
        rng, date=_date(rng, zone=zone, comment=comment,
                        weekday=weekday),
        extra=["MIME-Version: 1.0"]) + head.decode().split("\r\n"),
        body)


def _c_flowed(rng, i):
    lines = []
    for _ in range(rng.randint(2, 4)):
        words = _paragraph(rng, 3).split(" ")
        current = ""
        for word in words:
            if len(current) + len(word) > 66:
                lines.append(current + " ")   # the soft break
                current = word
            else:
                current = f"{current} {word}".strip()
        lines += [current, ""]
    lines += ["-- ", rng.choice(_NAMES)]
    text = "\r\n".join(lines) + "\r\n"
    part = _plain_part(rng, text=text,
                       extra_params="; format=flowed"
                       + ("; delsp=yes" if i % 2 else ""))
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(rng, extra=["MIME-Version: 1.0"])
                     + head.decode().split("\r\n"), body)


def _c_large_attachment(rng, i):
    size = (1, 2, 3, 5, 8, 12)[i % 6] * 1024 * 1024
    return _with_attachment(rng, _attachment(
        rng, '; name="processo completo.pdf"',
        'attachment; filename="processo completo.pdf"', size=size))


def _c_nested(rng, i):
    # Mixed around related around alternative, with forwarded
    # messages beside it: the deepest ordinary skeleton.
    ctype, alt = _multipart(rng, "alternative",
                            [_plain_part(rng), _html_part(rng)])
    node = ctype.encode() + b"\r\n\r\n" + alt
    for depth in range(rng.randint(2, 5)):
        side = _attachment(rng, f'; name="anexo{depth}.pdf"',
                           f'attachment; filename="anexo{depth}.pdf"',
                           size=3_000)
        ctype, body = _multipart(rng, "mixed", [node, side])
        node = ctype.encode() + b"\r\n\r\n" + body
    head, body = node.split(b"\r\n\r\n", 1)
    return _message(rng, head.decode(), body)


def _c_report(rng, i):
    status = (b"Content-Type: message/delivery-status\r\n\r\n"
              b"Reporting-MTA: dns; mail.example.org\r\n\r\n"
              b"Final-Recipient: rfc822; destino@example.net\r\n"
              b"Action: failed\r\nStatus: 5.1.1\r\n")
    ctype, body = _multipart(
        rng, "report", [_plain_part(rng, text=(
            "A mensagem não pôde ser entregue.\r\n")), status],
        params=" report-type=delivery-status;")
    return _message(rng, ctype, body,
                    subject="Mensagem nao entregue")


def _c_signed(rng, i):
    signature = (b"Content-Type: application/pgp-signature\r\n\r\n"
                 b"-----BEGIN PGP SIGNATURE-----\r\n"
                 + _b64(rng.randbytes(300))
                 + b"-----END PGP SIGNATURE-----\r\n")
    ctype, body = _multipart(
        rng, "signed", [_plain_part(rng), signature],
        params=' protocol="application/pgp-signature"; '
               "micalg=pgp-sha256;")
    return _message(rng, ctype, body)


def _c_mislabeled_iso(rng, i):
    # windows-1252 punctuation under an iso-8859-1 label: the
    # legacy Brazilian producer.  0x93/0x94/0x96 are C1 controls
    # in the labelled charset and quotes and a dash in the real one.
    text = _wrap(_text_body(rng)).replace(
        "Prezados,", "Prezados, “valor fechado” – segue:")
    data = text.encode("windows-1252")
    return _assemble(_headers(rng, extra=[
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=iso-8859-1",
        "Content-Transfer-Encoding: 8bit"]), data)


def _c_bom(rng, i):
    text = _wrap(_text_body(rng))
    data = b"\xef\xbb\xbf" + text.encode("utf-8")
    if i % 2:
        return _assemble(_headers(rng, extra=[
            "MIME-Version: 1.0",
            "Content-Type: text/plain; charset=UTF-8",
            "Content-Transfer-Encoding: base64"]), _b64(data))
    return _assemble(_headers(rng, extra=[
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=UTF-8",
        "Content-Transfer-Encoding: 8bit"]), data)


def _c_undisclosed(rng, i):
    subject = "" if i % 3 == 0 else False if i % 3 == 1 else None
    ctype, body = _multipart(rng, "alternative",
                             [_plain_part(rng), _html_part(rng)])
    lines = _headers(rng, subject=subject,
                     to="undisclosed-recipients:;",
                     extra=["MIME-Version: 1.0", ctype])
    return _assemble(lines, body)


def _c_base64_emoji(rng, i):
    text = (_text_body(rng, 2) + "\r\nDocumento aprovado ✅ "
            "Família 👨\u200d👩\u200d👧 e bandeira 🇧🇷\r\n")
    part = _plain_part(rng, encoding="base64", text=text)
    head, body = part.split(b"\r\n\r\n", 1)
    return _assemble(_headers(rng, extra=["MIME-Version: 1.0"])
                     + head.decode().split("\r\n"), body)


def _c_rfc_shapes(rng, i):
    # The RFCs' own shapes, fictional people: a group address, a
    # comment in a date, a quoted display name with a comma, a
    # domain literal, an obsolete two-digit year, a digest, a
    # headerless part, a continuation-heavy subject.
    variants = (
        dict(to="Equipe: ana@example.org, bruno@example.net;",
             extra=()),
        dict(date="Thu, 17 Dec 2026 21:00:00 -0300 (horario local)"),
        dict(to='"Souza, Ana" <ana@example.org>'),
        dict(to="ana@[192.0.2.10]"),
        dict(date="Thu, 17 Dec 26 21:00 GMT"),
        dict(extra=("Content-Type: text/plain",)),
    )
    if i % 8 == 6:
        inner = _assemble(_headers(rng), "Mensagem do resumo.\r\n")
        ctype, body = _multipart(rng, "mixed", [
            _plain_part(rng),
            (lambda c, b: c.encode() + b"\r\n\r\n" + b)(
                *_multipart(rng, "digest", [inner]))])
        return _message(rng, ctype, body)
    if i % 8 == 7:
        ctype, body = _multipart(
            rng, "mixed", [b"\r\nTexto sem cabecalhos da parte.\r\n",
                           _attachment(rng, '; name="a.pdf"',
                                       'attachment; filename="a.pdf"',
                                       size=2_000)])
        return _message(rng, ctype, body)
    kw = dict(variants[i % 6])
    extra = list(kw.pop("extra", ()))
    part = _plain_part(rng)
    head, body = part.split(b"\r\n\r\n", 1)
    lines = _headers(rng, extra=["MIME-Version: 1.0"], **kw)
    return _assemble(lines + (extra or head.decode().split("\r\n")),
                     body if not extra else
                     _wrap(_text_body(rng)).encode("utf-8", "ignore")
                     .decode("ascii", "ignore").encode())


CLASSES = {
    "plain utf-8 quoted-printable": (100, _c_plain_utf8_qp),
    "plain iso-8859-1": (80, _c_plain_iso),
    "plain windows-1252": (80, _c_plain_windows1252),
    "charset aliases": (60, _c_charset_aliases),
    "plain us-ascii": (40, _c_plain_us_ascii),
    "legacy, no MIME headers": (40, _c_legacy_no_mime),
    "unwrapped 8-bit long lines": (60, _c_long_lines_8bit),
    "alternative text+HTML": (120, _c_alternative),
    "HTML-only": (100, _c_html_only),
    "attachment, ASCII name": (100, _c_attachment_ascii),
    "attachment, RFC 2231 name+filename": (100,
                                            _c_attachment_2231_both),
    "attachment, RFC 2231 disposition only": (
        60, _c_attachment_2231_disposition),
    "attachment, encoded-word name": (60, _c_attachment_encoded_word),
    "attachment, raw UTF-8 name": (60, _c_attachment_raw_utf8),
    "attachment, plain+extended fallback": (60,
                                             _c_attachment_fallback),
    "attachment, punctuation in name": (60,
                                         _c_attachment_punctuation),
    "inline images, related": (80, _c_inline_related),
    "calendar invite": (60, _c_calendar),
    "forwarded message/rfc822": (60, _c_forwarded),
    "reply, quoted thread": (80, _c_reply_thread),
    "mailing list": (60, _c_mailing_list),
    "notification, transport headers": (80, _c_notification),
    "payment slip, heavy HTML": (80, _c_invoice),
    "many recipients, folded": (60, _c_many_recipients),
    "encoded-word headers": (80, _c_encoded_headers),
    "dates and time zones": (64, _c_dates),
    "format=flowed": (60, _c_flowed),
    "large attachment 1-12 MiB": (12, _c_large_attachment),
    "nested multiparts": (40, _c_nested),
    "delivery report": (40, _c_report),
    "security multipart": (40, _c_signed),
    "windows-1252 bytes, iso label": (60, _c_mislabeled_iso),
    "UTF-8 byte-order mark": (40, _c_bom),
    "undisclosed / empty subject": (42, _c_undisclosed),
    "base64 body, emoji": (60, _c_base64_emoji),
    "RFC shapes": (48, _c_rfc_shapes),
}


def generate(limit=None):
    """[(class name, index, raw bytes)], deterministic."""
    out = []
    for label, (count, builder) in CLASSES.items():
        for index in range(min(count, limit) if limit else count):
            out.append((label, index, builder(_rng(label, index),
                                               index)))
    return out


def _reason(exc):
    """The code's own reason, with the presented value folded away
    so one defect is one row however it was spelled."""
    text = str(exc)
    text = re.sub(r"'[^']*'", "'...'", text)
    text = re.sub(r'"[^"]*"', '"..."', text)
    text = re.sub(r": [^:]*$", "", text) if "does not" in text \
        or "validate" in text else text
    return text


def measure(limit=None):
    from mail_canonical import canonicalize_mail
    from mail_fe4 import canonicalize_mail_fe4
    rows = {}
    for label, _index, raw in generate(limit):
        row = rows.setdefault(label, {"total": 0, "fe3": 0, "fe4": 0,
                                      "bytes": 0, "reasons": {}})
        row["total"] += 1
        row["bytes"] += len(raw)
        for key, fn in (("fe3", canonicalize_mail),
                        ("fe4", canonicalize_mail_fe4)):
            try:
                fn(raw)
            except ValueError as exc:
                if key == "fe4":
                    reason = _reason(exc)
                    row["reasons"][reason] = \
                        row["reasons"].get(reason, 0) + 1
            else:
                row[key] += 1
    return rows


def performance():
    """Timing cases: sizes an honest mailbox and a hostile
    presenter can both reach.  Printed, never asserted -- a wall
    clock is not a test."""
    from mail_canonical import canonicalize_mail
    from mail_fe4 import canonicalize_mail_fe4, message_hash_fe4
    rng = _rng("performance", 0)
    cases = {}
    cases["25 MiB attachment"] = _with_attachment(
        rng, _attachment(rng, '; name="processo.pdf"',
                         'attachment; filename="processo.pdf"',
                         size=25 * 1024 * 1024))
    big_text = _wrap("\r\n\r\n".join(_paragraph(rng, 6)
                                     for _ in range(9000)))
    cases["~5 MB text body"] = _assemble(_headers(rng, extra=[
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=UTF-8",
        "Content-Transfer-Encoding: quoted-printable"]),
        _qp(big_text))
    node = _plain_part(rng, text=_wrap(
        "\r\n\r\n".join(_paragraph(rng, 6) for _ in range(1600))))
    for _ in range(90):
        ctype, body = _multipart(rng, "mixed", [node],
                                 preamble=False)
        node = ctype.encode() + b"\r\n\r\n" + body
    head, body = node.split(b"\r\n\r\n", 1)
    cases["90 nested multiparts, ~900 KB"] = _message(
        rng, head.decode(), body)
    parts = [_plain_part(rng, text="Corpo.\r\n")] + [
        _attachment(rng, f'; name="a{n}.pdf"',
                    f'attachment; filename="a{n}.pdf"', size=64)
        for n in range(20000)]
    ctype, body = _multipart(rng, "mixed", parts, preamble=False)
    cases["20,000 parts"] = _message(rng, ctype, body)
    subject = _fold(" ".join(["relatorio"] * 90000), 72)
    cases["~900 KB folded subject"] = _assemble(
        _headers(rng, subject=False,
                 extra=[f"Subject: {subject}", "MIME-Version: 1.0",
                        "Content-Type: text/plain; charset=UTF-8"]),
        b"Corpo.\r\n")
    out = []
    for label, raw in cases.items():
        row = {"case": label, "bytes": len(raw)}
        for key, fn in (("fe3_s", lambda: canonicalize_mail(raw)),
                        ("fe4_s", lambda: message_hash_fe4(
                            canonicalize_mail_fe4(raw), b"s" * 32))):
            start = time.perf_counter()
            try:
                fn()
                row[key] = round(time.perf_counter() - start, 3)
            except ValueError as exc:
                row[key] = f"rejected: {exc}"
        out.append(row)
    return out


def main():
    if "--performance" in sys.argv:
        for row in performance():
            print(f"{row['case']}: {row['bytes']} bytes, "
                  f"FE3 {row['fe3_s']} s, FE4+hash {row['fe4_s']} s")
        return 0
    rows = measure()
    if "--json" in sys.argv:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
        return 0
    print("| class | total | FE3 | FE4 | FE4 rejections by reason |")
    print("|---|---:|---:|---:|---|")
    total = fe3 = fe4 = 0
    for label, row in rows.items():
        total += row["total"]
        fe3 += row["fe3"]
        fe4 += row["fe4"]
        reasons = "; ".join(f"{n} × {reason}" for reason, n in
                            sorted(row["reasons"].items(),
                                   key=lambda kv: -kv[1])) or "—"
        print(f"| {label} | {row['total']} | {row['fe3']} | "
              f"{row['fe4']} | {reasons} |")
    print(f"| **total** | **{total}** | **{fe3}** | **{fe4}** | |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
