"""Round 133: frozen real-mail canonicalization (FE3).

The same presented message must hash one way regardless of the
transport dressing it arrived in -- folding, encoded-words, charset,
transfer encoding, trailing newlines, added Received headers -- and
anything the freeze does not define must reject, never guess.
"""

from mail_canonical import canonicalize_mail
from merkle_demo import canonical_body, covered_headers, message_hash

SALT = b"\x01" * 32
B_F = b"\x02" * 32

PLAIN = (b"From: Alice <alice@example.org>\r\n"
         b"To: bob@example.org\r\n"
         b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
         b"Subject: Approved\r\n"
         b"Message-ID: <m1@example.org>\r\n"
         b"\r\n"
         b"Yes.\r\n")


def _hash(raw):
    body, headers, attachments = canonicalize_mail(raw)
    return message_hash(body, headers, attachments, SALT, B_F)


def _rejects(raw):
    try:
        canonicalize_mail(raw)
    except ValueError:
        return
    raise AssertionError(f"accepted {raw!r}")


def test_transport_dressing_does_not_change_the_hash():
    base = _hash(PLAIN)
    variants = [
        # LF endings, extra trailing newlines, trailing spaces.
        PLAIN.replace(b"\r\n", b"\n") + b"\n\n",
        PLAIN.replace(b"Yes.\r\n", b"Yes.  \t\r\n\r\n\r\n"),
        # Added transport headers are not covered.
        PLAIN.replace(b"\r\n\r\n",
                      b"\r\nReceived: from mx.example.org\r\n"
                      b"Authentication-Results: mx; dkim=pass\r\n\r\n"),
        # Folded subject, different header casing and order.
        (b"subject:\r\n Approved\r\n"
         b"message-id: <m1@example.org>\r\n"
         b"DATE: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
         b"to: bob@example.org\r\n"
         b"from: Alice <alice@example.org>\r\n\r\nYes."),
    ]
    for variant in variants:
        assert _hash(variant) == base, variant


def test_encoded_word_charset_and_transfer_forms_agree():
    # Subject as UTF-8 B encoded-word, body quoted-printable
    # ISO-8859-1: same content as the plain UTF-8 form.
    dressed = (b"From: alice@example.org\r\n"
               b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
               b"Subject: =?UTF-8?B?QXByb3ZhZ2Fv?=\r\n"
               b"Content-Type: text/plain; charset=iso-8859-1\r\n"
               b"Content-Transfer-Encoding: quoted-printable\r\n"
               b"\r\n"
               b"Aprova=E7=E3o confirmada.\r\n")
    plain = ("From: alice@example.org\r\n"
             "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             "Subject: Aprovagao\r\n"
             "Content-Type: text/plain; charset=utf-8\r\n"
             "Content-Transfer-Encoding: 8bit\r\n"
             "\r\n"
             "Aprovação confirmada.\r\n").encode("utf-8")
    # (Subject above is deliberately the decoded B payload.)
    assert _hash(dressed) == _hash(plain)
    # Adjacent encoded-words: intervening whitespace drops.
    split = dressed.replace(b"=?UTF-8?B?QXByb3ZhZ2Fv?=",
                            b"=?UTF-8?Q?Aprova?= =?UTF-8?Q?gao?=")
    assert _hash(split) == _hash(dressed)


def test_multipart_binds_html_and_attachments_in_order():
    raw = (b"From: alice@example.org\r\n"
           b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
           b"Subject: Report\r\n"
           b"Content-Type: multipart/mixed; boundary=\"BB\"\r\n"
           b"\r\n"
           b"--BB\r\n"
           b"Content-Type: text/plain; charset=utf-8\r\n"
           b"\r\n"
           b"See attached.\r\n"
           b"--BB\r\n"
           b"Content-Type: text/html; charset=utf-8\r\n"
           b"\r\n"
           b"<p>See attached.</p>\r\n"
           b"--BB\r\n"
           b"Content-Type: application/octet-stream\r\n"
           b"Content-Transfer-Encoding: base64\r\n"
           b"\r\n"
           b"aGVsbG8=\r\n"
           b"--BB--\r\n")
    body, headers, attachments = canonicalize_mail(raw)
    assert body.strip() == "See attached."
    assert attachments[0].strip() == b"<p>See attached.</p>"
    assert attachments[1] == b"hello"
    # Swapping the HTML alternative changes the hash.
    assert _hash(raw) != _hash(raw.replace(b"<p>See", b"<p>Pay"))
    # Swapping attachment order changes the hash.
    assert message_hash(body, headers, attachments, SALT, B_F) != \
        message_hash(body, headers, attachments[::-1], SALT, B_F)


def test_ambiguity_rejects_instead_of_guessing():
    for raw in (
        # Duplicate covered header.
        PLAIN.replace(b"Subject: Approved",
                      b"Subject: Approved\r\nSubject: Denied"),
        # Missing required covered header.
        PLAIN.replace(b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n",
                      b""),
        # Malformed encoded-word, raw 8-bit header bytes.
        PLAIN.replace(b"Approved", b"=?UTF-8?X?abc?="),
        PLAIN.replace(b"Approved", "Aprovação".encode("utf-8")),
        # Charset outside the allowlist; undecodable body.
        PLAIN.replace(b"\r\n\r\n",
                      b"\r\nContent-Type: text/plain; "
                      b"charset=utf-7\r\n\r\n"),
        PLAIN.replace(b"\r\n\r\nYes.\r\n",
                      b"\r\nContent-Type: text/plain; "
                      b"charset=utf-8\r\n\r\n\xff\xfe\r\n"),
        # Invalid base64, non-ASCII in 7bit, unknown encoding.
        PLAIN.replace(b"\r\n\r\nYes.\r\n",
                      b"\r\nContent-Transfer-Encoding: base64\r\n"
                      b"\r\n!!!\r\n"),
        PLAIN.replace(b"Yes.", "Sim é".encode("utf-8")),
        PLAIN.replace(b"\r\n\r\n",
                      b"\r\nContent-Transfer-Encoding: x-uuencode"
                      b"\r\n\r\n"),
        # HTML-only mail: no frozen form in v1.
        PLAIN.replace(b"\r\n\r\nYes.\r\n",
                      b"\r\nContent-Type: text/html\r\n\r\n"
                      b"<p>Yes.</p>\r\n"),
        # Multipart without boundary; header line without colon;
        # no blank line at all.
        PLAIN.replace(b"\r\n\r\n",
                      b"\r\nContent-Type: multipart/mixed\r\n\r\n"),
        PLAIN.replace(b"Subject: Approved", b"Subject Approved"),
        b"From: a@example.org\r\nDate: x\r\nYes.",
    ):
        _rejects(raw)


def test_fe3_body_and_header_whitespace_freeze():
    # One trailing CRLF however many the transport left; empty
    # stays empty; Unicode whitespace is content, not padding.
    assert canonical_body("a") == canonical_body("a\n\n\n") == b"a\r\n"
    assert canonical_body("") == canonical_body("\n\n") == b""
    assert canonical_body("a\u00a0") == "a\u00a0\r\n".encode("utf-8")
    assert canonical_body("a\u00a0") != canonical_body("a ")
    assert covered_headers({"Subject": "a\u00a0b"}) != \
        covered_headers({"Subject": "a b"})
    assert covered_headers({"Subject": "a \t b"}) == \
        covered_headers({"Subject": "a b"})


def test_golden_vector_fe3():
    # Frozen vector: any change to the canonicalization rules that
    # moves this hash is a new freeze (new tag), never a silent edit.
    assert _hash(PLAIN).hex() == GOLDEN_PLAIN_HASH


GOLDEN_PLAIN_HASH = "5d945b209e15357cdf481274a6af234fe4be5b08f10b0715002e9b529c2633d4"
