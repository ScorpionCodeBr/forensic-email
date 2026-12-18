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


def test_first_blank_line_ends_headers_mixed_endings():
    # Round 135: the split searched separator spellings in fixed
    # order, so LF-headed mail split at a later CRLF blank line in
    # the body and rejected.  The first blank line ends the headers
    # whatever spelling later paragraphs use, and header-shaped body
    # lines stay body -- they cannot inject a covered header.
    lf = (b"From: a@example.org\n"
          b"Date: Mon, 15 Dec 2026 10:00:00 -0300\n"
          b"\n"
          b"Subject: forged in body\r\n"
          b"\r\n"
          b"second paragraph\n")
    crlf = lf.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    body, headers, _ = canonicalize_mail(lf)
    assert "subject" not in headers
    assert body.startswith("Subject: forged in body")
    assert _hash(lf) == _hash(crlf)
    # Mixed spellings of the separating blank line itself agree.
    for sep in (b"\r\n\r\n", b"\n\n", b"\r\n\n", b"\n\r\n"):
        raw = (b"From: a@example.org\r\n"
               b"Date: Mon, 15 Dec 2026 10:00:00 -0300" + sep
               + b"Yes.\r\n")
        assert canonicalize_mail(raw)[0].strip() == "Yes."


def test_multipart_attachment_bytes_preserved_exactly():
    # Round 135: multipart splitting normalized CRLF to LF, so a
    # binary attachment differing only in line-ending bytes hashed
    # the same although attachments bind over raw bytes.
    def raw(attachment):
        return (b"From: a@example.org\r\n"
                b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
                b"Content-Type: multipart/mixed; boundary=B\r\n"
                b"\r\n"
                b"--B\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
                b"--B\r\nContent-Type: application/octet-stream\r\n"
                b"Content-Transfer-Encoding: binary\r\n\r\n"
                + attachment + b"\r\n--B--\r\n")
    assert canonicalize_mail(raw(b"a\r\nb"))[2] == [b"a\r\nb"]
    assert canonicalize_mail(raw(b"a\nb"))[2] == [b"a\nb"]
    assert _hash(raw(b"a\r\nb")) != _hash(raw(b"a\nb"))


def test_strict_quoted_printable_and_identity_multipart_cte():
    # Round 136: lenient quoted-printable passed =ZZ through as
    # literal text and silently dropped a trailing bare =, and a
    # base64 label on a multipart entity was ignored instead of
    # decoded -- the same presented bytes extracted two ways.
    head = (b"From: a@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    qp = (head + b"Content-Type: text/plain; charset=utf-8\r\n"
          b"Content-Transfer-Encoding: quoted-printable\r\n\r\n")
    _rejects(qp + b"a=ZZb\r\n")
    _rejects(qp + b"abc=")
    _rejects(qp + b"abc=\r")  # bare CR is not a soft break
    # Valid escapes and soft breaks still decode.
    assert canonicalize_mail(qp + b"a=3Db=\r\nc\r\n")[0] == "a=bc\r\n"
    # Malformed Q encoded-words reject, as the freeze states.
    _rejects(head + b"Subject: =?utf-8?Q?a=ZZb?=\r\n\r\nbody\r\n")
    _rejects(head + b"Subject: =?utf-8?Q?a=3?=\r\n\r\nbody\r\n")
    assert canonicalize_mail(
        head + b"Subject: =?utf-8?Q?a=3Db?=\r\n\r\nbody\r\n"
    )[1]["subject"] == "a=b"
    # Non-identity CTE on multipart/message entities rejects
    # (RFC 2045 section 6.4); identity labels still work.
    multi = (head + b"Content-Type: multipart/mixed; boundary=B\r\n"
             b"Content-Transfer-Encoding: %s\r\n\r\n"
             b"--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
             b"--B--\r\n")
    _rejects(multi % b"base64")
    _rejects(multi % b"quoted-printable")
    assert canonicalize_mail(multi % b"8bit")[0] == "hello"
    _rejects(head + b"Content-Type: multipart/mixed; boundary=B\r\n"
             b"\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
             b"--B\r\nContent-Type: message/rfc822\r\n"
             b"Content-Transfer-Encoding: base64\r\n\r\n"
             b"aGVsbG8=\r\n--B--\r\n")


def test_multipart_without_closing_delimiter_rejects():
    # Round 137: with no closing delimiter the last part was
    # silently dropped, so a truncated two-part presentation
    # hashed exactly like the one-part message -- while other
    # extractors include the unterminated part or reject.
    head = (b"From: a@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
            b"Content-Type: multipart/mixed; boundary=B\r\n\r\n")
    part1 = (b"--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n")
    part2 = (b"--B\r\nContent-Type: application/octet-stream\r\n"
             b"\r\nSECRET\r\n")
    closed = head + part1 + part2 + b"--B--\r\n"
    assert canonicalize_mail(closed)[2] == [b"SECRET"]
    _rejects(head + part1 + part2)            # truncated: no close
    _rejects(head + part1)                    # single part, no close
    _rejects(head + b"preamble only\r\n")     # no delimiter at all
    # A nested multipart missing its own closing delimiter
    # rejects too, even when the outer one closes.
    _rejects(head + part1
             + b"--B\r\nContent-Type: multipart/mixed; "
               b"boundary=C\r\n\r\n"
             + b"--C\r\nContent-Type: text/plain\r\n\r\ninner\r\n"
             + b"--B--\r\n")
    # Transport padding after the closing delimiter still closes.
    assert canonicalize_mail(
        head + part1 + b"--B-- \t\r\n")[0] == "hello"


def test_mime_structural_parameter_grammar():
    # Round 138: structural MIME values were decoded and tokenized
    # leniently, so this extractor acted on values other extractors
    # read differently: an encoded-word transfer encoding/charset
    # decoded here (RFC 2047 section 5 forbids encoded-words in
    # Content-Type parameters and structured fields), RFC 2231
    # charset*/boundary* parameters were silently ignored while an
    # RFC 2231-aware extractor lets them override, and any ASCII
    # string served as a multipart boundary (unquoted "B C",
    # "B@C", "B (x)", 71 characters) although RFC 2046 section
    # 5.1.1 allows only 1-70 bchars not ending in a space and
    # RFC 2045 parameter values are token / quoted-string.
    head = (b"From: a@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    _rejects(head + b"Content-Type: text/plain\r\n"
             b"Content-Transfer-Encoding: =?utf-8?Q?base64?=\r\n"
             b"\r\naGVsbG8=\r\n")
    _rejects(head + b"Content-Type: text/plain; "
             b"charset==?utf-8?Q?utf-8?=\r\n\r\nhello\r\n")
    _rejects(head + b"Content-Type: text/plain; charset=us-ascii; "
             b"charset*=utf-8''utf-8\r\n\r\nhello\r\n")
    _rejects(head + b"Content-Type: multipart/mixed; boundary=B; "
             b"boundary*=utf-8''C\r\n\r\n--B\r\n"
             b"Content-Type: text/plain\r\n\r\nhello\r\n--B--\r\n")
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary*0=B\r\n\r\n--B\r\n"
             b"Content-Type: text/plain\r\n\r\nhello\r\n--B--\r\n")

    def multi(boundary_param, delimiter):
        return (head + b"Content-Type: multipart/mixed; boundary="
                + boundary_param + b"\r\n\r\n--" + delimiter
                + b"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--"
                + delimiter + b"--\r\n")
    for param, delimiter in (
            (b"B C", b"B C"),          # unquoted space: not a token
            (b"B@C", b"B@C"),          # @ is not a bchar
            (b'"B@C"', b"B@C"),        # quoted, still not a bchar
            (b"B (x)", b"B (x)"),      # comment glued to the value
            (b"B" * 71, b"B" * 71),    # past the 70-character cap
            (b'"B "', b"B "),          # trailing space
            (b'"B\\"C"', b'B"C'),      # quoted-pair escape
    ):
        _rejects(multi(param, delimiter))
    # The valid spellings still work: quoted space and "=" are
    # bchars, and a plain token boundary is unchanged.
    assert canonicalize_mail(multi(b'"B C"', b"B C"))[0] == "hello"
    assert canonicalize_mail(multi(b'"B=C"', b"B=C"))[0] == "hello"
    assert canonicalize_mail(multi(b"B", b"B"))[0] == "hello"


def test_encoded_word_placement_grammar():
    # Round 140: encoded-words decoded wherever they appeared --
    # in Date/Message-ID (structured fields where RFC 2047
    # section 5 allows one only in a comment/phrase), glued to
    # adjacent text (section 5 requires linear-whitespace
    # separation; section 6.1 readers recognize one only after
    # whitespace), past the 75-character cap and with empty
    # encoded-text (section 2).  Each hashed a decoded value
    # every conforming reader shows as literal text.
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    _rejects(b"From: alice@example.org\r\n"
             b"Date: =?UTF-8?Q?Mon=2C_15_Dec_2026?=\r\n\r\nhello\r\n")
    _rejects(head + b"Message-ID: =?UTF-8?Q?<m1@example.org>?=\r\n"
             b"\r\nhello\r\n")
    _rejects(head + b"References: =?UTF-8?Q?<m0@example.org>?=\r\n"
             b"\r\nhello\r\n")
    _rejects(head + b"Subject: x=?UTF-8?Q?y?=z\r\n\r\nhello\r\n")
    _rejects(head + b"Subject: =?UTF-8?Q?y?=: approved\r\n"
             b"\r\nhello\r\n")
    _rejects(head + b"Subject: =?UTF-8?Q?" + b"a" * 100
             + b"?=\r\n\r\nhello\r\n")
    _rejects(head + b"Subject: =?UTF-8?Q??=\r\n\r\nhello\r\n")
    # The frozen locations still decode: Subject *text and an
    # address phrase, whitespace-separated, within the cap.
    body, headers, _ = canonicalize_mail(
        b"From: =?UTF-8?Q?Alice?= <alice@example.org>\r\n"
        b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
        b"Subject: Re: =?UTF-8?Q?approved?=\r\n\r\nhello\r\n")
    assert headers["from"] == "Alice <alice@example.org>"
    assert headers["subject"] == "Re: approved"


def test_present_but_empty_covered_header_rejects():
    # Round 141: From:/Date: empty (or whitespace/folding only, or
    # an encoded-word decoding to whitespace) satisfied "required"
    # while binding an empty author/date claim; empty To/Cc/
    # Message-ID/In-Reply-To/References likewise bound ''.  RFC
    # 5322 admits empty only for Subject (*text).
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    _rejects(b"From:\r\nDate: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nhello\r\n")
    _rejects(b"From:   \r\nDate: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nhello\r\n")
    _rejects(b"From:\r\n \r\nDate: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nhello\r\n")
    _rejects(b"From: =?UTF-8?Q?_?=\r\n"
             b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nhello\r\n")
    _rejects(b"From: alice@example.org\r\nDate:\r\n\r\nhello\r\n")
    for field in (b"To:", b"Cc:", b"Message-ID:", b"In-Reply-To:",
                  b"References:"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # Empty Subject is legitimate *text and still binds ''.
    _, headers, _ = canonicalize_mail(
        head + b"Subject:\r\n\r\nhello\r\n")
    assert headers["subject"] == ""


def test_encoded_word_decoding_to_controls_rejects():
    # Round 142: the raw-value control check was bypassed by an
    # encoded-word payload -- Subject/From encoded-words decoding
    # to NUL, ESC, DEL, VT or CRLF bound those controls under the
    # hash, although readers strip/replace/reject them and a
    # decoded CRLF re-serializes as a forged extra header line.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    for payload in (b"hi\x00there", b"hi\x1b[31mred", b"hi\x7f",
                    b"hi\x0bthere",
                    b"hi\r\nFrom: mallory@example.org"):
        ew = b"=?UTF-8?B?" + base64.b64encode(payload) + b"?="
        _rejects(head + b"Subject: " + ew + b"\r\n\r\nhello\r\n")
    _rejects(head + b"Subject: =?UTF-8?Q?hi=00there?=\r\n"
             b"\r\nhello\r\n")
    # C1 control via a single-byte charset (iso-8859-1 0x85).
    _rejects(head + b"Subject: =?ISO-8859-1?Q?hi=85there?=\r\n"
             b"\r\nhello\r\n")
    # Controls in an address phrase reject the same way.
    _rejects(b"From: =?UTF-8?Q?Alice=00?= <alice@example.org>\r\n"
             b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nhello\r\n")
    # A decoded tab is folding whitespace, still legitimate.
    _, headers, _ = canonicalize_mail(
        head + b"Subject: =?UTF-8?Q?a=09b?=\r\n\r\nhello\r\n")
    assert headers["subject"] == "a\tb"



def test_comment_only_covered_header_rejects():
    # Round 143: a comment is CFWS, not content -- From: (nobody)
    # and Date: (today) bound a non-empty string carrying no
    # mailbox/date claim, the round-141 empty claim in disguise.
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    _rejects(b"From: (nobody)\r\n"
             b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nhello\r\n")
    _rejects(b"From: ((nested) comment) (another)\r\n"
             b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nhello\r\n")
    _rejects(b"From: alice@example.org\r\nDate: (today)\r\n"
             b"\r\nhello\r\n")
    for field in (b"To: (bob)", b"Cc: (bob)",
                  b"Message-ID: (abc)", b"In-Reply-To: (abc)",
                  b"References: (abc)"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # An encoded-word decoding to a comment-only value, and an
    # unterminated comment with nothing outside it, reject too.
    _rejects(b"From: =?UTF-8?B?KG5vYm9keSk=?=\r\n"
             b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nhello\r\n")
    _rejects(b"From: (nobody\r\n"
             b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nhello\r\n")
    # A comment beside a real value still binds as before, a
    # quoted parenthesis is content, and Subject is literal *text.
    _, headers, _ = canonicalize_mail(
        b"From: \"Alice (CEO)\" <alice@example.org>\r\n"
        b"Date: Mon, 15 Dec 2026 10:00:00 -0300 (UTC)\r\n"
        b"Subject: (hello)\r\n\r\nhello\r\n")
    assert headers["subject"] == "(hello)"
    assert headers["date"].endswith("(UTC)")


def test_phrase_only_address_header_rejects():
    # Round 144: From is a mailbox-list, To/Cc address-lists
    # (RFC 5322 section 3.6) -- a phrase alone bound a display
    # name with no addr-spec, the empty author claim one layer
    # up from rounds 141/143.
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b"Alice", b'"Alice"', b'""', b"alice",
                  b'"alice@example.org"', b"<alice>",
                  b"Alice (alice@example.org)",
                  b"Alice, bob@example.org",
                  b"undisclosed-recipients:;",
                  b"=?UTF-8?Q?Alice?=",
                  b"=?UTF-8?Q?alice=40example.org?="):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    for field in (b"To: Alice", b"Cc: \"Bob\"",
                  b"To: team: Alice;"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # Real mailboxes bind as before, including an encoded-word
    # display name beside one; an empty group is legitimate in
    # To (address-list) though not in From (mailbox-list).
    _, headers, _ = canonicalize_mail(
        b"From: =?UTF-8?Q?Alice?= <alice@example.org>\r\n"
        b"To: undisclosed-recipients:;\r\n"
        b"Cc: team: alice@example.org, bob@example.org;\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["to"] == "undisclosed-recipients:;"


def test_garbage_date_header_rejects():
    # Round 145: Date is required, but Date: garbage bound a time
    # claim no reader can read as an instant -- the empty claim
    # of rounds 141/143 with letters in it.
    head = b"From: alice@example.org\r\n"
    for value in (b"garbage", b"2026-12-15", b"x",
                  b"Tue, 99 Dec 2026 99:99:99 -0300",
                  b"Tue, 32 Dec 2026 18:04:35 -0300",
                  b"Mon, 30 Feb 2026 10:00:00 -0300",
                  b"Mon, 29 Feb 2026 10:00:00 -0300",
                  b"Tue, 15 Foo 2026 18:04:35 -0300",
                  b"Xyz, 15 Dec 2026 18:04:35 -0300",
                  b"Tue, 15 Dec 2026 25:04:35 -0300",
                  b"Tue, 15 Dec 2026 18:60:35 -0300",
                  b"Tue, 15 Dec 2026 18:04:61 -0300",
                  b"Tue, 15 Dec 2026 8:04:35 -0300",
                  b"Tue, 15 Dec 2026 18:04:35",
                  b"Tue, 15 Dec 2026 18:04:35 +2460",
                  b"Tue, 15 Dec 2026 18:04:35 XYZ",
                  b"Tue, 15 Dec 202 18:04:35 -0300",
                  b"15 Dec 2026 -0300"):
        _rejects(head + b"Date: " + value + b"\r\n\r\nhello\r\n")
    # Well-formed dates bind as before, including the obsolete
    # forms RFC 5322 still defines (two-digit year, alphabetic
    # zone), a leap day/second, no day-of-week, no seconds, and
    # a comment beside the value.
    for value in (b"Mon, 15 Dec 2026 10:00:00 -0300",
                  b"15 Dec 2026 10:00 -0300",
                  b"Mon, 15 Dec 26 10:00:00 -0300",
                  b"Mon, 15 Dec 2026 10:00:00 GMT",
                  b"Mon, 15 Dec 2026 10:00:00 EST",
                  b"Mon, 15 Dec 2026 10:00:00 Z",
                  b"Sat, 29 Feb 2020 23:59:60 +0000",
                  b"Mon, 15 Dec 2026 10:00:00 -0000 (UTC)"):
        _, headers, _ = canonicalize_mail(
            head + b"Date: " + value + b"\r\n\r\nhello\r\n")
        assert headers["date"] == value.decode("ascii")


def test_garbage_msg_id_header_rejects():
    # Round 146: Message-ID/In-Reply-To/References are msg-id
    # fields (RFC 5322 section 3.6.4) -- a bare word bound an
    # identifier claim no reader can thread or deduplicate on.
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    for field in (b"Message-ID: abc", b"Message-ID: <abc>",
                  b"Message-ID: <>", b"Message-ID: <a@>",
                  b"Message-ID: <@b>",
                  b"Message-ID: <a..b@example.org>",
                  b"Message-ID: <.a@example.org>",
                  b"Message-ID: <a@example..org>",
                  b"Message-ID: <a b@c>",
                  b"Message-ID: <a@b> extra",
                  b"Message-ID: <a@b> <c@d>",
                  b"In-Reply-To: abc",
                  b"References: abc <a@b>",
                  b"References: <a@b>, <c@d>"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # Well-formed msg-ids bind as before, including the obsolete
    # forms RFC 5322 still defines (quoted-string word in
    # id-left, domain-literal id-right), several ids in
    # References/In-Reply-To, and a comment beside the value.
    for field, name in (
            (b"Message-ID: <m1@example.org>", "message-id"),
            (b'Message-ID: <"a b"@example.org>', "message-id"),
            (b'Message-ID: <a."b c"@example.org>', "message-id"),
            (b"Message-ID: <a@[127.0.0.1]>", "message-id"),
            (b"Message-ID: <a@b> (comment)", "message-id"),
            (b"In-Reply-To: <a@b> <c@d>", "in-reply-to"),
            (b"References: <a@b> (x) <c@d>", "references")):
        _, headers, _ = canonicalize_mail(
            head + field + b"\r\n\r\nhello\r\n")
        assert headers[name] == field.split(b": ", 1)[1].decode()


def test_bidi_and_invisible_format_controls_reject():
    # Round 147: explicit bidi formatting reorders the rendered
    # claim (Trojan Source class) and U+FEFF/U+2060 hide inside
    # it, so the exhibit would not be the bound string.  Marks,
    # joiners and U+200B bind as written.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    def subject(text):
        word = base64.b64encode(text.encode()).decode()
        return head + (f"Subject: =?UTF-8?B?{word}?=\r\n"
                       "\r\nhello\r\n").encode()
    for bad in ("pay \u202etxt.exe", "a\u202ab", "a\u202bb",
                "a\u202cb", "a\u202db", "a\u2066b\u2069c",
                "a\u2067b", "a\u2068b", "a\ufeffb", "a\u2060b"):
        _rejects(subject(bad))
    # The same check covers a display name in From.
    word = base64.b64encode("Alice\u202e".encode()).decode()
    _rejects(f"From: =?UTF-8?B?{word}?= <alice@example.org>\r\n"
             "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             "\r\nhello\r\n".encode())
    for good in ("a\u200eb", "a\u200fb", "a\u061cb", "a\u200cb",
                 "a\u200db", "a\u200bb", "caf\u00e9"):
        _, headers, _ = canonicalize_mail(subject(good))
        assert headers["subject"] == good


def test_invisible_tag_and_deprecated_format_controls_reject():
    # Round 148: tag characters mirror ASCII invisibly, so a
    # subject could bind a whole hidden second text; interlinear
    # annotation and deprecated format controls hide the same
    # way.  Variation selectors select a visible glyph form and
    # bind as written.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    def subject(text):
        word = base64.b64encode(text.encode()).decode()
        return head + (f"Subject: =?UTF-8?B?{word}?=\r\n"
                       "\r\nhello\r\n").encode()
    for bad in ("pay\U000e0041now", "a\U000e0020b", "a\U000e007fb",
                "a\U000e0001b", "a\ufff9b", "a\ufffab", "a\ufffbb",
                "a\u206ab", "a\u206fb"):
        _rejects(subject(bad))
    # The same check covers a display name in From.
    word = base64.b64encode("Alice\U000e0041".encode()).decode()
    _rejects(f"From: =?UTF-8?B?{word}?= <alice@example.org>\r\n"
             "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             "\r\nhello\r\n".encode())
    for good in ("heart \u2764\ufe0f", "a\ufe00b", "caf\u00e9"):
        _, headers, _ = canonicalize_mail(subject(good))
        assert headers["subject"] == good


def test_invisible_math_operators_reject():
    # Round 149: U+2061-U+2064 are non-displaying by design,
    # so they bound a semantic operator (or hidden data) no
    # reader sees in the exhibit -- the gap between the
    # round-147 U+2060 and the round-147/148 U+2066-U+206F.
    # Visible operators and the soft hyphen bind as written.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    def subject(text):
        word = base64.b64encode(text.encode()).decode()
        return head + (f"Subject: =?UTF-8?B?{word}?=\r\n"
                       "\r\nhello\r\n").encode()
    for bad in ("f\u2061(x)", "m\u2062c", "i\u2063j",
                "3\u20641/2"):
        _rejects(subject(bad))
    # The same check covers a display name in From.
    word = base64.b64encode("Alice\u2062".encode()).decode()
    _rejects(f"From: =?UTF-8?B?{word}?= <alice@example.org>\r\n"
             "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             "\r\nhello\r\n".encode())
    for good in ("f(x)", "m\u00d7c", "3+1/2", "a\u00adb",
                 "caf\u00e9"):
        _, headers, _ = canonicalize_mail(subject(good))
        assert headers["subject"] == good


def test_unassigned_and_private_use_reject():
    # Round 150: unassigned (Cn, noncharacters included) and
    # private-use (Co) code points bound a claim no reader
    # can read as written -- the exhibit shows a box or blank
    # while the hash binds the exact code point, a hidden
    # alphabet inside an apparently plain subject.  Every
    # assigned character binds as written.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    def subject(text):
        word = base64.b64encode(text.encode()).decode()
        return head + (f"Subject: =?UTF-8?B?{word}?=\r\n"
                       "\r\nhello\r\n").encode()
    for bad in ("pay\u2065now", "a\u0378b", "a\ufdd0b",
                "a\ufffeb", "a\uffffb", "a\U0001fffeb",
                "pay\ue000now", "a\uf8ffb",
                "a\U000f0000b", "a\U0010fffdb"):
        _rejects(subject(bad))
    # The same check covers a display name in From.
    word = base64.b64encode("Alice\ue000".encode()).decode()
    _rejects(f"From: =?UTF-8?B?{word}?= <alice@example.org>\r\n"
             "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             "\r\nhello\r\n".encode())
    for good in ("caf\u00e9", "heart \u2764\ufe0f",
                 "\u65e5\u672c\u8a9e", "a\u00adb"):
        _, headers, _ = canonicalize_mail(subject(good))
        assert headers["subject"] == good


def test_unicode_line_separators_reject():
    # Round 151: U+2028/U+2029 (Zl/Zp) were the only line-break
    # characters left after round 142 rejected the C0/C1
    # controls; a decoded separator bound a one-line header
    # claim that renders and re-serializes as two lines, the
    # tail readable as a forged extra header line.  Unicode
    # space separators bind as content.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    def subject(text):
        word = base64.b64encode(text.encode()).decode()
        return head + (f"Subject: =?UTF-8?B?{word}?=\r\n"
                       "\r\nhello\r\n").encode()
    for bad in ("pay\u2028now", "pay\u2029now",
                "ok\u2028From: mallory@example.org",
                "\u2028", "trailing\u2029"):
        _rejects(subject(bad))
    # The same check covers a display name in From.
    word = base64.b64encode("Alice\u2028".encode()).decode()
    _rejects(f"From: =?UTF-8?B?{word}?= <alice@example.org>\r\n"
             "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             "\r\nhello\r\n".encode())
    for good in ("a\u00a0b", "a\u3000b", "a\u2003b",
                 "caf\u00e9"):
        _, headers, _ = canonicalize_mail(subject(good))
        assert headers["subject"] == good


def test_hangul_fillers_reject():
    # Round 152: the Hangul fillers are category Lo, so the
    # format/unassigned/separator checks never reached them,
    # yet they render blank -- a placeholder with no glyph of
    # its own bound hidden data inside an apparently plain or
    # space-separated claim.  Real Hangul binds as written.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    def subject(text):
        word = base64.b64encode(text.encode()).decode()
        return head + (f"Subject: =?UTF-8?B?{word}?=\r\n"
                       "\r\nhello\r\n").encode()
    for bad in ("pay\u115fnow", "pay\u1160now",
                "pay\u3164now", "pay\uffa0now",
                "approved\u3164\u115f", "\u3164",
                "two\u3164words"):
        _rejects(subject(bad))
    # The same check covers a display name in From.
    word = base64.b64encode("Alice\u3164".encode()).decode()
    _rejects(f"From: =?UTF-8?B?{word}?= <alice@example.org>\r\n"
             "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             "\r\nhello\r\n".encode())
    for good in ("\ud55c\uad6d\uc5b4", "a\u2800b",
                 "caf\u00e9"):
        _, headers, _ = canonicalize_mail(subject(good))
        assert headers["subject"] == good
    # Real jamo bind too, NFC-composing to the syllable.
    _, headers, _ = canonicalize_mail(subject("\u1100\u1161"))
    assert headers["subject"] == "\uac00"



def test_default_ignorable_structural_format_rejects():
    # Round 153: hieroglyph/shorthand/musical format controls
    # (Cf), the combining grapheme joiner and the deprecated
    # Khmer inherent vowels (Mn) are default-ignorable layout
    # instructions with no glyph of their own -- they bound a
    # hidden alphabet inside an apparently plain claim after
    # rounds 147-152 closed the rest of the invisible space.
    # Script marks that render or are load-bearing bind.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n")
    def subject(text):
        word = base64.b64encode(text.encode()).decode()
        return head + (f"Subject: =?UTF-8?B?{word}?=\r\n"
                       "\r\nhello\r\n").encode()
    for cp in (0x13430, 0x13436, 0x1343F, 0x1BCA0, 0x1BCA3,
               0x1D173, 0x1D17A, 0x034F, 0x17B4, 0x17B5):
        _rejects(subject("pay" + chr(cp) + "now"))
    _rejects(subject("approved\u034f\u1d173"))
    # The same check covers a display name in From.
    word = base64.b64encode("Alice\u034f".encode()).decode()
    _rejects(f"From: =?UTF-8?B?{word}?= <alice@example.org>\r\n"
             "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             "\r\nhello\r\n".encode())
    # Load-bearing/rendering script marks bind as written:
    # Arabic letter mark, Syriac abbreviation mark, Mongolian
    # vowel separator, variation selector, soft hyphen.
    for good in ("a\u061cb", "a\u070fb", "a\u180eb",
                 "a\ufe0fb", "a\u00adb", "caf\u00e9"):
        _, headers, _ = canonicalize_mail(subject(good))
        assert headers["subject"] == good

def test_body_display_rewriting_controls_reject():
    # Round 154: the body still bound ESC sequences, backspace
    # overstrike and NUL/BEL/DEL/C1 controls after rounds
    # 142-153 closed them in covered headers -- a terminal
    # exhibit erases/recolors/overwrites or strips them, so
    # the exhibited body was not the bound body.  Tab and
    # VT/FF structure bind as written.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n")
    def mail(body):
        return head + base64.b64encode(body.encode()) + b"\r\n"
    for bad in ("approved\x1b[2Kdenied",
                "approved" + "\x08" * 8 + "denied",
                "a\x00b", "a\x07b", "a\x7fb", "a\u0085b",
                "a\u009bb", "a\x01b", "a\x0eb"):
        _rejects(mail(bad))
    for good in ("a\tb", "line one\r\nline two",
                 "page one\x0cpage two", "a\x0bb",
                 "caf\u00e9 \u2014 ok"):
        body, _, _ = canonicalize_mail(mail(good))
        assert body == good

def test_body_bidi_and_invisible_format_reject():
    # Round 155: round 154 closed display-rewriting controls in
    # the body, but explicit bidi formatting still reordered the
    # exhibited body and tag characters still carried a hidden
    # second text -- the rounds 147-149 header defect in the
    # main exhibit.  Implicit RTL, marks, joiners, variation
    # selectors and deliberately-left body contents bind.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n")
    def mail(body):
        return head + base64.b64encode(body.encode()) + b"\r\n"
    hidden = "".join(chr(0xE0000 + ord(c)) for c in "DENIED")
    for bad in ("pay \u202etxt.exe approved", "a\u202ab",
                "a\u2066b\u2069", "approved" + hidden,
                # Round 203: one leading mark is a signature and
                # is stripped (test_mail_corpus.py); a second one,
                # or one inside, is still invisible format.
                "\ufeff\ufeffapproved", "ap\ufeffproved",
                "ap\u2060proved",
                "3\u20611/2", "a\ufff9b\ufffab\ufffbc",
                "a\u206ab"):
        _rejects(mail(bad))
    for good in ("\u05e9\u05dc\u05d5\u05dd \u05e2\u05d5\u05dc\u05dd",
                 "a\u200eb", "a\u061cb",
                 "\U0001F468\u200d\U0001F469\u200d\U0001F467",
                 "a\ufe0fb", "a\u00adb", "a\ue000b",
                 "line\u2028break", "caf\u00e9 \u2014 ok"):
        body, _, _ = canonicalize_mail(mail(good))
        assert body == good

def test_body_unassigned_fillers_invisible_marks_reject():
    # Round 156: rounds 154-155 closed body controls and
    # format, but unassigned code points (future Unicode may
    # assign them, changing the exhibit under the same hash),
    # blank Hangul fillers and invisible marks still bound a
    # hidden alphabet in the main exhibit.  Private-use
    # quotation, line separators and notation format bind.
    import base64
    head = (b"From: alice@example.org\r\n"
            b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n")
    def mail(body):
        return head + base64.b64encode(body.encode()) + b"\r\n"
    for bad in ("approved\u0378denied", "a\ufdd0b",
                "a\ufffeb", "a\U0001fffeb", "pay\u3164now",
                "a\u115fb", "a\u1160b", "a\uffa0b",
                "a\u034fb", "a\u17b4b", "a\u17b5b"):
        _rejects(mail(bad))
    for good in ("\ud55c\uad6d\uc5b4 \ubcf8\ubb38",
                 "a\ue000b", "line\u2028break",
                 "a\U00013430b", "caf\u00e9 \u2014 ok"):
        body, _, _ = canonicalize_mail(mail(good))
        assert body == good

def test_encoded_word_in_quoted_string_or_addr_spec_rejects():
    # Round 157: RFC 2047 section 5 allows an encoded-word in an
    # address field only in a phrase or a comment -- never in a
    # quoted-string or any portion of an addr-spec.  Each bad
    # form below decoded here, binding a mailbox/display claim
    # conforming readers exhibit as literal encoded-word text.
    def mail(frm):
        return (f"From: {frm}\r\n"
                "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
                "\r\nYes.\r\n").encode()
    word = "=?UTF-8?Q?alice?="
    for bad in (f'" {word} " <alice@example.org>',
                f'" {word} "@example.org',
                f"{word} @example.org",
                f"alice@ {word}",
                f"Alice < {word} @example.org >",
                f"alice@[ {word} ]"):
        _rejects(mail(bad))
    # Phrase and comment are the section 5 locations: both
    # still decode, as does a quoted display name beside one.
    for good, bound in (
            (f"{word} <alice@example.org>",
             "alice <alice@example.org>"),
            (f"( {word} ) alice@example.org",
             "( alice ) alice@example.org"),
            (f'"Alice" {word} <alice@example.org>',
             '"Alice" alice <alice@example.org>')):
        _, headers, _ = canonicalize_mail(mail(good))
        assert headers["from"] == bound


def test_encoded_word_decoding_to_address_specials_rejects():
    # Round 158: placement was not enough -- a phrase/comment
    # encoded-word decoding to RFC 5322 specials bound a string
    # that re-reads as address structure the exhibit only shows
    # as a display name (a forged mailbox, a second address, a
    # group, a broken comment).
    def mail(frm, extra=b""):
        return (f"From: {frm}\r\n".encode() + extra +
                b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
                b"\r\nYes.\r\n")
    for bad in ("=?UTF-8?Q?Alice_=3Cceo=40example.org=3E?= "
                "<mallory@example.net>",
                "=?UTF-8?Q?Alice=2C_ceo=40example.org?= "
                "<mallory@example.net>",
                "=?UTF-8?Q?team=3A?= <mallory@example.net>",
                "=?UTF-8?Q?Alice=3B?= <mallory@example.net>",
                '=?UTF-8?Q?=22Alice=22?= <mallory@example.net>',
                "Alice ( =?UTF-8?Q?x=29_ceo=40example.org?= ) "
                "<mallory@example.net>"):
        _rejects(mail(bad))
    _rejects(mail("alice@example.org",
                  b"To: =?UTF-8?Q?Alice_=3Cceo=40example.org=3E?= "
                  b"<mallory@example.net>\r\n"))
    # Ordinary decoded names bind as before, dot included
    # (obs-phrase), and subject (*text) may decode to specials.
    _, headers, _ = canonicalize_mail(mail(
        "=?UTF-8?Q?J._R._R._Tolkien?= <jrr@example.org>"))
    assert headers["from"] == \
        "J. R. R. Tolkien <jrr@example.org>"
    _, headers, _ = canonicalize_mail(mail(
        "alice@example.org",
        b"Subject: =?UTF-8?Q?Re=3A_=3Cceo=40example.org=3E?=\r\n"))
    assert headers["subject"] == "Re: <ceo@example.org>"


def test_decoding_must_not_manufacture_an_encoded_word():
    # Round 159: an encoded-word decoding to a literal
    # encoded-word bound a string that decodes again when
    # re-presented as a header -- canonicalization was not
    # idempotent on its own output, and the exhibit (inner
    # word shown as text) disagreed with a re-reading of the
    # bound string.  Adjacent words can assemble one across
    # the whitespace RFC 2047 section 6.2 drops, too.
    def mail(subject):
        return ("From: alice@example.org\r\n"
                "Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
                f"Subject: {subject}\r\n"
                "\r\nYes.\r\n").encode()
    for bad in ("=?UTF-8?Q?=3D=3FUTF-8=3FQ=3Fhello=3F=3D?=",
                "=?UTF-8?Q?=3D?= =?UTF-8?Q?=3FUTF-8=3FQ=3Fhello"
                "=3F=3D?=",
                "=?UTF-8?B?PT9VVEYtOD9RP2hlbGxvPz0=?="):
        _rejects(mail(bad))
    # An address phrase manufacturing one rejects the same way.
    _rejects(b"From: =?UTF-8?Q?=3D=3FUTF-8=3FQ=3Falice=3F=3D?= "
             b"<alice@example.org>\r\n"
             b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
             b"\r\nYes.\r\n")
    # Ordinary decoding binds as before, "=" and "?" apart
    # included, and the bound value re-presents unchanged.
    for good, bound in (("=?UTF-8?Q?hello?=", "hello"),
                        ("=?UTF-8?Q?a=3Db=3Fc?=", "a=b?c"),
                        ("what = ? means", "what = ? means")):
        _, headers, _ = canonicalize_mail(mail(good))
        assert headers["subject"] == bound
        _, again, _ = canonicalize_mail(mail(bound))
        assert again["subject"] == bound


def test_address_separator_must_separate_a_mailbox():
    # Round 160: round 144 asked only that an @ be present, so
    # From: @ / alice@ / @example.org / Alice <@> bound an
    # author claim with no local part, no domain, or neither --
    # the empty claim of rounds 141/143/144 with the separator
    # left in -- and a second separator left readers to
    # disagree about which @ divides local part from domain.
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b"@", b"alice@", b"@example.org",
                  b"Alice <@>", b".@example.org", b"alice@.",
                  b"alice@@example.org",
                  b"alice@example.org@evil.example",
                  b"<@relay.example:alice@example.org>"):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    head = b"From: alice@example.org\r\n" + date
    for field in (b"To: alice@example.org, @",
                  b"To: team: alice@, bob@example.org;",
                  b"Cc: @example.org"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # Real mailboxes bind as before, including a quoted local
    # part (its inner @ separates nothing), a domain-literal
    # domain, folding whitespace around the separator, an
    # encoded-word display name, and the empty group in Cc.
    _, headers, _ = canonicalize_mail(
        b'From: "a@b"@example.org\r\n'
        b"To: alice@[127.0.0.1], alice @ example.org\r\n"
        b"Cc: undisclosed-recipients:;\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["from"] == '"a@b"@example.org'
    _, headers, _ = canonicalize_mail(
        b"From: =?UTF-8?Q?Alice?= <alice@example.org>\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["from"] == "Alice <alice@example.org>"


def test_angle_brackets_must_form_one_balanced_pair():
    # Round 161: round 160 counted @ separators but never
    # looked at the angle brackets, so an unclosed, unopened,
    # doubled or reversed pair bound, as did an empty
    # angle-addr beside a bare mailbox and phrase text trailing
    # the bracketed mailbox -- readers left to disagree which
    # text is the claimed mailbox.
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b"Alice <alice@example.org",
                  b"Alice alice@example.org>",
                  b"Alice <<alice@example.org>>",
                  b"Alice ><alice@example.org>",
                  b"<> alice@example.org",
                  b"alice@example.org <>",
                  b"Alice <alice@example.org> Mallory",
                  b"<alice@example.org> alice"):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    head = b"From: alice@example.org\r\n" + date
    for field in (b"To: bob@example.net, Alice <alice@example.org",
                  b"To: team: Alice <alice@example.org;",
                  b"To: te<am: alice@example.org;",
                  b"Cc: alice@example.org>"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # Balanced pairs and bracket-free forms bind as before,
    # including brackets inside a quoted display name or a
    # comment, a domain-literal domain, and a comment after
    # the closing bracket.
    _, headers, _ = canonicalize_mail(
        b'From: "Alice <CEO>" <alice@[127.0.0.1]> (the author)\r\n'
        b"To: bob@example.net, <carol@example.org>\r\n"
        b"Cc: team: Dave <dave@example.org>;\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["from"].endswith("<alice@[127.0.0.1]> (the author)")


def test_group_delimiters_must_form_one_group():
    # Round 162: ":" and ";" are group delimiters and nothing
    # else, but rounds 144/160/161 never looked at them, so a
    # group in From (which admits none), an unterminated or
    # doubled group, and a stray delimiter beside a bare
    # mailbox bound -- readers left to disagree whether the
    # claim is a group, a mailbox, or neither.
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b"team: alice@example.org;",
                  b"alice@example.org;",
                  b"Alice: alice@example.org",
                  b"; alice@example.org"):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    head = b"From: alice@example.org\r\n" + date
    for field in (b"To: team: alice@example.org",
                  b"To: team: alice@example.org;;",
                  b"To: team:: alice@example.org;",
                  b"To: outer: inner: alice@example.org;;",
                  b"To: : alice@example.org;",
                  b"To: team: alice@example.org; bob@example.org",
                  b"Cc: alice@example.org;"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # One well-formed group binds as before, as do delimiters
    # inside a quoted display name, a comment or a domain
    # literal -- including a literal in a recipient list.
    _, headers, _ = canonicalize_mail(
        b'From: "a:b" <alice@[IPv6:::1]> (x;y)\r\n'
        b'To: "team: x": bob@example.net, '
        b'carol@[IPv6:::1];, dave@example.org\r\n'
        b"Cc: undisclosed-recipients:;\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["cc"] == "undisclosed-recipients:;"


def test_quoting_containers_must_terminate():
    # Round 163: rounds 144/160-162 read the mailbox through
    # quoted-string/comment/domain-literal placeholders but
    # never asked whether the containers close, so an
    # unterminated quote or comment, a stray closer, and an
    # empty domain literal bound -- readers left to disagree
    # where phrase text ends and the mailbox begins.
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b'"Alice <alice@example.org>',
                  b'al"ice@example.org',
                  b'alice@example.org (the author',
                  b'alice@example.org (a (b) c',
                  b'alice@example.org author)',
                  b'alice@127.0.0.1]',
                  b'alice@[]',
                  b'alice@[ ]',
                  b'alice@[[127.0.0.1]]',
                  b'alice@[127.0.0.1'):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    head = b"From: alice@example.org\r\n" + date
    for field in (b'To: bob@example.net, "Carol <carol@example.org>',
                  b"To: team: bob@example.net (ops;",
                  b"Cc: carol@[]"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # Closed containers bind as before, delimiters inside
    # another container being its content: parens/brackets in
    # a quoted name, a quote/bracket in a comment, an escaped
    # quote, a nested comment, IPv6 and escaped-] literals.
    _, headers, _ = canonicalize_mail(
        b'From: "Alice (CEO) [x]" <alice@[IPv6:::1]> '
        b'(the "author" ] (nested))\r\n'
        b'To: "a\\"b" <bob@example.net>, carol@[\\]]\r\n'
        b"Cc: undisclosed-recipients:;\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["cc"] == "undisclosed-recipients:;"


def test_mailbox_must_fill_its_place():
    # Round 164: rounds 144/160-163 searched for a
    # mailbox-shaped string somewhere in the segment, so
    # phrase text beside a bare addr-spec, junk inside the
    # angle brackets, and a domain running into non-domain
    # text bound -- readers left to disagree which text is
    # the claimed mailbox.
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b"Alice alice@example.org",
                  b"alice@example.org Mallory",
                  b'"Alice" alice@example.org',
                  b"=?UTF-8?Q?Alice?= alice@example.org",
                  b"Alice <alice@example.org garbage>",
                  b"Alice <garbage alice@example.org>",
                  b"alice@exam_ple.org",
                  b"alice@example.org/path",
                  b"alice@example.org#x",
                  b"al ice@example.org",
                  b"alice@exam ple.org"):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    head = b"From: alice@example.org\r\n" + date
    for field in (b"To: bob@example.net Carol carol@example.org",
                  b"To: team: Carol carol@example.org;",
                  b"Cc: Carol <carol@example.org ops>"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # The mailbox alone, in brackets with a phrase, and
    # beside a comment bind as before.
    _, headers, _ = canonicalize_mail(
        b'From: "Alice" <alice@example.org> (the author)\r\n'
        b"To: bob@example.net, team: "
        b"carol@example.org;, dave@[127.0.0.1]\r\n"
        b"Cc: (ops) erin@example.org\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["cc"] == "(ops) erin@example.org"


def test_list_separator_must_separate_addresses():
    # Round 165: rounds 160-164 checked the mailbox and its
    # punctuation, but an empty list element -- doubled,
    # leading or trailing comma, or a comment-only element
    # (CFWS holding no address) -- still bound a list slot
    # with no address in it, the obsolete obs-addr-list form.
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b"alice@example.org,,bob@example.org",
                  b",alice@example.org",
                  b"alice@example.org,",
                  b"(nobody), alice@example.org",
                  b"alice@example.org, (nobody)"):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    head = b"From: alice@example.org\r\n" + date
    for field in (b"To: bob@example.net,,carol@example.org",
                  b"To: team: bob@example.net,,carol@example.org;",
                  b"To: team: ,bob@example.net;",
                  b"Cc: ,bob@example.net"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # A plain list, the empty group, and a comment inside the
    # empty group bind as before.
    _, headers, _ = canonicalize_mail(
        head + b"To: bob@example.net, carol@example.org\r\n"
        b"Cc: undisclosed-recipients: (ops);\r\n"
        b"\r\nhello\r\n")
    assert headers["to"] == "bob@example.net, carol@example.org"


def test_display_name_must_be_a_phrase():
    # Round 166: rounds 160-165 checked the mailbox and its
    # punctuation but never the display name, so a name
    # carrying specials or no word at all bound -- and a
    # group could be named with a whole mailbox claim.
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b"Alice \\ <alice@example.org>",
                  b"Alice [foo] <alice@example.org>",
                  b". <alice@example.org>",
                  b"... <alice@example.org>",
                  b".Alice <alice@example.org>"):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    head = b"From: alice@example.org\r\n" + date
    for field in (b"To: alice@example.org: bob@example.net;",
                  b"To: [team]: bob@example.net;",
                  b"To: team\\: bob@example.net;",
                  b"Cc: .: bob@example.net;"):
        _rejects(head + field + b"\r\n\r\nhello\r\n")
    # A plain, dotted, quoted or encoded-word phrase, no
    # name at all, and a named group bind as before.
    _, headers, _ = canonicalize_mail(
        b"From: J. R. R. Tolkien <alice@example.org>\r\n"
        b'To: "my team": bob@example.net;, '
        b"=?UTF-8?Q?Carol?= <carol@example.org>\r\n"
        b"Cc: <dave@example.org>\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["from"].startswith("J. R. R. Tolkien")


def test_addr_spec_dots_join_atoms():
    # Round 167: rounds 160/164 left dot placement binding
    # as written, so an empty label on either side of the
    # @ -- or a domain label ending in a hyphen -- bound,
    # although round 146 rejects the same dots in a msg-id.
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b".alice@example.org",
                  b"alice.@example.org",
                  b"alice..bob@example.org",
                  b'"a"..b@example.org',
                  b"Alice <.alice@example.org>",
                  b"alice@example..org",
                  b"alice@example.org.",
                  b"alice@example-.org",
                  b"alice@example.org-"):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    head = b"From: alice@example.org\r\n" + date
    _rejects(head + b"To: team: bob..carol@example.net;\r\n"
             b"\r\nhello\r\n")
    # Dotted/plus-tagged local parts, a quoted local part,
    # hyphenated, single-label and domain-literal domains
    # bind as before.
    _, headers, _ = canonicalize_mail(
        b"From: first.last+tag@my-mail.example.co.uk\r\n"
        b'To: "a b".c@example.org, dave@localhost, '
        b"erin@[127.0.0.1]\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["from"].startswith("first.last+tag@")


def test_addr_spec_size_limits():
    # Round 168: rounds 160-167 checked the shape of the
    # addr-spec but never its size, so a local part, label
    # or domain past the RFC 5321 / RFC 1035 limits bound a
    # mailbox no SMTP reader can carry.
    date = b"Date: Mon, 15 Dec 2026 10:00:00 -0300\r\n"
    for value in (b"a" * 65 + b"@example.org",
                  b'"' + b"a" * 63 + b'"@example.org',
                  b"Alice <" + b"a" * 65 + b"@example.org>",
                  b"alice@" + b"b" * 64 + b".org",
                  b"alice@" + b".".join([b"b" * 63] * 5),
                  b"alice@[" + b"1" * 254 + b"]"):
        _rejects(b"From: " + value + b"\r\n" + date +
                 b"\r\nhello\r\n")
    head = b"From: alice@example.org\r\n" + date
    _rejects(head + b"To: team: " + b"b" * 65 +
             b"@example.net;\r\n\r\nhello\r\n")
    # Exactly at the limits -- 64-octet local part (quoted
    # form counting its quotes), 63-octet label, 255-octet
    # domain -- binds as before.
    domain255 = b".".join([b"b" * 63] * 4)
    assert len(domain255) == 255
    _, headers, _ = canonicalize_mail(
        b"From: " + b"a" * 64 + b"@" + b"b" * 63 + b".org\r\n"
        b'To: "' + b"c" * 62 + b'"@example.org, '
        b"dave@" + domain255 + b"\r\n"
        + date + b"\r\nhello\r\n")
    assert headers["from"].endswith(".org")


def test_leap_second_sits_at_utc_month_end():
    # Round 169: round 145 admitted second 60 anywhere, so
    # 10:00:60 bound an instant no clock showed.  A leap
    # second is only 23:59:60 UTC at a month end.
    head = b"From: alice@example.org\r\n"
    for value in (b"15 Dec 2026 10:00:60 -0300",
                  b"31 Dec 2026 10:00:60 +0000",
                  b"30 Dec 2026 23:59:60 +0000",
                  b"31 Dec 2026 23:59:60 -0300",
                  b"31 Dec 2026 23:59:60 Z"):
        _rejects(head + b"Date: " + value + b"\r\n\r\nhello\r\n")
    # The same instant in other zones binds: 23:59:60 UTC on
    # 31 Dec is 20:59:60 at -0300 and 13:59:60 on 1 Jan at
    # +1400; a named zone places it too.
    for value in (b"31 Dec 2026 23:59:60 +0000",
                  b"31 Dec 2026 20:59:60 -0300",
                  b"1 Jan 2027 13:59:60 +1400",
                  b"31 Dec 2026 18:59:60 EST"):
        _, headers, _ = canonicalize_mail(
            head + b"Date: " + value + b"\r\n\r\nhello\r\n")
        assert headers["date"] == value.decode("ascii")


def test_year_pivot_is_for_the_two_digit_form_only():
    # Round 177: the section 4.3 pivot keyed on the year's
    # value, so a four-digit 0099 was read as 1999 and 0000
    # as 2000 -- 29 Feb 0000 bound as the leap day of 2000,
    # although 0000 names no year and section 3.3's year is
    # 4*DIGIT, 1900 or later.  Readers that key on form read
    # the literal year or reject, splitting the claimed
    # instant by nineteen centuries.
    head = b"From: alice@example.org\r\n"
    for value in (b"15 Dec 0000 10:00:00 +0000",
                  b"15 Dec 0001 10:00:00 +0000",
                  b"15 Dec 0099 10:00:00 +0000",
                  b"29 Feb 0000 10:00:00 +0000",
                  b"29 Feb 0096 10:00:00 +0000",
                  b"15 Dec 00099 10:00:00 +0000"):
        _rejects(head + b"Date: " + value + b"\r\n\r\nhello\r\n")
    # The two-digit pivot itself binds as before (99 is 1999,
    # not a leap year; 00 is 2000, which is), and a literal
    # old year has the one reading and binds as written.
    for value in (b"15 Dec 99 10:00:00 +0000",
                  b"29 Feb 00 10:00:00 +0000",
                  b"15 Dec 1899 10:00:00 +0000",
                  b"15 Dec 1900 10:00:00 +0000"):
        _, headers, _ = canonicalize_mail(
            head + b"Date: " + value + b"\r\n\r\nhello\r\n")
        assert headers["date"] == value.decode("ascii")
    _rejects(head + b"Date: 29 Feb 99 10:00:00 +0000"
             b"\r\n\r\nhello\r\n")
    _rejects(head + b"Date: 29 Feb 1900 10:00:00 +0000"
             b"\r\n\r\nhello\r\n")


def test_message_line_fits_998_octets():
    # Round 170: rounds 160-169 checked the covered claims'
    # shape and size but never the physical line carrying
    # them, so a 999-octet header or body line bound although
    # RFC 5322 section 2.1.1 forbids a line over 998
    # characters excluding the CRLF.
    head = (b"From: alice@example.org\r\n"
            b"Date: 15 Dec 2026 10:00:00 -0300\r\n")
    for raw in (head + b"Subject: " + b"x" * 990 + b"\r\n"
                b"\r\nhello\r\n",
                head + b"\r\n" + b"y" * 999 + b"\r\n",
                head + b"\r\n" + b"y" * 999):
        _rejects(raw)
    # Exactly 998 octets binds, in header and body alike,
    # and a folded header binds however long the unfolded
    # value, each physical line fitting.
    _, headers, _ = canonicalize_mail(
        head + b"Subject: " + b"x" * 989 + b"\r\n"
        b" " + b"y" * 989 + b"\r\n\r\n" + b"z" * 998 + b"\r\n")
    assert len(headers["subject"]) == 989 + 1 + 989


def test_multipart_nesting_fits_a_deterministic_cap():
    # Round 171: parts recursed without a cap, so a message
    # nested ~1500 multiparts deep crashed the extractor with
    # RecursionError instead of rejecting, at a depth set by
    # the caller's stack.  The freeze caps nesting at 100.
    def nested(count):
        body = b"Content-Type: text/plain\r\n\r\nhello\r\n"
        for index in range(count):
            boundary = b"B%d" % index
            body = (b"Content-Type: multipart/mixed; boundary="
                    + boundary + b"\r\n\r\n--" + boundary
                    + b"\r\n" + body + b"--" + boundary
                    + b"--\r\n")
        return (b"From: alice@example.org\r\n"
                b"Date: 15 Dec 2026 10:00:00 -0300\r\n" + body)
    assert canonicalize_mail(nested(100))[0].strip() == "hello"
    _rejects(nested(101))


def test_mime_version_does_not_reset_the_nesting_cap():
    # Round 176: the round 174 MIME-Version comment counter
    # reused the name ``depth``, resetting the nesting-depth
    # parameter at every entity asserting 1.0 -- so 101 and
    # 400 levels bound and ~1500 crashed with RecursionError
    # instead of the round 171 rejection.  Asserting 1.0 at
    # every level must change nothing about the cap.
    def nested(count):
        body = b"Content-Type: text/plain\r\n\r\nhello\r\n"
        for index in range(count):
            boundary = b"B%d" % index
            body = (b"MIME-Version: 1.0\r\n"
                    b"Content-Type: multipart/mixed; boundary="
                    + boundary + b"\r\n\r\n--" + boundary
                    + b"\r\n" + body + b"--" + boundary
                    + b"--\r\n")
        return (b"From: alice@example.org\r\n"
                b"Date: 15 Dec 2026 10:00:00 -0300\r\n" + body)
    assert canonicalize_mail(nested(100))[0].strip() == "hello"
    _rejects(nested(101))
    _rejects(nested(1500))


def test_flowed_text_plain_rejects():
    # Round 172: format=flowed (RFC 3676) was silently
    # ignored, so a flowed body bound byte-identically to
    # the same bytes labelled fixed, although a flowed
    # reader joins the soft break ("approved " + CRLF)
    # and exhibits one line where the hash binds two.
    head = (b"From: alice@example.org\r\n"
            b"Date: 15 Dec 2026 10:00:00 -0300\r\n")
    body = b"\r\n\r\napproved \r\nand paid\r\n"
    for params in (b"; format=flowed",
                   b"; format=flowed; delsp=yes",
                   b'; format="flowed"',
                   b"; FORMAT=Flowed"):
        _rejects(head + b"Content-Type: text/plain; "
                 b"charset=utf-8" + params + body)
    # A flowed second text/plain leaf (an attachment here)
    # rejects too: it is still exhibited as text.
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=B\r\n\r\n--B\r\n"
             b"Content-Type: text/plain\r\n\r\nhello\r\n--B\r\n"
             b"Content-Type: text/plain; format=flowed\r\n\r\n"
             b"approved \r\nand paid\r\n--B--\r\n")
    # No format parameter, format=fixed (the RFC 3676
    # default) and an unrecognized value (section 4 reads
    # it as fixed) bind as before, identically.
    plain = canonicalize_mail(
        head + b"Content-Type: text/plain; charset=utf-8"
        + body)
    fixed = canonicalize_mail(
        head + b"Content-Type: text/plain; charset=utf-8; "
        b"format=fixed" + body)
    assert plain == fixed
    assert plain == canonicalize_mail(
        head + b"Content-Type: text/plain; charset=utf-8; "
        b"format=unknown" + body)


def test_mime_version_must_assert_1_0():
    # Round 174: MIME-Version was ignored, so a garbage,
    # future or duplicated version bound while the entity
    # was parsed as MIME 1.0 (RFC 2045 section 4: the field
    # asserts conformance, verbatim "1.0"; another value
    # cannot be assumed to conform).
    head = (b"From: alice@example.org\r\n"
            b"Date: 15 Dec 2026 10:00:00 -0300\r\n")
    body = b"\r\n\r\nhello\r\n"
    for bad in (b"MIME-Version: banana\r\n",
                b"MIME-Version: 2.0\r\n",
                b"MIME-Version: 1.1\r\n",
                b"MIME-Version: 01.0\r\n",
                b"MIME-Version:\r\n",
                b"MIME-Version: 1.0 (unclosed\r\n",
                b"MIME-Version: 1.0)\r\n",
                b"MIME-Version: 1.0\r\nMIME-Version: 1.0\r\n"):
        _rejects(head + bad + body)
    # A bad version inside a part rejects too.
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=B\r\n\r\n--B\r\n"
             b"MIME-Version: 2.0\r\n"
             b"Content-Type: text/plain\r\n\r\nhello\r\n"
             b"--B--\r\n")
    # 1.0 binds, comments ignored as RFC 2045 section 4
    # instructs; absence binds as before, identically.
    plain = canonicalize_mail(head + body)
    for good in (b"MIME-Version: 1.0\r\n",
                 b"MIME-Version: 1.0 (produced by a tool)\r\n",
                 b"MIME-Version: (produced by a tool) 1.0\r\n",
                 b"MIME-Version: 1.(produced by a tool)0\r\n"):
        assert canonicalize_mail(head + good + body) == plain



def test_attachment_marked_body_candidate_rejects():
    # Round 175: Content-Disposition was ignored, so a
    # text/plain part marked attachment bound as the body
    # while the inline part after it bound as attachment
    # bytes (RFC 2183 section 2.2: an attachment is separate
    # from the main body, shown only on user action).
    head = (b"From: alice@example.org\r\n"
            b"Date: 15 Dec 2026 10:00:00 -0300\r\n")
    # Attachment-marked first text/plain, inline second.
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=B\r\n\r\n--B\r\n"
             b"Content-Type: text/plain\r\n"
             b'Content-Disposition: attachment; '
             b'filename="notes.txt"\r\n\r\nattached\r\n'
             b"--B\r\nContent-Type: text/plain\r\n\r\n"
             b"body\r\n--B--\r\n")
    # Single-part message marked attachment, an unrecognized
    # disposition type (section 2.8: treated as attachment),
    # an attachment multipart around the body (section 2.9),
    # and conflicting disposition types on one entity.
    for bad in (b"Content-Disposition: attachment\r\n",
                b"Content-Disposition: frobnicate\r\n",
                b"Content-Disposition: inline\r\n"
                b"Content-Disposition: attachment\r\n"):
        _rejects(head + bad + b"\r\nhello\r\n")
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=B\r\n"
             b"Content-Disposition: attachment\r\n\r\n"
             b"--B\r\nContent-Type: text/plain\r\n\r\n"
             b"hello\r\n--B--\r\n")
    # Inline (any case, comment ignored) and absent bind
    # identically; an attachment leaf after the body binds
    # as attachment bytes as before.
    plain = canonicalize_mail(head + b"\r\nhello\r\n")
    assert canonicalize_mail(
        head + b"Content-Disposition: INLINE (shown)\r\n"
        b"\r\nhello\r\n") == plain
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B\r\n\r\n--B\r\n"
        b"Content-Type: text/plain\r\n\r\nbody\r\n"
        b"--B\r\nContent-Type: text/plain\r\n"
        b"Content-Disposition: attachment\r\n\r\n"
        b"attached\r\n--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"attached"]

def test_digest_part_defaults_to_message_rfc822():
    # Round 178: a headerless entity always defaulted to
    # text/plain, so a headerless part of a multipart/digest
    # -- an encapsulated message -- bound as the body while
    # the explicit text/plain part after it bound as
    # attachment bytes, and a base64 label on it decoded.
    # RFC 2046 section 5.1.5 changes a digest part's default
    # Content-Type to message/rfc822.
    head = (b"From: alice@example.org\r\n"
            b"Date: 15 Dec 2026 10:00:00 -0300\r\n")
    digest = head + b"Content-Type: multipart/digest; " \
        b"boundary=B\r\n\r\n"
    inner = b"From: bob@example.org\r\n\r\ninner body"
    # The headerless digest part is attachment bytes, exactly
    # as an explicit message/rfc822 leaf; the explicit
    # text/plain part is the body.
    body, _, attachments = canonicalize_mail(
        digest + b"--B\r\n\r\n" + inner + b"\r\n"
        b"--B\r\nContent-Type: text/plain\r\n\r\n"
        b"outer note\r\n--B--\r\n")
    assert body.strip() == "outer note"
    assert attachments == [inner]
    # A digest with no explicit text/plain part has no body,
    # and a non-identity encoding on the headerless part
    # rejects (RFC 2045 section 6.4, message/* entities).
    _rejects(digest + b"--B\r\n\r\n" + inner + b"\r\n--B--\r\n")
    _rejects(digest + b"--B\r\nContent-Transfer-Encoding: "
             b"base64\r\n\r\naGVsbG8=\r\n"
             b"--B\r\nContent-Type: text/plain\r\n\r\n"
             b"outer note\r\n--B--\r\n")
    # Everywhere else the headerless default is still
    # text/plain: top level, multipart/mixed, and a mixed
    # nested inside a digest (only direct digest parts
    # change default).
    assert canonicalize_mail(head + b"\r\nhello\r\n")[0] \
        .strip() == "hello"
    assert canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B\r\n\r\n--B\r\n\r\nhello\r\n--B--\r\n"
    )[0].strip() == "hello"
    assert canonicalize_mail(
        digest + b"--B\r\nContent-Type: multipart/mixed; "
        b"boundary=C\r\n\r\n--C\r\n\r\nhello\r\n--C--\r\n"
        b"--B--\r\n")[0].strip() == "hello"

def test_alternative_offers_one_plain_body():
    # Round 179: the first text/plain leaf bound as the body
    # and a second text/plain part of the same
    # multipart/alternative as attachment bytes, although
    # RFC 2046 section 5.1.4 orders alternative parts in
    # increasing order of preference and tells receiving
    # agents to display the last format they can -- for two
    # parts of the same type, the second plain text.  The
    # exhibit showed the attachment-bound text; the bound
    # body was the version no conforming reader exhibits.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    alt = head + b"Content-Type: multipart/alternative; " \
        b"boundary=B\r\n\r\n"
    plain = lambda text, extra=b"": (
        b"--B\r\nContent-Type: text/plain\r\n" + extra
        + b"\r\n" + text + b"\r\n")
    html = (b"--B\r\nContent-Type: text/html\r\n\r\n"
            b"<p>approved</p>\r\n")
    _rejects(alt + plain(b"denied") + plain(b"approved")
             + b"--B--\r\n")
    _rejects(alt + plain(b"denied") + html + plain(b"approved")
             + b"--B--\r\n")
    # A headerless part defaults to text/plain and competes,
    # as does a direct part carrying the plain leaf nested.
    _rejects(alt + b"--B\r\n\r\ndenied\r\n" + plain(b"approved")
             + b"--B--\r\n")
    _rejects(alt + plain(b"denied")
             + b"--B\r\nContent-Type: multipart/mixed; "
               b"boundary=C\r\n\r\n--C\r\n"
               b"Content-Type: text/plain\r\n\r\napproved\r\n"
               b"--C--\r\n--B--\r\n")
    # Deliberately unchanged: plain+html and html+plain bind
    # as the freeze has always bound them, two plain parts
    # of a mixed bind, one alternative part that is itself a
    # mixed of two plain leaves binds, and a later plain
    # part marked attachment binds as attachment bytes.
    body, _, attachments = canonicalize_mail(
        alt + plain(b"denied") + html + b"--B--\r\n")
    assert body.strip() == "denied"
    assert attachments == [b"<p>approved</p>"]
    body, _, attachments = canonicalize_mail(
        alt + html + plain(b"denied") + b"--B--\r\n")
    assert body.strip() == "denied"
    assert attachments == [b"<p>approved</p>"]
    mixed = head + b"Content-Type: multipart/mixed; " \
        b"boundary=B\r\n\r\n"
    body, _, attachments = canonicalize_mail(
        mixed + plain(b"body") + plain(b"attached")
        + b"--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"attached"]
    body, _, attachments = canonicalize_mail(
        alt + b"--B\r\nContent-Type: multipart/mixed; "
              b"boundary=C\r\n\r\n--C\r\n"
              b"Content-Type: text/plain\r\n\r\nbody\r\n"
              b"--C\r\nContent-Type: text/plain\r\n\r\n"
              b"attached\r\n--C--\r\n--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"attached"]
    body, _, attachments = canonicalize_mail(
        alt + plain(b"denied")
        + plain(b"approved",
                b"Content-Disposition: attachment\r\n")
        + b"--B--\r\n")
    assert body.strip() == "denied"
    assert attachments == [b"approved"]


def test_related_start_parameter_selects_no_root():
    # Round 180: the start parameter of a multipart/related
    # was ignored, so start naming the second text/plain
    # part bound the first as the body and the second as
    # attachment bytes, although RFC 2387 section 3.2 makes
    # start the content-ID of the compound object's root --
    # the part a reader exhibits, the first part being the
    # root only by default when start is absent.  The
    # parameter and the Content-ID fields are unbound, so
    # flipping start changed the exhibited root under an
    # unchanged hash.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    parts = (b"--B\r\nContent-Type: text/plain\r\n"
             b"Content-ID: <first>\r\n\r\ndenied\r\n"
             b"--B\r\nContent-Type: text/plain\r\n"
             b"Content-ID: <second>\r\n\r\napproved\r\n"
             b"--B--\r\n")
    related = head + b"Content-Type: multipart/related; " \
        b"boundary=B"
    _rejects(related + b'; start="<second>"\r\n\r\n' + parts)
    # Even start naming the first part rejects: flipping it
    # to the second is exactly what the hash cannot see.
    # Parameter names are case-insensitive, and a related
    # entity nested in a mixed is no different.
    _rejects(related + b'; START="<first>"\r\n\r\n' + parts)
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=M\r\n\r\n--M\r\n"
             b"Content-Type: multipart/related; boundary=B; "
             b'start="<root>"\r\n\r\n'
             b"--B\r\nContent-Type: text/plain\r\n\r\ndenied\r\n"
             b"--B\r\nContent-Type: text/html\r\n"
             b"Content-ID: <root>\r\n\r\n<p>approved</p>\r\n"
             b"--B--\r\n--M--\r\n")
    # Deliberately unchanged: a related entity without start
    # binds as before (the root is the first part by
    # default, the order the freeze binds), its type and
    # start-info parameters bind, and a start parameter on
    # any other multipart -- where RFC 2387 gives it no
    # meaning -- binds as the unknown parameter it is.
    body, _, attachments = canonicalize_mail(
        related + b"\r\n\r\n" + parts)
    assert body.strip() == "denied"
    assert attachments == [b"approved"]
    body, _, attachments = canonicalize_mail(
        related + b'; type="text/plain"; '
        b'start-info="notes"\r\n\r\n' + parts)
    assert body.strip() == "denied"
    assert attachments == [b"approved"]
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; boundary=B; "
        b'start="<second>"\r\n\r\n' + parts)
    assert body.strip() == "denied"
    assert attachments == [b"approved"]


def test_external_body_reference_binds_nothing():
    # Round 181: a message/external-body leaf bound as
    # attachment bytes over its encapsulated headers, while
    # the parameters naming the data a reader retrieves and
    # exhibits -- access-type, URL (RFC 2017), name, site --
    # are unbound, so flipping the URL from a "denied" text
    # to an "approved" one changed the exhibited content
    # under an unchanged hash; the exhibited data was never
    # in the presented bytes at all.  RFC 2046 section
    # 5.2.3: the actual body data are not included, but
    # merely referenced.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n"
            b"Content-Type: multipart/mixed; boundary=B\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\ndenied\r\n")
    tail = (b"\r\n\r\nContent-Type: text/plain\r\n"
            b"Content-ID: <ref>\r\n\r\n--B--\r\n")
    for reference in (
            b"message/external-body; access-type=URL;\r\n"
            b" URL=\"https://server-x.example/approved.txt\"",
            b"MESSAGE/EXTERNAL-BODY; access-type=anon-ftp; "
            b"name=\"approved.txt\"; site=\"server-x.example\"",
            b"message/external-body; access-type=local-file; "
            b"name=\"/approved.txt\"",
            b"message/external-body; access-type=mail-server; "
            b"server=\"archive@server-x.example\""):
        _rejects(head + b"--B\r\nContent-Type: " + reference
                 + tail)
    # Attachment-marked or nested, user action retrieves
    # the same unbound data, so it still rejects.
    _rejects(head + b"--B\r\nContent-Type: "
             b"message/external-body; access-type=URL; "
             b"URL=\"https://server-x.example/approved.txt\"\r\n"
             b"Content-Disposition: attachment" + tail)
    _rejects(head + b"--B\r\nContent-Type: multipart/mixed; "
             b"boundary=C\r\n\r\n--C\r\nContent-Type: "
             b"message/external-body; access-type=URL; "
             b"URL=\"https://server-x.example/approved.txt\""
             b"\r\n\r\nContent-Type: text/plain\r\n"
             b"Content-ID: <ref>\r\n\r\n--C--\r\n--B--\r\n")
    # Deliberately unchanged: self-contained message/*
    # leaves bind as attachment bytes as before -- their
    # content is the presented bytes, so flipping anything
    # inside them moves the hash -- and an access-type
    # parameter on any other type, where RFC 2046 gives it
    # no meaning, binds as the unknown parameter it is.
    for subtype in (b"message/rfc822", b"message/global",
                    b"message/delivery-status"):
        body, _, attachments = canonicalize_mail(
            head + b"--B\r\nContent-Type: " + subtype
            + b"\r\n\r\napproved\r\n--B--\r\n")
        assert body.strip() == "denied"
        assert attachments == [b"approved"]
    body, _, attachments = canonicalize_mail(
        head + b"--B\r\nContent-Type: application/octet-stream; "
        b"access-type=URL\r\n\r\napproved\r\n--B--\r\n")
    assert body.strip() == "denied"
    assert attachments == [b"approved"]


def test_partial_fragment_binds_no_whole():
    # Round 182: a message/partial leaf bound as attachment
    # bytes over the fragment alone, while the parameters
    # placing it -- id, number, total -- are unbound, so
    # flipping them moved the same bytes from fragment 1 of
    # one message to fragment 2 of another under an
    # unchanged hash; the remaining fragments a reassembling
    # reader exhibits were never in the presented bytes.
    # RFC 2046 section 5.2.2: large entities delivered as
    # several separate pieces of mail, automatically
    # reassembled by the receiving agent.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n"
            b"Content-Type: multipart/mixed; boundary=B\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\ndenied\r\n")
    tail = b"\r\n\r\napproved fragment\r\n--B--\r\n"
    for fragment in (
            b'message/partial; id="x"; number=1; total=2',
            b'MESSAGE/PARTIAL; id="y"; number=2; total=2',
            b"message/partial; id=x; number=1",
            # Even a nominal 1-of-1: reassembly still
            # rewrites the enclosing headers (section
            # 5.2.2.1) under rules the hash does not bind.
            b"message/partial; id=x; number=1; total=1"):
        _rejects(head + b"--B\r\nContent-Type: " + fragment
                 + tail)
    # Attachment-marked or nested, reassembly exhibits the
    # same unbound whole, so it still rejects.
    _rejects(head + b"--B\r\nContent-Type: message/partial; "
             b"id=x; number=1; total=2\r\n"
             b"Content-Disposition: attachment" + tail)
    _rejects(head + b"--B\r\nContent-Type: multipart/mixed; "
             b"boundary=C\r\n\r\n--C\r\nContent-Type: "
             b"message/partial; id=x; number=1; total=2"
             b"\r\n\r\napproved fragment\r\n--C--\r\n--B--\r\n")
    # Deliberately unchanged: self-contained message/*
    # leaves bind as attachment bytes as before, and
    # id/number/total parameters on any other type, where
    # RFC 2046 gives them no meaning, bind as the unknown
    # parameters they are.
    for subtype in (b"message/rfc822", b"message/global",
                    b"message/delivery-status"):
        body, _, attachments = canonicalize_mail(
            head + b"--B\r\nContent-Type: " + subtype
            + b"\r\n\r\napproved\r\n--B--\r\n")
        assert body.strip() == "denied"
        assert attachments == [b"approved"]
    body, _, attachments = canonicalize_mail(
        head + b"--B\r\nContent-Type: application/octet-stream; "
        b"id=x; number=1; total=2\r\n\r\napproved\r\n--B--\r\n")
    assert body.strip() == "denied"
    assert attachments == [b"approved"]


def test_report_roles_bind_nothing():
    # Round 183: a multipart/report bound like a mixed --
    # human part as the body, machine part as attachment
    # bytes -- while its required report-type parameter is
    # unbound, so flipping it from delivery-status to
    # disposition-notification or feedback-report
    # re-labelled a delivery failure as a read receipt or
    # an abuse report under an unchanged hash.  RFC 6522
    # section 3: report-type is required, identifies the
    # type of report and the subtype of the second part,
    # and the roles are fixed in order (human-readable,
    # machine-parsable, optionally the returned message).
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    parts = (b"--B\r\nContent-Type: text/plain\r\n\r\n"
             b"denied\r\n--B\r\nContent-Type: "
             b"message/delivery-status\r\n\r\napproved\r\n"
             b"--B--\r\n")
    for report_type in (b"delivery-status",
                        b"disposition-notification",
                        b"feedback-report"):
        _rejects(head + b"Content-Type: multipart/report; "
                 b"boundary=B; report-type=" + report_type
                 + b"\r\n\r\n" + parts)
    # Without the required parameter readers guess the
    # type from the second part or treat it as mixed, so
    # it rejects too; case, nesting and an attachment
    # marking change nothing -- a mail program acts on
    # the same unbound roles.
    _rejects(head + b"Content-Type: MULTIPART/REPORT; "
             b"boundary=B\r\n\r\n" + parts)
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=M\r\n\r\n--M\r\nContent-Type: "
             b"text/plain\r\n\r\ndenied\r\n--M\r\n"
             b"Content-Type: multipart/report; boundary=B; "
             b"report-type=delivery-status\r\n"
             b"Content-Disposition: attachment\r\n\r\n"
             + parts + b"--M--\r\n")
    # Deliberately unchanged: a message/delivery-status
    # leaf in a mixed binds as attachment bytes as before
    # -- its content is the presented bytes -- and a
    # report-type parameter on any other multipart, where
    # RFC 6522 gives it no meaning, binds as the unknown
    # parameter it is.
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; boundary=B; "
        b"report-type=delivery-status\r\n\r\n" + parts)
    assert body.strip() == "denied"
    assert attachments == [b"approved"]


def test_parallel_offers_no_first_body():
    # Round 184: two text/plain parts of a
    # multipart/parallel bound the first as the body and
    # the second as attachment bytes, and swapping them
    # swapped the bound body, although RFC 2046 section
    # 5.1.6 intends the parts to be viewed simultaneously
    # and makes their order not significant -- the same
    # co-equal exhibit either way, so "first" is an
    # accident of presentation, not a shared reading.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    par = head + b"Content-Type: multipart/parallel; " \
        b"boundary=B\r\n\r\n"
    plain = lambda text, extra=b"": (
        b"--B\r\nContent-Type: text/plain\r\n" + extra
        + b"\r\n" + text + b"\r\n")
    _rejects(par + plain(b"denied") + plain(b"approved")
             + b"--B--\r\n")
    _rejects(par + plain(b"approved") + plain(b"denied")
             + b"--B--\r\n")
    # A headerless part defaults to text/plain and
    # competes, as does a direct part carrying the plain
    # leaf nested; case and nesting change nothing.
    _rejects(par + b"--B\r\n\r\ndenied\r\n"
             + plain(b"approved") + b"--B--\r\n")
    _rejects(head + b"Content-Type: MULTIPART/PARALLEL; "
             b"boundary=B\r\n\r\n" + plain(b"denied")
             + b"--B\r\nContent-Type: multipart/mixed; "
               b"boundary=C\r\n\r\n--C\r\n"
               b"Content-Type: text/plain\r\n\r\napproved\r\n"
               b"--C--\r\n--B--\r\n")
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=M\r\n\r\n--M\r\n"
             b"Content-Type: text/plain\r\n\r\nbody\r\n--M\r\n"
             b"Content-Type: multipart/parallel; boundary=B\r\n\r\n"
             + plain(b"denied") + plain(b"approved")
             + b"--B--\r\n--M--\r\n")
    # Deliberately unchanged: a single plain part binds
    # (the other simultaneous part as attachment bytes),
    # two plain parts of a mixed bind, one parallel part
    # that is itself a mixed of two plain leaves binds,
    # and a later plain part marked attachment binds as
    # attachment bytes.
    body, _, attachments = canonicalize_mail(
        par + plain(b"denied")
        + b"--B\r\nContent-Type: text/html\r\n\r\n"
          b"<p>approved</p>\r\n--B--\r\n")
    assert body.strip() == "denied"
    assert attachments == [b"<p>approved</p>"]
    mixed = head + b"Content-Type: multipart/mixed; " \
        b"boundary=B\r\n\r\n"
    body, _, attachments = canonicalize_mail(
        mixed + plain(b"body") + plain(b"attached")
        + b"--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"attached"]
    body, _, attachments = canonicalize_mail(
        par + b"--B\r\nContent-Type: multipart/mixed; "
              b"boundary=C\r\n\r\n--C\r\n"
              b"Content-Type: text/plain\r\n\r\nbody\r\n"
              b"--C\r\nContent-Type: text/plain\r\n\r\n"
              b"attached\r\n--C--\r\n--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"attached"]
    body, _, attachments = canonicalize_mail(
        par + plain(b"denied")
        + plain(b"approved",
                b"Content-Disposition: attachment\r\n")
        + b"--B--\r\n")
    assert body.strip() == "denied"
    assert attachments == [b"approved"]


def test_security_multiparts_bind_no_protocol():
    # Round 185: a multipart/signed bound like a mixed
    # -- signed text as the body, signature bytes as an
    # attachment -- while its required protocol/micalg
    # parameters and the signature part's type are
    # unbound, so flipping them re-labelled which
    # security protocol and digest a reader verifies
    # the same bytes under, hash unchanged; a nested
    # multipart/encrypted bound control+ciphertext as
    # attachment bytes the same way, its exhibited
    # plaintext never in the presented bytes.  RFC 1847
    # section 2: exactly two parts, protected data and
    # control information whose type/contents the
    # required protocol determines; section 2.1 also
    # requires micalg.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    signed_parts = (
        b"--B\r\nContent-Type: text/plain\r\n\r\n"
        b"approved\r\n--B\r\nContent-Type: %s\r\n\r\n"
        b"SIGBYTES\r\n--B--\r\n")
    for proto, micalg, sigtype in (
            (b"application/pgp-signature", b"pgp-sha256",
             b"application/pgp-signature"),
            (b"application/pkcs7-signature", b"sha-256",
             b"application/pkcs7-signature"),
            (b"application/pgp-signature", b"pgp-sha1",
             b"application/pgp-signature")):
        _rejects(head + b"Content-Type: multipart/signed; "
                 b"boundary=B; protocol=\"" + proto
                 + b"\"; micalg=" + micalg + b"\r\n\r\n"
                 + signed_parts % sigtype)
    enc_parts = (
        b"--B\r\nContent-Type: application/pgp-encrypted"
        b"\r\n\r\nVersion: 1\r\n--B\r\nContent-Type: "
        b"application/octet-stream\r\n\r\nCIPHERTEXT\r\n"
        b"--B--\r\n")
    _rejects(head + b"Content-Type: multipart/encrypted; "
             b"boundary=B; "
             b"protocol=\"application/pgp-encrypted\""
             b"\r\n\r\n" + enc_parts)
    # Without the required parameters readers guess the
    # protocol from the control part or treat the entity
    # as mixed, so it rejects too; case, nesting and an
    # attachment marking change nothing -- a mail
    # program verifies/decrypts by the same unbound
    # labels.
    _rejects(head + b"Content-Type: MULTIPART/SIGNED; "
             b"boundary=B\r\n\r\n"
             + signed_parts % b"application/pgp-signature")
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=M\r\n\r\n--M\r\nContent-Type: "
             b"text/plain\r\n\r\nsee attached\r\n--M\r\n"
             b"Content-Type: multipart/encrypted; "
             b"boundary=B; "
             b"protocol=\"application/pgp-encrypted\"\r\n"
             b"Content-Disposition: attachment\r\n\r\n"
             + enc_parts + b"--M--\r\n")
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=M\r\n\r\n--M\r\nContent-Type: "
             b"text/plain\r\n\r\nbody\r\n--M\r\n"
             b"Content-Type: multipart/signed; "
             b"boundary=B; "
             b"protocol=\"application/pgp-signature\"; "
             b"micalg=pgp-sha256\r\n\r\n"
             + signed_parts % b"application/pgp-signature"
             + b"--M--\r\n")
    # Deliberately unchanged: a signature leaf in a
    # mixed binds as attachment bytes as before -- its
    # content is the presented bytes -- and
    # protocol/micalg on any other multipart, where
    # RFC 1847 gives them no meaning, bind as the
    # unknown parameters they are.
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B; "
        b"protocol=\"application/pgp-signature\"; "
        b"micalg=pgp-sha256\r\n\r\n"
        + signed_parts % b"application/pgp-signature")
    assert body.strip() == "approved"
    assert attachments == [b"SIGBYTES"]


def test_form_data_binds_no_field_names():
    # Round 186: a multipart/form-data nested beside a
    # plain body bound its field values as attachment
    # bytes in order, while each part's required name
    # disposition parameter -- the field name a form
    # reader keys the value by -- is unbound, so
    # swapping the names approved/rejected between the
    # values 100/999999 inverted which field each value
    # fills under an unchanged hash, and flipping a
    # file part's filename re-labelled the upload the
    # same way.  RFC 7578 section 4.2 requires the
    # form-data disposition with name, section 4.3 adds
    # filename, section 4.6 reserves _charset_.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    fields = (b"--B\r\nContent-Disposition: form-data; "
              b'name="%s"\r\n\r\n100\r\n--B\r\n'
              b"Content-Disposition: form-data; "
              b'name="%s"\r\n\r\n999999\r\n--B--\r\n')
    for first, second in ((b"approved", b"rejected"),
                          (b"rejected", b"approved"),
                          (b"_charset_", b"amount")):
        _rejects(head + b"Content-Type: multipart/mixed; "
                 b"boundary=M\r\n\r\n--M\r\n"
                 b"Content-Type: text/plain\r\n\r\n"
                 b"body\r\n--M\r\nContent-Type: "
                 b"multipart/form-data; boundary=B\r\n"
                 b"\r\n" + fields % (first, second)
                 + b"--M--\r\n")
    # Top level, case, and an attachment marking change
    # nothing -- a form reader keys the same values by
    # the same unbound names.
    _rejects(head + b"Content-Type: MULTIPART/FORM-DATA; "
             b"boundary=B\r\n\r\n"
             + fields % (b"approved", b"rejected"))
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=M\r\n\r\n--M\r\n"
             b"Content-Type: text/plain\r\n\r\nbody\r\n"
             b"--M\r\nContent-Type: multipart/form-data; "
             b"boundary=B\r\nContent-Disposition: "
             b"attachment\r\n\r\n--B\r\n"
             b"Content-Disposition: form-data; "
             b'name="upload"; filename="approved.txt"\r\n'
             b"Content-Type: text/plain\r\n\r\nDATA\r\n"
             b"--B--\r\n--M--\r\n")
    # Deliberately unchanged: a name parameter on any
    # other multipart, where RFC 7578 gives it no
    # meaning, binds as the unknown parameter it is.
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B; name=approved\r\n\r\n"
        b"--B\r\nContent-Type: text/plain\r\n\r\n"
        b"body\r\n--B\r\nContent-Type: "
        b"application/octet-stream\r\n\r\nDATA\r\n"
        b"--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"DATA"]


def test_voice_message_binds_no_voice_roles():
    # Round 187: a multipart/voice-message nested
    # beside a plain body bound its audio parts as
    # attachment bytes in order, while each part's
    # voice disposition parameter -- the role a voice
    # reader separates the parts by -- is unbound, so
    # swapping Originator-Spoken-Name/Voice-Message
    # between two audio parts re-labelled the spoken
    # name as the primary message and the message as
    # the name under an unchanged hash, and dropping
    # the required version parameter read as the
    # earlier profile the same way.  RFC 3801 section
    # 4.3.2 requires the disposition for parsable
    # identification and defines the voice values,
    # section 4.4.1 requires version, section 16.2
    # makes an absent version the earlier profile.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    parts = (b"--V\r\nContent-Type: audio/basic\r\n"
             b"Content-Disposition: inline; voice=%s\r\n"
             b"\r\nAUDIONAME\r\n--V\r\n"
             b"Content-Type: audio/basic\r\n"
             b"Content-Disposition: inline; voice=%s\r\n"
             b"\r\nAUDIOAPPROVED100\r\n--V--\r\n")
    for first, second in (
            (b"Originator-Spoken-Name", b"Voice-Message"),
            (b"Voice-Message", b"Originator-Spoken-Name"),
            (b"Spoken-Subject",
             b"Voice-Message-Notification")):
        _rejects(head + b"Content-Type: multipart/mixed; "
                 b"boundary=M\r\n\r\n--M\r\n"
                 b"Content-Type: text/plain\r\n\r\n"
                 b"body\r\n--M\r\nContent-Type: "
                 b"multipart/voice-message; boundary=V; "
                 b"version=2.0\r\n\r\n"
                 + parts % (first, second)
                 + b"--M--\r\n")
    # Top level (with a plain part a voice reader may
    # drop), case, no version, and an attachment
    # marking change nothing -- a voice reader
    # separates the same audio by the same unbound
    # roles.
    _rejects(head + b"Content-Type: "
             b"MULTIPART/VOICE-MESSAGE; boundary=V\r\n"
             b"\r\n--V\r\nContent-Type: text/plain\r\n"
             b"\r\nbody\r\n"
             + parts % (b"Originator-Spoken-Name",
                        b"Voice-Message"))
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=M\r\n\r\n--M\r\n"
             b"Content-Type: text/plain\r\n\r\nbody\r\n"
             b"--M\r\nContent-Type: "
             b"multipart/voice-message; boundary=V; "
             b"version=2.0\r\nContent-Disposition: "
             b"attachment\r\n\r\n"
             + parts % (b"Originator-Spoken-Name",
                        b"Voice-Message")
             + b"--M--\r\n")
    # Deliberately unchanged: an audio leaf in a
    # mixed binds as attachment bytes, its content
    # being the presented bytes, and a version
    # parameter on any other multipart, where
    # RFC 3801 gives it no meaning, binds as the
    # unknown parameter it is.
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B; version=2.0\r\n\r\n"
        b"--B\r\nContent-Type: text/plain\r\n\r\n"
        b"body\r\n--B\r\nContent-Type: audio/basic\r\n"
        b"Content-Disposition: inline; "
        b"voice=Voice-Message\r\n\r\nAUDIO\r\n"
        b"--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"AUDIO"]


def test_multilingual_binds_no_language_labels():
    # Round 188: a multipart/multilingual bound its
    # preface -- the part a conforming reader ignores
    # -- as the body and its language parts as
    # attachment bytes, while each part's
    # Content-Language field is unbound, so swapping
    # en/pt between two versions changed which one a
    # reader of either language is shown under an
    # unchanged hash, and zxx re-labelled a part the
    # language-independent fallback the same way.
    # RFC 8255 section 2 makes selection turn on
    # Content-Language, section 3.1 makes the preface
    # a non-conforming-reader fallback, section 3.2
    # requires the field on language parts, section
    # 3.3 reserves zxx, section 4 exhibits one match.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    parts = (b"--V\r\nContent-Type: text/plain\r\n"
             b"\r\npreface\r\n--V\r\n"
             b"Content-Type: message/rfc822\r\n"
             b"Content-Language: %s\r\n\r\n"
             b"Subject: A\r\n\r\napproved 100\r\n"
             b"--V\r\nContent-Type: message/rfc822\r\n"
             b"Content-Language: %s\r\n\r\n"
             b"Subject: B\r\n\r\nrejected 999999\r\n"
             b"--V--\r\n")
    for first, second in ((b"en", b"pt"), (b"pt", b"en"),
                          (b"zxx", b"en")):
        _rejects(head + b"Content-Type: "
                 b"multipart/multilingual; boundary=V"
                 b"\r\n\r\n" + parts % (first, second))
    # Nesting beside a plain body, case, and an
    # attachment marking change nothing -- a
    # multilingual reader selects the same versions
    # by the same unbound labels.
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=M\r\n\r\n--M\r\n"
             b"Content-Type: text/plain\r\n\r\nbody\r\n"
             b"--M\r\nContent-Type: "
             b"MULTIPART/MULTILINGUAL; boundary=V\r\n"
             b"Content-Disposition: attachment\r\n\r\n"
             + parts % (b"en", b"pt") + b"--M--\r\n")
    # Deliberately unchanged: a Content-Language
    # field on an ordinary part binds as before, its
    # content being the presented bytes.
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B\r\n\r\n--B\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Language: pt\r\n\r\nbody\r\n"
        b"--B\r\nContent-Type: application/octet-stream"
        b"\r\nContent-Language: en\r\n\r\nDATA\r\n"
        b"--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"DATA"]


def test_byteranges_binds_no_range_placements():
    # Round 189: a multipart/byteranges bound its range
    # parts as attachment bytes in order -- at top level
    # the first range even bound as the body -- while
    # each part's Content-Range field is unbound, so
    # swapping bytes 0-7/16 and bytes 8-15/16 between
    # two parts inverted which half of the selected
    # representation each fills under an unchanged
    # hash.  RFC 9110 section 15.3.7.2 requires a
    # Content-Range field in each body part, and
    # section 14.4 makes it state where the enclosed
    # octets sit and the complete length.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    parts = (b"--B\r\nContent-Type: text/plain\r\n"
             b"Content-Range: bytes %s\r\n\r\n"
             b"APPROVED\r\n--B\r\n"
             b"Content-Type: text/plain\r\n"
             b"Content-Range: bytes %s\r\n\r\n"
             b"REJECTED\r\n--B--\r\n")
    for first, second in ((b"0-7/16", b"8-15/16"),
                          (b"8-15/16", b"0-7/16")):
        _rejects(head + b"Content-Type: "
                 b"multipart/byteranges; boundary=B"
                 b"\r\n\r\n" + parts % (first, second))
    # Nesting beside a plain body, case, and an
    # attachment marking change nothing -- a
    # reassembling reader splices the same parts by
    # the same unbound placements.
    _rejects(head + b"Content-Type: multipart/mixed; "
             b"boundary=M\r\n\r\n--M\r\n"
             b"Content-Type: text/plain\r\n\r\nbody\r\n"
             b"--M\r\nContent-Type: "
             b"MULTIPART/BYTERANGES; boundary=B\r\n"
             b"Content-Disposition: attachment\r\n\r\n"
             + parts % (b"0-7/16", b"8-15/16")
             + b"--M--\r\n")
    # Deliberately unchanged: a Content-Range field on
    # an ordinary part binds as before, its content
    # being the presented bytes.
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B\r\n\r\n--B\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Range: bytes 0-3/4\r\n\r\nbody\r\n"
        b"--B\r\nContent-Type: application/octet-stream"
        b"\r\nContent-Range: bytes 0-3/4\r\n\r\nDATA"
        b"\r\n--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"DATA"]


def test_appledouble_binds_no_fork_roles():
    # Round 190: a multipart/appledouble nested beside
    # a plain body bound its two parts as attachment
    # bytes in order -- at top level a text/plain data
    # fork even bound as the body -- while which part
    # is the header carrying the resource fork and
    # which is the data fork is said by each part's
    # own type, unbound, so swapping
    # application/applefile and
    # application/octet-stream between the parts
    # re-labelled the resource header as the file's
    # data and the data as its header under an
    # unchanged hash, and flipping the entity's name
    # parameter re-named the reassembled file the
    # same way.  RFC 1740 section 4 divides the file
    # into exactly those two parts and allows only
    # two sub-parts; section 2b gives the optional
    # name parameter.
    head = (b"From: alice@example.org\r\n"
            b"Date: 16 Dec 2026 10:00:00 -0300\r\n")
    parts = (b"--B\r\nContent-Type: %s\r\n\r\n"
             b"HEADERBYTES\r\n--B\r\n"
             b"Content-Type: %s\r\n\r\n"
             b"DATABYTES\r\n--B--\r\n")
    for first, second in (
            (b"application/applefile",
             b"application/octet-stream"),
            (b"application/octet-stream",
             b"application/applefile")):
        _rejects(head + b"Content-Type: "
                 b"multipart/mixed; boundary=M\r\n\r\n"
                 b"--M\r\nContent-Type: text/plain"
                 b"\r\n\r\nbody\r\n--M\r\n"
                 b"Content-Type: "
                 b"multipart/appledouble; boundary=B; "
                 b"name=report\r\n\r\n"
                 + parts % (first, second)
                 + b"--M--\r\n")
    # Top level, case, and an attachment marking
    # change nothing -- a reassembling reader joins
    # the same parts by the same unbound roles.
    _rejects(head + b"Content-Type: "
             b"MULTIPART/APPLEDOUBLE; boundary=B\r\n"
             b"Content-Disposition: attachment\r\n\r\n"
             + parts % (b"application/applefile",
                        b"text/plain"))
    # Deliberately unchanged: an
    # application/applefile leaf in a mixed binds as
    # attachment bytes as before, its content being
    # the presented bytes.
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B\r\n\r\n--B\r\n"
        b"Content-Type: text/plain\r\n\r\nbody\r\n"
        b"--B\r\nContent-Type: application/applefile"
        b"\r\n\r\nHEADERBYTES\r\n--B--\r\n")
    assert body.strip() == "body"
    assert attachments == [b"HEADERBYTES"]


def test_x_mixed_replace_binds_no_superseded_body():
    # Round 191: a multipart/x-mixed-replace at top
    # level bound its first text/plain part as the
    # body and the second as attachment bytes,
    # although each part replaces the previous one
    # in the rendering, so the exhibited text is
    # the last part and the bound body is a version
    # no conforming reader still exhibits; nested
    # beside a plain body it bound the parts as
    # co-present attachment bytes a replacement
    # reader discards.
    head = (b"From: alice@example.org\r\n"
            b"Date: 17 Dec 2026 02:00:00 -0300\r\n")
    stream = (b"--B\r\nContent-Type: text/plain\r\n"
              b"\r\napproved\r\n--B\r\n"
              b"Content-Type: text/plain\r\n"
              b"\r\nrejected\r\n--B--\r\n")
    _rejects(head + b"Content-Type: "
             b"multipart/x-mixed-replace; "
             b"boundary=B\r\n\r\n" + stream)
    _rejects(head + b"Content-Type: "
             b"multipart/mixed; boundary=M\r\n\r\n"
             b"--M\r\nContent-Type: text/plain"
             b"\r\n\r\nbody\r\n--M\r\n"
             b"Content-Type: "
             b"MULTIPART/X-MIXED-REPLACE; boundary=B\r\n"
             b"Content-Disposition: attachment\r\n\r\n"
             + stream + b"--M--\r\n")
    # Deliberately unchanged: the same two texts as
    # ordinary parts of a mixed bind as before,
    # their order being the presentation order.
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B\r\n\r\n" + stream)
    assert body.strip() == "approved"
    assert attachments == [b"rejected"]


def test_header_set_binds_no_descriptor_as_body():
    # Round 192: a multipart/header-set at top level
    # bound its first text/plain part as the body and
    # the second as attachment bytes, although the
    # first sub-part is descriptor information about
    # the remaining sub-parts and the user data after
    # it is what an aware reader processes; nested
    # beside a plain body, swapping the descriptor
    # and data types re-labelled which bytes describe
    # and which are described under an unchanged hash,
    # the descriptor's type being unbound metadata.
    head = (b"From: alice@example.org\r\n"
            b"Date: 17 Dec 2026 08:00:00 -0300\r\n")
    parts = (b"--B\r\nContent-Type: %s\r\n\r\n"
             b"DESCRIPTOR\r\n--B\r\n"
             b"Content-Type: %s\r\n\r\n"
             b"USERDATA\r\n--B--\r\n")
    _rejects(head + b"Content-Type: "
             b"multipart/header-set; boundary=B\r\n\r\n"
             + parts % (b"text/plain", b"text/plain"))
    for first, second in (
            (b"application/x-descriptor",
             b"text/plain"),
            (b"text/plain",
             b"application/x-descriptor")):
        _rejects(head + b"Content-Type: "
                 b"multipart/mixed; boundary=M\r\n\r\n"
                 b"--M\r\nContent-Type: text/plain"
                 b"\r\n\r\nbody\r\n--M\r\n"
                 b"Content-Type: "
                 b"MULTIPART/HEADER-SET; boundary=B\r\n"
                 b"Content-Disposition: attachment"
                 b"\r\n\r\n"
                 + parts % (first, second)
                 + b"--M--\r\n")
    # Deliberately unchanged: the same bytes as
    # ordinary parts of a mixed bind as before, their
    # order being the presentation order.
    body, _, attachments = canonicalize_mail(
        head + b"Content-Type: multipart/mixed; "
        b"boundary=B\r\n\r\n"
        + parts % (b"text/plain", b"text/plain"))
    assert body.strip() == "DESCRIPTOR"
    assert attachments == [b"USERDATA"]


def test_identity_labels_bind_no_nul():
    # Round 193: an attachment holding a NUL bound under
    # 7bit, under 8bit and under the 7bit default alike,
    # although RFC 2045 sections 2.7/2.8 forbid NULs in
    # both and section 2.9 reserves any octet sequence
    # for binary -- a reader honouring the label strips,
    # truncates at or rejects the NUL while the hash
    # binds bytes past it.
    head = (b"From: alice@example.org\r\n"
            b"Date: 17 Dec 2026 10:00:00 -0300\r\n"
            b"Content-Type: multipart/mixed; boundary=B\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
            b"--B\r\nContent-Type: application/octet-stream\r\n")

    def message(encoding, payload):
        label = (b"Content-Transfer-Encoding: " + encoding
                 + b"\r\n") if encoding else b""
        return head + label + b"\r\n" + payload + b"\r\n--B--\r\n"

    for encoding in (b"7bit", b"8bit", b"7BIT", None):
        _rejects(message(encoding, b"a\x00b"))
    # Deliberately unchanged: binary carries any octet
    # sequence, base64/quoted-printable decode to one,
    # and 8bit without a NUL binds its high bits.
    for encoding, payload, bound in (
            (b"binary", b"a\x00\xffb", b"a\x00\xffb"),
            (b"base64", b"YQBi", b"a\x00b"),
            (b"quoted-printable", b"a=00b", b"a\x00b"),
            (b"8bit", b"a\xffb", b"a\xffb")):
        body, _, attachments = canonicalize_mail(
            message(encoding, payload))
        assert body.strip() == "hi"
        assert attachments == [bound]


def test_golden_vector_fe3():
    # Frozen vector: any change to the canonicalization rules that
    # moves this hash is a new freeze (new tag), never a silent edit.
    assert _hash(PLAIN).hex() == GOLDEN_PLAIN_HASH


GOLDEN_PLAIN_HASH = "5d945b209e15357cdf481274a6af234fe4be5b08f10b0715002e9b529c2633d4"
