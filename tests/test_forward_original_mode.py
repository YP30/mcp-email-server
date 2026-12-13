"""Original-mode forward: the source body is carried as received, attachments are lifted.

Every fixture is a synthetic raw message written with CRLF line endings, so the
assertions compare the exact encoded payload bytes a leaf carried in the source
with the bytes the same leaf carries on each outgoing wire.
"""

from __future__ import annotations

import asyncio
import copy
import re
from email.message import Message
from email.parser import BytesParser
from email.policy import SMTP as SMTP_POLICY
from email.policy import SMTPUTF8 as SMTPUTF8_POLICY
from email.policy import compat32, default
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from mcp_email_server.config import EmailServer
from mcp_email_server.emails.classic import (
    EmailClient,
    OriginalForwardRefusedError,
    _classify_smtp_data_transport,
    _serialize_message_for_imap_append,
)

CRLF = b"\r\n"
# Envelope and trace headers a received message carries; none may reach the forward.
TRACE_HEADERS = (
    b"Return-Path: <bounce@example.test>",
    b"Received: from mx.example.test (mx.example.test [192.0.2.1]) by mail.example.test; "
    b"Fri, 8 May 2026 19:17:09 +0200",
    b"DKIM-Signature: v=1; a=rsa-sha256; d=example.test; s=sel; b=c2lnbmF0dXJl",
    b"Authentication-Results: mail.example.test; dkim=pass header.d=example.test",
    b"X-Spam-Status: No, score=-1.0",
    b"X-Spam-Score: -1.0",
    b"Message-ID: <source@example.test>",
)
LEAKED_HEADER_NAMES = (
    b"Return-Path:",
    b"Received:",
    b"DKIM-Signature:",
    b"Authentication-Results:",
    b"X-Spam-Status:",
    b"X-Spam-Score:",
    b"<source@example.test>",
    b"inbox@example.test",
)
PDF_B64 = b"JVBERi0xLjQKJcfsj6IKMSAwIG9iago8PD4+CmVuZG9iagp0cmFpbGVyCjw8Pj4KJSVFT0YK"
PNG_B64 = b"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
GIF_B64 = b"R0lGODlhAQABAAAAACw="


def _message(content_type: bytes, body: bytes, *, extra_headers: tuple[bytes, ...] = ()) -> bytes:
    headers = (
        *TRACE_HEADERS,
        b"From: Sender <sender@example.test>",
        b"To: Intake <inbox@example.test>",
        b"Subject: Report 2026-7",
        b"Date: Fri, 8 May 2026 19:17:09 +0200",
        b"MIME-Version: 1.0",
        b"Content-Type: " + content_type,
        *extra_headers,
    )
    return CRLF.join(headers) + CRLF + CRLF + body


def _multipart(boundary: bytes, *parts: bytes) -> bytes:
    """Join pre-built entity blocks (headers, blank line, payload) under one boundary."""
    out = b""
    for part in parts:
        out += b"--" + boundary + CRLF + part + CRLF
    return out + b"--" + boundary + b"--" + CRLF


def _entity(*headers: bytes, payload: bytes) -> bytes:
    return CRLF.join(headers) + CRLF + CRLF + payload


PLAIN = _entity(
    b"Content-Type: text/plain; charset=us-ascii",
    b"Content-Transfer-Encoding: 7bit",
    payload=b"Report 2026-7 is attached.\r\nFigures are in the table.",
)
HTML_CP1252_QP = _entity(
    b"Content-Type: text/html; charset=windows-1252",
    b"Content-Transfer-Encoding: quoted-printable",
    payload=b'<html><body><p>Caf=E9 cr=E8me =80 12</p><img src=3D"cid:logo@example.test">=\r\n'
    b'<img src=3D"CID:Image001.PNG@01DC0000.00000000"></body></html>',
)
LOGO_REFERENCED = _entity(
    b"Content-Type: image/png",
    b"Content-Transfer-Encoding: base64",
    b"Content-ID: <logo@example.test>",
    payload=PNG_B64,
)
# Outlook-style: named, inline, and referenced by cid; the shared classifier calls
# it an attachment (it has a filename), but it renders inside the HTML.
NAMED_REFERENCED = _entity(
    b'Content-Type: image/png; name="image001.png"',
    b"Content-Transfer-Encoding: base64",
    b"Content-ID: <image001.png@01DC0000.00000000>",
    b'Content-Disposition: inline; filename="image001.png"',
    payload=PNG_B64,
)
UNREFERENCED_INLINE = _entity(
    b"Content-Type: image/gif",
    b"Content-Transfer-Encoding: base64",
    b"Content-ID: <tracker@example.test>",
    b"Content-Disposition: inline",
    payload=GIF_B64,
)
# Named but never referenced: the shared classifier reports it as an attachment.
NAMED_UNREFERENCED = _entity(
    b'Content-Type: image/jpeg; name="photo.jpg"',
    b"Content-Transfer-Encoding: base64",
    b"Content-ID: <photo@example.test>",
    b'Content-Disposition: inline; filename="photo.jpg"',
    payload=GIF_B64,
)
PDF = _entity(
    b'Content-Type: application/pdf; name="report-2026-7.pdf"',
    b"Content-Transfer-Encoding: base64",
    b'Content-Disposition: attachment; filename="report-2026-7.pdf"',
    payload=PDF_B64,
)
XLSX = _entity(
    b'Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet; name="lines.xlsx"',
    b"Content-Transfer-Encoding: base64",
    b'Content-Disposition: attachment; filename="lines.xlsx"',
    payload=b"UEsDBBQAAAAIAA==",
)


def _related(*parts: bytes) -> bytes:
    return _entity(
        b'Content-Type: multipart/related; boundary="REL"; type="text/html"', payload=_multipart(b"REL", *parts)
    )


def _alternative(*parts: bytes) -> bytes:
    return _entity(b'Content-Type: multipart/alternative; boundary="ALT"', payload=_multipart(b"ALT", *parts))


def _rich_source() -> bytes:
    """mixed[alternative[plain, related[html, logo, image001, tracker, photo]], pdf, xlsx]."""
    related = _related(HTML_CP1252_QP, LOGO_REFERENCED, NAMED_REFERENCED, UNREFERENCED_INLINE, NAMED_UNREFERENCED)
    return _message(
        b'multipart/mixed; boundary="MIX"',
        _multipart(b"MIX", _alternative(PLAIN, related), PDF, XLSX),
    )


@pytest.fixture
def client() -> EmailClient:
    server = EmailServer(user_name="user", password="secret", host="mail.example.test", port=465, use_ssl=True)
    return EmailClient(server, sender="Forwarder <forwarder@example.test>")


def _carry(client: EmailClient, raw: bytes) -> tuple[list[Message], list[Message]]:
    return client._original_forward_content(BytesParser(policy=default).parsebytes(raw))


def _compose(client: EmailClient, raw: bytes) -> Message:
    body, attachments = _carry(client, raw)
    return client.compose_original_forward(["dest@example.test"], "Fwd: Report 2026-7", [*body, *attachments])


def _wires(message: Message) -> dict[str, bytes]:
    """Every serialization an original-mode forward reaches: SMTP, SMTPUTF8, Sent-copy APPEND."""
    return {
        "smtp": message.as_bytes(policy=SMTP_POLICY),
        "smtputf8": message.as_bytes(policy=SMTPUTF8_POLICY),
        "imap_append": _serialize_message_for_imap_append(message),
    }


def _reparse(wire: bytes) -> Message:
    return BytesParser(policy=compat32).parsebytes(wire)


def _encoded_payload(part: Message) -> bytes:
    """The leaf's payload exactly as it was encoded on the wire it was parsed from.

    ``get_payload()`` re-decodes raw 8-bit text through its charset, so read the
    stored value: compat32 parsing keeps undecodable octets as surrogate escapes.
    """
    payload = part._payload
    assert isinstance(payload, str)
    return payload.encode("ascii", "surrogateescape")


def _leaves(message: Message) -> list[Message]:
    return [part for part in message.walk() if not part.is_multipart()]


def _leaf(message: Message, content_type: str, *, filename: str | None = None) -> Message:
    matches = [
        part
        for part in _leaves(message)
        if part.get_content_type() == content_type and (filename is None or part.get_filename() == filename)
    ]
    assert len(matches) == 1, [part.get_content_type() for part in _leaves(message)]
    return matches[0]


def _top_level_types(message: Message) -> list[str]:
    return [part.get_content_type() for part in message.get_payload()]


def _assert_identical_leaf(source: bytes, wire: bytes, content_type: str, *, filename: str | None = None) -> None:
    original = _leaf(_reparse(source), content_type, filename=filename)
    carried = _leaf(_reparse(wire), content_type, filename=filename)
    assert _encoded_payload(carried) == _encoded_payload(original)
    for header in ("Content-Type", "Content-Transfer-Encoding", "Content-Disposition", "Content-ID"):
        # Carried content headers are written as received, folding included.
        assert carried.get(header) == original.get(header), header


def _assert_no_source_headers(wire: bytes) -> None:
    for leaked in LEAKED_HEADER_NAMES:
        assert leaked not in wire, leaked


class TestCarriedBodyShapes:
    def test_plain_text_only_source(self, client):
        raw = _message(b"text/plain; charset=us-ascii", b"See the attached report.\r\nThanks", extra_headers=())
        message = _compose(client, raw)

        assert message.get_content_type() == "multipart/mixed"
        assert _top_level_types(message) == ["text/plain"]
        for wire in _wires(message).values():
            _assert_identical_leaf(raw, wire, "text/plain")
            _assert_no_source_headers(wire)

    def test_html_only_source(self, client):
        raw = _message(
            b"text/html; charset=windows-1252",
            b"<p>Caf=E9 report</p>",
            extra_headers=(b"Content-Transfer-Encoding: quoted-printable",),
        )
        message = _compose(client, raw)

        assert _top_level_types(message) == ["text/html"]
        for wire in _wires(message).values():
            _assert_identical_leaf(raw, wire, "text/html")
            _assert_no_source_headers(wire)

    def test_alternative_root_keeps_its_structure(self, client):
        raw = _message(
            b'multipart/alternative; boundary="ALT"',
            _multipart(b"ALT", PLAIN, HTML_CP1252_QP),
        )
        message = _compose(client, raw)

        assert _top_level_types(message) == ["multipart/alternative"]
        alternative = message.get_payload(0)
        assert [part.get_content_type() for part in alternative.get_payload()] == ["text/plain", "text/html"]
        for wire in _wires(message).values():
            _assert_identical_leaf(raw, wire, "text/plain")
            _assert_identical_leaf(raw, wire, "text/html")
            _assert_no_source_headers(wire)

    def test_related_keeps_referenced_cid_images_and_omits_unreferenced_inline_ones(self, client):
        raw = _rich_source()
        message = _compose(client, raw)

        alternative = message.get_payload(0)
        related = alternative.get_payload(1)
        assert related.get_content_type() == "multipart/related"
        # Referenced images stay inside their related container, including the
        # named Outlook image the shared classifier would otherwise call an attachment.
        assert [part.get_content_type() for part in related.get_payload()] == ["text/html", "image/png", "image/png"]
        assert [part.get("Content-ID") for part in related.get_payload()[1:]] == [
            "<logo@example.test>",
            "<image001.png@01DC0000.00000000>",
        ]
        wire = _wires(message)["smtp"]
        assert b"tracker@example.test" not in wire
        _assert_identical_leaf(raw, wire, "image/png", filename="image001.png")
        # A named inline image no HTML references is an attachment under the shared
        # classification, so it is lifted rather than silently dropped.
        assert _top_level_types(message) == [
            "multipart/alternative",
            "image/jpeg",
            "application/pdf",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ]
        assert message.get_payload(1).get_filename() == "photo.jpg"

    def test_attachment_only_source_with_empty_text(self, client):
        empty_text = _entity(b"Content-Type: text/plain; charset=utf-8", payload=b"")
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", empty_text, PDF))
        message = _compose(client, raw)

        assert _top_level_types(message) == ["text/plain", "application/pdf"]
        for wire in _wires(message).values():
            _assert_identical_leaf(raw, wire, "application/pdf")

    def test_mixed_root_children_become_siblings_of_the_attachments(self, client):
        raw = _rich_source()
        message = _compose(client, raw)

        top_level = message.get_payload()
        assert top_level[0].get_content_type() == "multipart/alternative"
        assert [part.get_filename() for part in top_level[1:]] == ["photo.jpg", "report-2026-7.pdf", "lines.xlsx"]
        assert all(part.get_content_maintype() != "multipart" for part in top_level[1:])
        for wire in _wires(message).values():
            _assert_identical_leaf(raw, wire, "application/pdf")
            _assert_identical_leaf(
                raw, wire, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename="lines.xlsx"
            )
            _assert_no_source_headers(wire)

    def test_only_new_headers_are_on_the_forward(self, client):
        message = _compose(client, _rich_source())

        assert {name.lower() for name in message} == {
            "content-type",
            "mime-version",
            "subject",
            "from",
            "to",
            "date",
            "message-id",
            "user-agent",
            "x-mailer",
        }
        assert message["Subject"] == "Fwd: Report 2026-7"
        assert message["From"] == "Forwarder <forwarder@example.test>"
        assert message["To"] == "dest@example.test"
        assert message["Message-Id"] != "<source@example.test>"
        assert message.get_payload(0).keys() == ["Content-Type"]


class TestFaithfulPayloadBytes:
    def test_windows_1252_quoted_printable_and_8bit_bodies_are_byte_identical(self, client):
        eight_bit = _entity(
            b"Content-Type: text/plain; charset=windows-1252",
            b"Content-Transfer-Encoding: 8bit",
            payload=b"Caf\xe9 cr\xe8me \x80 12\r\nline two",
        )
        raw = _message(b'multipart/alternative; boundary="ALT"', _multipart(b"ALT", eight_bit, HTML_CP1252_QP))
        message = _compose(client, raw)

        for wire in _wires(message).values():
            _assert_identical_leaf(raw, wire, "text/plain")
            _assert_identical_leaf(raw, wire, "text/html")
            assert b"Caf\xe9 cr\xe8me \x80 12\r\nline two" in wire
        # The source left its alternative container unlabeled; the carried copy
        # declares 8bit so the message is well formed and rides BODY=8BITMIME.
        assert message.get_payload(0)["Content-Transfer-Encoding"] == "8bit"
        assert message["Content-Transfer-Encoding"] == "8bit"
        smtp = message.as_bytes(policy=SMTP_POLICY)
        assert _classify_smtp_data_transport(message, smtp) == "8bit"

    def test_seven_bit_source_stays_seven_bit(self, client):
        message = _compose(client, _message(b'multipart/alternative; boundary="ALT"', _multipart(b"ALT", PLAIN)))

        assert message["Content-Transfer-Encoding"] is None
        assert _classify_smtp_data_transport(message, message.as_bytes(policy=SMTP_POLICY)) == "7bit"

    def test_from_line_in_a_7bit_body_is_not_mangled(self, client):
        raw = _message(
            b"text/plain; charset=us-ascii",
            b"Forwarded report\r\nFrom the desk of the editor\r\nFrom: not a header",
            extra_headers=(b"Content-Transfer-Encoding: 7bit",),
        )
        message = _compose(client, raw)

        for name, wire in _wires(message).items():
            assert b">From " not in wire, name
            assert b"\r\nFrom the desk of the editor\r\nFrom: not a header" in wire, name
            _assert_identical_leaf(raw, wire, "text/plain")

    def test_every_wire_uses_crlf_only(self, client):
        message = _compose(client, _rich_source())

        for name, wire in _wires(message).items():
            assert re.search(rb"(?<!\r)\n|\r(?!\n)", wire) is None, name


# RFC 2046 allows boundaries of up to 70 characters.
LONG_BOUNDARY = b"_000_" + b"x" * 64 + b"_"


class TestCarriedHeadersStayAsReceived:
    @pytest.mark.parametrize("container", [b"alternative", b"related", b"mixed"])
    def test_a_70_character_boundary_is_not_reencoded(self, client, container):
        assert len(LONG_BOUNDARY) == 70
        content_type = b"Content-Type: multipart/" + container + b'; boundary="' + LONG_BOUNDARY + b'"'
        html = _entity(b"Content-Type: text/html; charset=us-ascii", payload=b"<p>See the attached report.</p>")
        nested = _entity(content_type, payload=_multipart(LONG_BOUNDARY, PLAIN, html))
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", nested, PDF))
        message = _compose(client, raw)

        for name, wire in _wires(message).items():
            # Never RFC 2231 continuations: many MIME parsers cannot read them on a boundary.
            assert b"boundary*" not in wire, name
            assert content_type + CRLF in wire, name
            _assert_identical_leaf(raw, wire, "text/plain")
            _assert_identical_leaf(raw, wire, "text/html")

    def test_a_long_referenced_content_id_and_location_stay_verbatim(self, client):
        content_id = b"part1." + b"A" * 64 + b"@example.test"
        location = b"Content-Location: https://example.test/images/" + b"a" * 64 + b".png"
        html = _entity(
            b"Content-Type: text/html; charset=us-ascii", payload=b'<p><img src="cid:' + content_id + b'"></p>'
        )
        image = _entity(
            b"Content-Type: image/png",
            b"Content-Transfer-Encoding: base64",
            b"Content-ID: <" + content_id + b">",
            location,
            payload=PNG_B64,
        )
        raw = _message(b'multipart/related; boundary="REL"', _multipart(b"REL", html, image))
        message = _compose(client, raw)

        for name, wire in _wires(message).items():
            # An encoded-word in a msg-id would break the cid: reference (RFC 2047 section 5).
            assert b"Content-ID: <" + content_id + b">" + CRLF in wire, name
            assert location + CRLF in wire, name
            assert b"=?" not in wire, name
            _assert_identical_leaf(raw, wire, "image/png")

    @pytest.mark.parametrize(
        ("content_id", "kept"),
        [
            (b"<logo@example.test> (inline logo)", True),
            (b"(logo) <logo@example.test>", True),
            (b"logo@example.test", True),
            (b"<LOGO@Example.test>", True),
            (b"<other@example.test> (logo@example.test)", False),
            # Malformed Content-IDs name no msg-id, so nothing references them.
            (b"<logo@example.test", False),
            (b"(unclosed <logo@example.test>", False),
            (b"<logo@example.test> trailing", False),
            (b")logo@example.test", False),
            (b"   ", False),
        ],
    )
    def test_cid_matching_ignores_comments_and_whitespace(self, client, content_id, kept):
        html = _entity(b"Content-Type: text/html; charset=us-ascii", payload=b'<img src="cid:logo@example.test">')
        image = _entity(
            b"Content-Type: image/png",
            b"Content-Transfer-Encoding: base64",
            b"Content-ID: " + content_id,
            payload=PNG_B64,
        )
        raw = _message(b'multipart/related; boundary="REL"', _multipart(b"REL", html, image))
        message = _compose(client, raw)

        carried = [part.get_content_type() for part in message.walk()]
        assert carried == ["multipart/mixed", "multipart/related", "text/html", *(["image/png"] if kept else [])]

    def test_verbatim_headers_survive_a_deep_copy(self, client):
        # The stdlib generator deep-copies a message it has to munge; carried
        # header values must keep serializing verbatim afterwards.
        content_type = b'Content-Type: multipart/alternative; boundary="' + LONG_BOUNDARY + b'"'
        nested = _entity(content_type, payload=_multipart(LONG_BOUNDARY, PLAIN))
        message = _compose(client, _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", nested, PDF)))

        expected = [message.as_bytes(policy=policy) for policy in (SMTP_POLICY, SMTPUTF8_POLICY)]
        copied = copy.deepcopy(message)  # after the first serialization fixed the outer boundary

        assert [copied.as_bytes(policy=policy) for policy in (SMTP_POLICY, SMTPUTF8_POLICY)] == expected
        assert content_type + CRLF in expected[0]

    def test_raw_8bit_header_text_is_reencoded_as_in_quoted_mode(self, client):
        # Documented limitation: raw 8-bit header octets (here the RFC 6532 header
        # block of an attached message/global) become unknown-8bit encoded-words.
        inner = _entity(
            b"From: J\xc3\xbcrgen <author@example.test>",
            b"Subject: Caf\xc3\xa9",
            b"Content-Type: text/plain; charset=us-ascii",
            payload=b"hello",
        )
        capsule = _entity(b"Content-Type: message/global", payload=inner)
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", PLAIN, capsule))
        message = _compose(client, raw)

        for name, wire in _wires(message).items():
            assert b"From: =?unknown-8bit?q?J=C3=BCrgen?= <author@example.test>" + CRLF in wire, name
            assert b"Subject: =?unknown-8bit?q?Caf=C3=A9?=" + CRLF in wire, name
        assert _classify_smtp_data_transport(message, message.as_bytes(policy=SMTP_POLICY)) == "7bit"

    def test_bare_line_breaks_in_a_carried_leaf_are_written_as_crlf(self, client):
        # SMTP DATA and IMAP APPEND are CRLF-only; every other payload byte is kept.
        leaf = _entity(
            b"Content-Type: text/plain; charset=utf-8",
            b"Content-Transfer-Encoding: 8bit",
            payload=b"one\rtwo\nthree caf\xc3\xa9",
        )
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", leaf, PDF))
        message = _compose(client, raw)

        for name, wire in _wires(message).items():
            assert b"\r\n\r\none\r\ntwo\r\nthree caf\xc3\xa9\r\n" in wire, name
        assert _classify_smtp_data_transport(message, message.as_bytes(policy=SMTP_POLICY)) == "8bit"

    def test_delivery_report_blocks_are_omitted(self, client):
        explanation = _entity(b"Content-Type: text/plain; charset=us-ascii", payload=b"Delivery to a recipient failed.")
        status = _entity(
            b"Content-Type: message/delivery-status",
            payload=b"Reporting-MTA: dns; mx.example.test\r\n\r\n"
            b"Final-Recipient: rfc822; gone@example.test\r\nAction: failed\r\nStatus: 5.1.1",
        )
        returned_headers = _entity(b"Content-Type: text/rfc822-headers", payload=b"Subject: lost")
        raw = _message(
            b'multipart/report; report-type=delivery-status; boundary="REP"',
            _multipart(b"REP", explanation, status, returned_headers),
        )
        message = _compose(client, raw)

        assert [part.get_content_type() for part in message.walk()] == [
            "multipart/mixed",
            "multipart/report",
            "text/plain",
        ]
        for name, wire in _wires(message).items():
            assert b"Content-Type: message/delivery-status" not in wire, name
            assert b"Status: 5.1.1" not in wire, name
            assert b"text/rfc822-headers" not in wire, name


class TestLiftedAttachments:
    @pytest.mark.parametrize(
        ("disposition", "expected"),
        [
            (b'attachment; filename="=?utf-8?B?QmVyaWNodCDDqXTDqS5wZGY=?="', "Bericht été.pdf"),
            (b"attachment; filename*=utf-8''Bericht%20M%C3%A4rz.pdf", "Bericht März.pdf"),
            (
                b"attachment;\r\n filename*0*=utf-8''%E5%A0%B1%E5%91%8A%E6%9B%B8;\r\n filename*1=\"-2026.pdf\"",
                "報告書-2026.pdf",
            ),
        ],
    )
    def test_encoded_filenames_survive(self, client, disposition, expected):
        attachment = _entity(
            b"Content-Type: application/pdf",
            b"Content-Transfer-Encoding: base64",
            b"Content-Disposition: " + disposition,
            payload=PDF_B64,
        )
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", PLAIN, attachment))
        message = _compose(client, raw)

        for wire in _wires(message).values():
            assert b"Content-Disposition: " + disposition + CRLF in wire
            delivered = BytesParser(policy=default).parsebytes(wire)
            [lifted] = list(delivered.iter_attachments())
            assert lifted.get_filename() == expected
            assert lifted.get_content_type() == "application/pdf"
            assert _encoded_payload(_reparse(wire).get_payload(1)) == PDF_B64

    def test_root_attachment_is_lifted_without_its_envelope(self, client):
        raw = _message(
            b'application/pdf; name="scan.pdf"',
            PDF_B64,
            extra_headers=(
                b"Content-Transfer-Encoding: base64",
                b'Content-Disposition: attachment; filename="scan.pdf"',
            ),
        )
        message = _compose(client, raw)

        assert _top_level_types(message) == ["application/pdf"]
        for wire in _wires(message).values():
            _assert_identical_leaf(raw, wire, "application/pdf")
            _assert_no_source_headers(wire)

    def test_attached_email_keeps_its_text_and_lifts_its_attachment(self, client):
        inner = _message(b'multipart/mixed; boundary="INNER"', _multipart(b"INNER", PLAIN, PDF)).replace(
            b"Subject: Report 2026-7", b"Subject: Original attached mail"
        )
        capsule = _entity(
            b"Content-Type: message/rfc822",
            b'Content-Disposition: attachment; filename="attached.eml"',
            payload=inner,
        )
        outer_text = _entity(b"Content-Type: text/plain; charset=us-ascii", payload=b"See the attached mail.")
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", outer_text, capsule))
        message = _compose(client, raw)

        assert _top_level_types(message) == ["text/plain", "message/rfc822", "application/pdf"]
        carried_capsule = message.get_payload(1)
        [attached] = carried_capsule.get_payload()
        # The attached message keeps its own header block and its own text body.
        assert attached["Subject"] == "Original attached mail"
        assert attached["From"] == "Sender <sender@example.test>"
        assert [part.get_content_type() for part in attached.get_payload()] == ["text/plain"]
        for wire in _wires(message).values():
            _assert_identical_leaf(raw, wire, "application/pdf")
            reparsed = _reparse(wire)
            assert _encoded_payload(reparsed.get_payload(1).get_payload(0).get_payload(0)) == _encoded_payload(
                _reparse(PLAIN)
            )

    def test_attached_email_whose_root_is_the_attachment_is_lifted_without_its_headers(self, client):
        inner = _message(
            b'application/pdf; name="scan.pdf"',
            PDF_B64,
            extra_headers=(
                b"Content-Transfer-Encoding: base64",
                b'Content-Disposition: attachment; filename="scan.pdf"',
            ),
        )
        capsule = _entity(b"Content-Type: message/rfc822", payload=inner)
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", PLAIN, capsule))
        message = _compose(client, raw)

        assert _top_level_types(message) == ["text/plain", "application/pdf"]
        assert message.get_payload(1).keys() == ["Content-Type", "Content-Transfer-Encoding", "Content-Disposition"]
        for wire in _wires(message).values():
            _assert_identical_leaf(raw, wire, "application/pdf")
            _assert_no_source_headers(wire)
            assert b"sender@example.test" not in wire

    def test_attached_email_with_only_an_attachment_disappears_from_the_body(self, client):
        inner = _message(b'multipart/mixed; boundary="INNER"', _multipart(b"INNER", PDF))
        capsule = _entity(b"Content-Type: message/rfc822", payload=inner)
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", PLAIN, capsule))

        assert _top_level_types(_compose(client, raw)) == ["text/plain", "application/pdf"]


class TestSignedAndUnreadableSources:
    def test_signed_source_keeps_the_signed_content_and_drops_the_signature(self, client):
        signature = _entity(
            b'Content-Type: application/pkcs7-signature; name="smime.p7s"',
            b"Content-Transfer-Encoding: base64",
            b'Content-Disposition: attachment; filename="smime.p7s"',
            payload=b"c2lnbmF0dXJl",
        )
        signed_content = _entity(
            b'Content-Type: multipart/mixed; boundary="MIX"', payload=_multipart(b"MIX", PLAIN, PDF)
        )
        raw = _message(
            b'multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="SIG"',
            _multipart(b"SIG", signed_content, signature),
        )
        message = _compose(client, raw)

        # The signed mixed content is flattened like a mixed root; the signature is gone.
        assert _top_level_types(message) == ["text/plain", "application/pdf"]
        wire = _wires(message)["smtp"]
        assert b"smime.p7s" not in wire
        assert b"multipart/signed" not in wire
        _assert_identical_leaf(raw, wire, "text/plain")

    @pytest.mark.parametrize(
        "raw",
        [
            _message(
                b'multipart/encrypted; protocol="application/pgp-encrypted"; boundary="ENC"',
                _multipart(
                    b"ENC",
                    _entity(b"Content-Type: application/pgp-encrypted", payload=b"Version: 1"),
                    _entity(b"Content-Type: application/octet-stream", payload=b"-----BEGIN PGP MESSAGE-----"),
                ),
            ),
            _message(
                b'application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"',
                b"MIAGCSqGSIb3DQEHA6CAMIACAQA=",
                extra_headers=(b"Content-Transfer-Encoding: base64",),
            ),
            _message(
                b'multipart/mixed; boundary="MIX"',
                _multipart(
                    b"MIX",
                    PLAIN,
                    _entity(
                        b"Content-Type: message/rfc822",
                        payload=_message(
                            b'multipart/encrypted; protocol="application/pgp-encrypted"; boundary="ENC"',
                            _multipart(b"ENC", _entity(b"Content-Type: application/pgp-encrypted", payload=b"V")),
                        ),
                    ),
                ),
            ),
            _message(
                b'multipart/mixed; boundary="MIX"',
                _multipart(
                    b"MIX",
                    PLAIN,
                    _entity(
                        b"Content-Type: message/rfc822",
                        payload=_message(
                            b'application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"',
                            b"MIAGCSqGSIb3DQEHA6CAMIACAQA=",
                            extra_headers=(b"Content-Transfer-Encoding: base64",),
                        ),
                    ),
                ),
            ),
        ],
        ids=["pgp-mime", "smime-enveloped", "encrypted-attached-email", "smime-attached-email"],
    )
    def test_encrypted_sources_are_refused(self, client, raw):
        with pytest.raises(OriginalForwardRefusedError, match="encrypted source message cannot be carried"):
            _carry(client, raw)

    def test_multipart_without_a_boundary_is_refused(self, client):
        raw = _message(b"multipart/mixed", b"no boundary parameter, no parts")

        with pytest.raises(OriginalForwardRefusedError, match="MIME structure cannot be carried"):
            _carry(client, raw)

    @pytest.mark.parametrize("shape", ["signed-without-children", "capsule-without-a-message"])
    def test_malformed_parsed_trees_are_refused(self, client, shape):
        # The parser never builds these shapes from wire bytes; a programmatic
        # tree must still be refused instead of being carried partially.
        root = BytesParser(policy=default).parsebytes(
            _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", PLAIN, PDF))
        )
        slot = root.get_payload(1)
        if shape == "signed-without-children":
            slot.replace_header("Content-Type", 'multipart/signed; boundary="SIG"')
            slot.set_payload([])
        else:
            slot.replace_header("Content-Type", "message/rfc822")
            slot.set_payload("not a parsed message")

        with pytest.raises(OriginalForwardRefusedError, match="MIME structure cannot be carried"):
            client._original_forward_content(root)

    def test_multipart_with_a_non_entity_child_is_refused(self, client):
        container = BytesParser(policy=default).parsebytes(_alternative(PLAIN))
        container.set_payload(["stray text"])

        with pytest.raises(OriginalForwardRefusedError, match="MIME structure cannot be carried"):
            client._carry_original_part(container, set(), [])

    def test_signed_attached_email_keeps_its_header_block_as_received(self, client):
        # Duplicate Subject headers, the unpadded day, and MIME-Version must all
        # survive unwrapping the attached message's multipart/signed root.
        inner_headers = (
            b"From: Author <author@example.test>",
            b"Subject: first",
            b"Subject: second",
            b"Date: Fri, 8 May 2026 19:17:09 +0200",
            b"MIME-Version: 1.0",
        )
        signed_content = _entity(
            b'Content-Type: multipart/mixed; boundary="INNER"', payload=_multipart(b"INNER", PLAIN, PDF)
        )
        signature = _entity(b'Content-Type: application/pgp-signature; name="signature.asc"', payload=b"c2ln")
        inner = _entity(
            *inner_headers,
            b'Content-Type: multipart/signed; protocol="application/pgp-signature"; micalg=pgp-sha256; boundary="SIG"',
            payload=_multipart(b"SIG", signed_content, signature),
        )
        outer_text = _entity(b"Content-Type: text/plain; charset=us-ascii", payload=b"See the attached mail.")
        capsule = _entity(b"Content-Type: message/rfc822", payload=inner)
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", outer_text, capsule))
        message = _compose(client, raw)

        assert _top_level_types(message) == ["text/plain", "message/rfc822", "application/pdf"]
        expected_block = CRLF.join((*inner_headers, b'Content-Type: multipart/mixed; boundary="INNER"')) + CRLF + CRLF
        for name, wire in _wires(message).items():
            assert b"Content-Type: message/rfc822" + CRLF + CRLF + expected_block in wire, name
            assert b"signature.asc" not in wire, name
            _assert_identical_leaf(raw, wire, "application/pdf")

    @pytest.mark.parametrize(
        "raw",
        [
            _message(b"text/plain; charset=us-ascii", b"  \r\n"),
            _message(b'multipart/related; boundary="REL"', _multipart(b"REL", UNREFERENCED_INLINE)),
            _message(
                b'multipart/alternative; boundary="ALT"',
                _multipart(
                    b"ALT",
                    _entity(b"Content-Type: text/plain", payload=b""),
                    _entity(b"Content-Type: text/calendar; method=REQUEST", payload=b"BEGIN:VCALENDAR"),
                ),
            ),
        ],
        ids=["blank-text", "unreferenced-inline-only", "blank-text-and-unnamed-calendar"],
    )
    def test_source_without_body_text_or_attachments_is_refused(self, client, raw):
        with pytest.raises(OriginalForwardRefusedError, match="no body text or attachments to forward"):
            _carry(client, raw)

    def test_compose_refuses_an_empty_carry(self, client):
        with pytest.raises(ValueError, match="at least one carried part"):
            client.compose_original_forward(["dest@example.test"], "Fwd: x", [])


class TestFetchOriginalForwardSource:
    """The original-mode read shares the single-session, allowlisted, fail-closed path."""

    @staticmethod
    def _mock_imap():
        mock_imap = AsyncMock()
        mock_imap._client_task = asyncio.Future()
        mock_imap._client_task.set_result(None)
        mock_imap.wait_hello_from_server = AsyncMock()
        mock_imap.login = AsyncMock(return_value=MagicMock(result="OK", lines=[]))
        mock_imap.select = AsyncMock(return_value=("OK", [b"1"]))
        mock_imap.logout = AsyncMock()
        return mock_imap

    @staticmethod
    def _fetch(raw_email: bytes):
        async def _fake_fetch(_imap, _email_id):
            return [b"1 FETCH (BODY[] {%d}" % len(raw_email), bytearray(raw_email), b")"]

        return _fake_fetch

    async def _run(self, client, raw_email: bytes, **kwargs):
        mock_imap = self._mock_imap()
        with (
            patch.object(client, "_fetch_email_with_formats", side_effect=self._fetch(raw_email)),
            patch.object(client, "imap_class", return_value=mock_imap),
        ):
            result = await client.fetch_original_forward_source("1", **kwargs)
        mock_imap.logout.assert_awaited_once()
        return result

    @pytest.mark.asyncio
    async def test_returns_subject_sender_body_roots_and_attachments(self, client):
        result = await self._run(client, _rich_source())

        assert set(result) == {"subject", "from", "body_parts", "parts"}
        assert result["subject"] == "Report 2026-7"
        assert result["from"] == "Sender <sender@example.test>"
        assert [part.get_content_type() for part in result["body_parts"]] == ["multipart/alternative"]
        assert [part.get_filename() for part in result["parts"]] == ["photo.jpg", "report-2026-7.pdf", "lines.xlsx"]

    @pytest.mark.asyncio
    async def test_blocked_sender_is_refused_before_the_body_is_fetched(self, client):
        mock_imap = self._mock_imap()
        with (
            patch.object(client, "_batch_fetch_senders", AsyncMock(return_value={"1": "other@blocked.test"})),
            patch.object(client, "_fetch_email_with_formats", AsyncMock()) as mock_fetch,
            patch.object(client, "imap_class", return_value=mock_imap),
        ):
            with pytest.raises(ValueError, match=r"^Failed to fetch email with UID 1$"):
                await client.fetch_original_forward_source("1", allowed_senders=["*@allowed.test"])

        mock_fetch.assert_not_called()

    @pytest.mark.asyncio
    async def test_oversized_source_is_refused_not_truncated(self, client):
        with patch("mcp_email_server.emails.classic.MAX_RAW_EMAIL_BYTES", 64):
            with pytest.raises(ValueError, match="Email exceeds the raw message size limit"):
                await self._run(client, _rich_source())

    @pytest.mark.asyncio
    async def test_refusal_keeps_its_fixed_message(self, client):
        with pytest.raises(OriginalForwardRefusedError, match="no body text or attachments to forward"):
            await self._run(client, _message(b"text/plain", b""))

    @pytest.mark.asyncio
    async def test_unexpected_builder_failure_is_a_fixed_shape_parse_error(self, client):
        with (
            patch.object(client, "_original_forward_content", side_effect=LookupError("payload fragment")),
            pytest.raises(ValueError, match=r"^Could not parse email 1 for forwarding$"),
        ):
            await self._run(client, _rich_source())


class TestOriginalForwardDelivery:
    @staticmethod
    def _smtp(*, extensions: tuple[str, ...] = ()):
        smtp = AsyncMock()
        smtp.__aenter__.return_value = smtp
        smtp.__aexit__.return_value = False
        smtp.login.return_value = None
        smtp.supports_extension = MagicMock(side_effect=lambda name: name.lower() in extensions)
        return smtp

    @staticmethod
    def _eight_bit_source() -> bytes:
        eight_bit = _entity(
            b"Content-Type: text/plain; charset=windows-1252",
            b"Content-Transfer-Encoding: 8bit",
            payload=b"Caf\xe9",
        )
        return _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", eight_bit, PDF))

    @pytest.mark.asyncio
    async def test_delivers_the_carried_parts_through_the_shared_transaction(self, client):
        raw = _rich_source()
        body, attachments = _carry(client, raw)
        smtp = self._smtp(extensions=("8bitmime",))
        with patch("mcp_email_server.emails.classic.aiosmtplib.SMTP", return_value=smtp):
            outcome = await client.send_original_forward_with_outcome(
                ["dest@example.test"],
                "Fwd: Report 2026-7",
                [*body, *attachments],
                ["copy@example.test"],
                ["hidden@example.test"],
                sender_override=("Forwarder", "forwarder@example.test"),
            )

        assert [item.status for item in outcome.outcomes] == ["succeeded"] * 3
        assert outcome.message_id == str(outcome.sent_message["Message-Id"])
        assert smtp.mail.await_args.args[0] == "forwarder@example.test"
        data = smtp.data.await_args.args[0]
        assert b"Bcc:" not in data
        _assert_identical_leaf(raw, data, "text/html")
        _assert_identical_leaf(raw, data, "application/pdf")
        _assert_no_source_headers(data)

    @pytest.mark.asyncio
    async def test_raw_8bit_body_requires_8bitmime(self, client):
        body, attachments = _carry(client, self._eight_bit_source())
        smtp = self._smtp()
        with patch("mcp_email_server.emails.classic.aiosmtplib.SMTP", return_value=smtp):
            outcome = await client.send_original_forward_with_outcome(
                ["dest@example.test"], "Fwd: x", [*body, *attachments]
            )

        assert [(item.status, item.detail) for item in outcome.outcomes] == [("failed", "smtp-8bitmime-required")]
        smtp.mail.assert_not_called()

    @pytest.mark.asyncio
    async def test_raw_8bit_body_rides_8bitmime_unchanged(self, client):
        body, attachments = _carry(client, self._eight_bit_source())
        smtp = self._smtp(extensions=("8bitmime",))
        with patch("mcp_email_server.emails.classic.aiosmtplib.SMTP", return_value=smtp):
            outcome = await client.send_original_forward_with_outcome(
                ["dest@example.test"], "Fwd: x", [*body, *attachments]
            )

        assert [item.status for item in outcome.outcomes] == ["succeeded"]
        assert "BODY=8BITMIME" in smtp.mail.await_args.kwargs["options"]
        assert b"\r\n\r\nCaf\xe9\r\n" in smtp.data.await_args.args[0]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("leaf", "detail"),
        [
            (
                _entity(b"Content-Type: text/plain; charset=utf-8", payload=b"caf\xc3\xa9 without a CTE label"),
                "smtp-mime-transport-invalid",
            ),
            (
                _entity(b"Content-Type: text/html; charset=us-ascii", payload=b"<p>" + b"x" * 1000 + b"</p>"),
                "smtp-binarymime-unsupported",
            ),
        ],
        ids=["unlabeled-8bit-body", "body-line-over-998-octets"],
    )
    async def test_a_body_quoted_mode_would_reencode_fails_with_the_shared_diagnostics(self, client, leaf, detail):
        # Quoted mode re-composes such a body; original mode never rewrites it, so
        # the shared SMTP transport classifier refuses it before MAIL FROM.
        raw = _message(b'multipart/mixed; boundary="MIX"', _multipart(b"MIX", leaf, PDF))
        body, attachments = _carry(client, raw)
        smtp = self._smtp(extensions=("8bitmime",))
        with patch("mcp_email_server.emails.classic.aiosmtplib.SMTP", return_value=smtp):
            outcome = await client.send_original_forward_with_outcome(
                ["dest@example.test"], "Fwd: x", [*body, *attachments]
            )

        assert [(item.status, item.detail) for item in outcome.outcomes] == [("failed", detail)]
        assert outcome.sent_message is None
        smtp.mail.assert_not_called()
