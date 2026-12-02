"""Sprawdzanie typu wgrywanych plików po magic bytes."""

import io

from conftest import login

import app as forum

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
EXE = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 32  # plik wykonywalny Windows


def test_detect_type_by_content():
    assert forum.detect_type(PNG) == "png"
    assert forum.detect_type(b"\xff\xd8\xff\xe0rest") == "jpg"
    assert forum.detect_type(b"GIF89a....") == "gif"
    assert forum.detect_type(b"RIFF\x00\x00\x00\x00WEBPVP8 ") == "webp"
    assert forum.detect_type(b"%PDF-1.7") == "pdf"
    assert forum.detect_type("zwykły tekst".encode()) == "txt"
    assert forum.detect_type(EXE) is None


def post_file(client, data, filename):
    return client.post(
        "/post",
        data={"content": "post z plikiem", "file": (io.BytesIO(data), filename)},
        content_type="multipart/form-data",
    )


def test_upload_png_accepted(client, make_user):
    make_user("ala")
    login(client, "ala")
    post_file(client, PNG, "obrazek.png")
    att = forum.Attachment.query.one()
    assert att.mime_type == "image/png"
    assert att.stored_name.endswith(".png")
    assert att.stored_name != "obrazek.png"  # losowa nazwa w magazynie


def test_upload_fake_extension_rejected(client, make_user):
    make_user("ala")
    login(client, "ala")
    # exe z rozszerzeniem .png ma zostać odrzucony
    post_file(client, EXE, "obrazek.png")
    assert forum.Attachment.query.count() == 0
    assert forum.Post.query.count() == 0


def test_upload_too_large_rejected(client, make_user):
    make_user("ala")
    login(client, "ala")
    post_file(client, PNG + b"\x00" * forum.MAX_UPLOAD_BYTES, "duzy.png")
    assert forum.Attachment.query.count() == 0


def test_svg_is_not_served_as_image(client, make_user):
    make_user("ala")
    login(client, "ala")
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    post_file(client, svg, "atak.svg")
    att = forum.Attachment.query.one()
    # SVG zapisuje się jako zwykły tekst i idzie tylko do pobrania
    assert att.mime_type == "text/plain"
    response = client.get(f"/files/{att.id}")
    assert response.headers["Content-Disposition"].startswith("attachment")
    assert "sandbox" in response.headers["Content-Security-Policy"]
