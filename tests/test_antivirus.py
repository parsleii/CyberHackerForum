"""Skanowanie wgrywanych plików antywirusem ClamAV (protokół INSTREAM demona clamd).
Zamiast prawdziwego ClamAV testy uruchamiają mały udawany serwer clamd na localhost."""

import io
import socket
import struct
import threading

import pytest
from conftest import login

import app as forum

TXT = "zwykły plik tekstowy".encode()


def _recv_exact(conn, size):
    data = b""
    while len(data) < size:
        part = conn.recv(size - len(data))
        if not part:
            raise ConnectionError("klient zamknął połączenie")
        data += part
    return data


def fake_clamd(reply):
    """Udawany clamd: odbiera plik przez INSTREAM i odsyła podaną odpowiedź."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    received = {}

    def serve():
        conn, _ = server.accept()
        with conn:
            command = b""
            while not command.endswith(b"\0"):
                command += conn.recv(1)
            data = b""
            while True:
                (size,) = struct.unpack("!I", _recv_exact(conn, 4))
                if size == 0:
                    break
                data += _recv_exact(conn, size)
            received["command"], received["data"] = command, data
            conn.sendall(reply)
        server.close()

    threading.Thread(target=serve, daemon=True).start()
    return server.getsockname()[1], received


def use_scanner(monkeypatch, port):
    monkeypatch.setattr(forum, "CLAMAV_HOST", "127.0.0.1")
    monkeypatch.setattr(forum, "CLAMAV_PORT", port)


def test_scan_skipped_without_clamav(monkeypatch):
    monkeypatch.setattr(forum, "CLAMAV_HOST", None)
    assert forum.scan_for_malware(TXT) is None


def test_scan_clean_file(monkeypatch):
    port, received = fake_clamd(b"stream: OK\0")
    use_scanner(monkeypatch, port)
    data = TXT * 10000  # większy plik, wysyłany w kilku kawałkach
    assert forum.scan_for_malware(data) is None
    assert received["command"] == b"zINSTREAM\0"
    assert received["data"] == data  # clamd dostał cały plik bez zmian


def test_scan_detects_malware(monkeypatch):
    port, _ = fake_clamd(b"stream: Eicar-Test-Signature FOUND\0")
    use_scanner(monkeypatch, port)
    assert forum.scan_for_malware(TXT) == "Eicar-Test-Signature"


def test_scanner_down_raises(monkeypatch):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # na tym porcie nikt nie słucha
    use_scanner(monkeypatch, port)
    with pytest.raises(forum.ScannerUnavailable):
        forum.scan_for_malware(TXT)


def _upload(client):
    return client.post(
        "/post",
        data={"content": "post z plikiem", "file": (io.BytesIO(TXT), "plik.txt")},
        content_type="multipart/form-data",
    )


def test_upload_with_malware_rejected(client, make_user, monkeypatch):
    monkeypatch.setattr(forum, "scan_for_malware", lambda data: "Eicar-Test-Signature")
    make_user("ala")
    login(client, "ala")
    _upload(client)
    assert forum.Post.query.count() == 0
    assert forum.Attachment.query.count() == 0


def test_upload_rejected_when_scanner_unavailable(client, make_user, monkeypatch):
    def broken(data):
        raise forum.ScannerUnavailable("ConnectionRefusedError")

    monkeypatch.setattr(forum, "scan_for_malware", broken)
    make_user("ala")
    login(client, "ala")
    _upload(client)
    assert forum.Attachment.query.count() == 0  # fail closed


def test_clean_upload_accepted(client, make_user, monkeypatch):
    monkeypatch.setattr(forum, "scan_for_malware", lambda data: None)
    make_user("ala")
    login(client, "ala")
    _upload(client)
    assert forum.Attachment.query.count() == 1
