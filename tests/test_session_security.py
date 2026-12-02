"""Zarządzanie sesją, CSRF, walidacja danych wejściowych i nagłówki bezpieczeństwa (L7)."""

import re
import time

from conftest import PASSWORD, login

import app as forum


def _sid(client):
    with client.session_transaction() as sess:
        return sess.get("sid")


def test_guest_gets_session_id(client):
    client.get("/login")
    assert _sid(client) is not None


def test_login_rotates_session_id(client, make_user):
    make_user("ala")
    client.get("/login")
    before = _sid(client)
    login(client, "ala")
    after = _sid(client)
    assert before and after and before != after  # ochrona przed session fixation


def test_logout_rotates_session_id(client, make_user):
    make_user("ala")
    login(client, "ala")
    before = _sid(client)
    client.get("/logout")
    assert _sid(client) != before
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def _age_session(client, field, seconds):
    with client.session_transaction() as sess:
        sess[field] = int(time.time()) - seconds


def test_session_expires_after_idle_timeout(client, make_user):
    make_user("ala")
    login(client, "ala")
    before = _sid(client)
    _age_session(client, "seen", int(forum.SESSION_IDLE_TIMEOUT.total_seconds()) + 1)
    response = client.get("/forum")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")
    with client.session_transaction() as sess:
        assert "user_id" not in sess
        assert sess["sid"] != before  # po wygaśnięciu nowy identyfikator


def test_session_expires_after_max_age(client, make_user):
    make_user("ala")
    login(client, "ala")
    _age_session(client, "created", int(forum.SESSION_MAX_AGE.total_seconds()) + 1)
    response = client.get("/forum")
    assert response.headers["Location"].endswith("/login")


def test_active_session_stays_valid(client, make_user):
    make_user("ala")
    login(client, "ala")
    _age_session(client, "seen", 60)  # minuta bezczynności to nie problem
    assert client.get("/forum").status_code == 200


def test_csrf_blocks_post_without_token(client, make_user):
    make_user("ala")
    forum.app.config["CSRF_ENABLED"] = True
    try:
        response = client.post("/login", data={"username": "ala", "password": PASSWORD})
        assert response.status_code == 400
        page = client.get("/login").get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        response = client.post(
            "/login", data={"username": "ala", "password": PASSWORD, "csrf_token": token}
        )
        assert response.status_code == 302  # z poprawnym tokenem logowanie przechodzi
    finally:
        forum.app.config["CSRF_ENABLED"] = False


def test_security_headers(client):
    headers = client.get("/login").headers
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert "camera=()" in headers["Permissions-Policy"]
    assert headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert headers["Cache-Control"] == "no-store"


def test_clean_text():
    assert forum.clean_text("  ok  ", 10) == "ok"
    assert forum.clean_text("a\r\nb", 10) == "a\nb"
    assert forum.clean_text("x" * 11, 10) is None  # za długie
    assert forum.clean_text("zly\x00znak", 20) is None  # bajt zerowy
    assert forum.clean_text("esc\x1b[31m", 20) is None  # sekwencja sterująca terminala


def test_post_with_control_chars_rejected(client, make_user):
    make_user("ala")
    login(client, "ala")
    client.post("/post", data={"content": "atak\x00"})
    assert forum.Post.query.count() == 0


def test_long_search_query_ignored(client, make_user):
    make_user("ala")
    login(client, "ala")
    response = client.get("/users?q=" + "a" * 100)
    assert response.status_code == 200
    assert "najwyżej" in response.get_data(as_text=True)


def test_invalid_login_format_does_not_crash(client):
    response = login(client, "' OR 1=1 --", "x")
    assert "Błędny login lub hasło." in response.get_data(as_text=True)
