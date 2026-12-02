"""Wspólne fixture do testów. Baza to SQLite w pamięci, pliki idą do katalogu tymczasowego,
więc testy nie łączą się z Supabase, GCS ani SMTP."""

import os
import tempfile

import pytest

# zmienne trzeba ustawić przed importem app.py, bo konfiguracja czyta je przy imporcie
_tmp = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["SECRET_KEY"] = "klucz-tylko-do-testow"
os.environ["AUDIT_LOG_FILE"] = os.path.join(_tmp, "audit.log")
os.environ["UPLOAD_DIR"] = os.path.join(_tmp, "uploads")
for name in ("GCS_BUCKET", "SMTP_HOST", "ADMIN_USERNAME", "APP_BASE_URL"):
    os.environ.pop(name, None)

import app as forum  # noqa: E402

PASSWORD = "TestoweHaslo123"  # gitleaks:allow (hasło tylko do testów)


@pytest.fixture
def client():
    forum.app.config["TESTING"] = True
    # CSRF wyłączone w zwykłych testach; osobny test sprawdza, że działa
    forum.app.config["CSRF_ENABLED"] = False
    with forum.app.app_context():
        forum.db.drop_all()  # każdy test zaczyna od pustej bazy
        forum.db.create_all()
        yield forum.app.test_client()
        forum.db.session.remove()


@pytest.fixture
def make_user():
    """Tworzy konto od razu z potwierdzonym mailem, bez rejestracji."""

    def _make(username, is_admin=False):
        user = forum.User(
            username=username,
            email=f"{username}@example.com",
            email_verified=True,
            is_admin=is_admin,
            password_hash=forum.hash_password(PASSWORD),
        )
        forum.db.session.add(user)
        forum.db.session.commit()
        return user

    return _make


def login(client, username, password=PASSWORD):
    return client.post("/login", data={"username": username, "password": password})
