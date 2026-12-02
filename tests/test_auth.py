"""Logowanie, blokada konta po nieudanych próbach i polityka haseł."""

from conftest import PASSWORD, login

import app as forum


def test_password_policy():
    assert forum.password_problems("krotkie1") != []  # za krótkie
    assert forum.password_problems("bezcyfrbezcyfr") != []  # brak cyfry
    assert forum.password_problems("1234567890") != []  # brak litery
    assert forum.password_problems("janek12345xyz", username="janek") != []  # zawiera login
    assert forum.password_problems("x" * 200 + "1") != []  # za długie
    assert forum.password_problems("DobreHaslo123", username="janek") == []


def test_password_is_hashed_with_scrypt(client, make_user):
    user = make_user("ala")
    assert user.password_hash.startswith("scrypt:")
    assert PASSWORD not in user.password_hash


def test_login_ok(client, make_user):
    make_user("ala")
    response = login(client, "ala")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/forum")
    with client.session_transaction() as sess:
        assert "user_id" in sess


def test_login_wrong_password_and_unknown_user_same_message(client, make_user):
    make_user("ala")
    bad_password = login(client, "ala", "ZleHaslo999")
    unknown_user = login(client, "nieistnieje", "ZleHaslo999")
    # ten sam komunikat w obu przypadkach, więc nie widać, czy login istnieje
    assert "Błędny login lub hasło." in bad_password.get_data(as_text=True)
    assert "Błędny login lub hasło." in unknown_user.get_data(as_text=True)
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_account_locked_after_5_failed_logins(client, make_user):
    make_user("ala")
    for _ in range(forum.MAX_FAILED_LOGINS):
        login(client, "ala", "ZleHaslo999")

    user = forum.User.query.filter_by(username="ala").first()
    assert user.is_locked()

    # nawet poprawne hasło nie wpuszcza, dopóki trwa blokada
    response = login(client, "ala")
    assert "Zbyt wiele nieudanych prób" in response.get_data(as_text=True)
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_4_failed_logins_do_not_lock(client, make_user):
    make_user("ala")
    for _ in range(forum.MAX_FAILED_LOGINS - 1):
        login(client, "ala", "ZleHaslo999")
    response = login(client, "ala")
    assert response.status_code == 302  # udane logowanie
    user = forum.User.query.filter_by(username="ala").first()
    assert user.failed_logins == 0  # licznik wyzerowany po udanym logowaniu


def test_new_session_id_after_login(client, make_user):
    make_user("ala")
    with client.session_transaction() as sess:
        sess["podrzucone"] = "przez-atakujacego"  # session fixation
    login(client, "ala")
    with client.session_transaction() as sess:
        assert "podrzucone" not in sess
