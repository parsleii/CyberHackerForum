"""Uprawnienia: dostęp tylko dla zalogowanych, akcje moderatora tylko dla admina, bany."""

from conftest import login

import app as forum


def make_post(user):
    post = forum.Post(content="test", user_id=user.id)
    forum.db.session.add(post)
    forum.db.session.commit()
    return post.id


def test_anonymous_redirected_to_login(client):
    for path in ("/forum", "/users", "/account"):
        response = client.get(path)
        assert response.status_code == 302
        assert "/login" in response.headers["Location"]


def test_user_cannot_delete_post(client, make_user):
    author = make_user("ala")
    post_id = make_post(author)
    make_user("bob")
    login(client, "bob")
    assert client.post(f"/post/{post_id}/delete").status_code == 403
    assert forum.db.session.get(forum.Post, post_id) is not None


def test_admin_can_delete_post(client, make_user):
    author = make_user("ala")
    post_id = make_post(author)
    make_user("admin", is_admin=True)
    login(client, "admin")
    assert client.post(f"/post/{post_id}/delete").status_code == 302
    assert forum.db.session.get(forum.Post, post_id) is None


def test_user_cannot_ban(client, make_user):
    target = make_user("ala")
    make_user("bob")
    login(client, "bob")
    response = client.post(f"/admin/user/{target.id}/ban", data={"duration": "perm"})
    assert response.status_code == 403
    assert not forum.db.session.get(forum.User, target.id).is_banned()


def test_admin_cannot_be_banned(client, make_user):
    other_admin = make_user("admin2", is_admin=True)
    make_user("admin", is_admin=True)
    login(client, "admin")
    response = client.post(f"/admin/user/{other_admin.id}/ban", data={"duration": "perm"})
    assert response.status_code == 400


def test_ban_logs_out_active_session(client, make_user):
    user = make_user("ala")
    login(client, "ala")
    assert client.get("/forum").status_code == 200

    user.banned_permanent = True
    forum.db.session.commit()

    # zbanowany jest wylogowany przy następnym żądaniu
    response = client.get("/forum")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_admins_hidden_from_regular_users(client, make_user):
    make_user("szefowa", is_admin=True)
    make_user("ala")
    login(client, "ala")
    page = client.get("/users").get_data(as_text=True)
    assert "ala" in page
    assert "szefowa" not in page
