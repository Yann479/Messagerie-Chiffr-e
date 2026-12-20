"""Tests de la démo web : session normale, homme du milieu, détection."""

import pytest

from web.app import app, state


@pytest.fixture
def client():
    state.clear()
    return app.test_client()


def send(client, sender, text):
    client.post("/send", data={"sender": sender, "text": text})


def test_normal_session(client):
    client.post("/session")
    send(client, "alice", "bonjour Bob")
    send(client, "bob", "bonjour Alice")
    first, second = state["messages"]
    assert first["received"] == "bonjour Bob"
    assert second["received"] == "bonjour Alice"
    assert "mallory" not in first
    assert first["chain"] != second["chain"]


def test_directory_sees_only_header_and_ciphertext(client):
    client.post("/session")
    send(client, "alice", "message secret")
    page = client.get("/").get_data(as_text=True)
    directory = page.split("<h2>Annuaire")[1].split("<h2>Bob")[0]
    assert "alice vers bob, n° 0" in directory
    assert "message secret" not in directory


def test_man_in_the_middle_without_verification(client):
    client.post("/session", data={"malicious": "on", "no_verify": "on"})
    send(client, "alice", "secret")
    send(client, "bob", "réponse")
    first, second = state["messages"]
    # Mallory lit tout, et ni Alice ni Bob ne s'en aperçoivent
    assert first["mallory"] == first["received"] == "secret"
    assert second["mallory"] == second["received"] == "réponse"


def test_substitution_detected_with_verification(client):
    client.post("/session", data={"malicious": "on"})
    assert "Session refusée" in client.get("/").get_data(as_text=True)
    send(client, "alice", "secret")
    assert state["messages"] == []
