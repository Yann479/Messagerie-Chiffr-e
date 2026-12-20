""" Messages
- chiffrer puis déchiffrer redonne le message d'origine
- un message modifié (chiffré ou en-tête) est rejeté
- un message rejoué est rejeté
"""

import pytest
import os

from cipherchat.message import (
    encrypt_message,
    decrypt_message,
    ReplayGuard,
    ReplayError,
    InvalidMessageError
)


@pytest.fixture
def key():
    return os.urandom(32)


@pytest.fixture
def message(key):
    return encrypt_message(
        key=key,
        plaintext="Test pour bob",
        sender="alice",
        recipient="bob",
        message_number=0
    )


def test_encrypt_decrypt(key, message):

    plaintext = decrypt_message(
        key,
        message,
        expected_sender="alice",
        expected_recipient="bob"
    )

    assert plaintext == "Test pour bob"


def test_ciphertext_modification(key, message):
    """Une modification du contenu chiffré doit être détectée"""

    modified = message.copy()

    ciphertext = bytearray(
        __import__("base64").b64decode(
            modified["ciphertext"]
        )
    )

    ciphertext[0] ^= 1

    modified["ciphertext"] = (
        __import__("base64").b64encode(ciphertext).decode("ascii")
    )

    with pytest.raises(InvalidMessageError):
        decrypt_message(key, modified)


def test_header_modification(key, message):
    """Une modification de l'en-tête doit être détectée"""

    modified = message.copy()

    modified["recipient"] = "mallory"

    with pytest.raises(InvalidMessageError):
        decrypt_message(key, modified)


def test_replay_not_marked_after_invalid_message(key, message):
    """Un message invalide ne doit pas être enregistré comme reçu"""

    guard = ReplayGuard()

    modified = message.copy()
    modified["recipient"] = "mallory"

    with pytest.raises(InvalidMessageError):
        decrypt_message(
            key,
            modified,
            replay_guard=guard
        )

    # Le numéro n'a pas été enregistré.
    guard.check("alice", "mallory", 0)


def test_wrong_key(key, message):
    """Une mauvaise clef doit provoquer un échec"""

    wrong_key = os.urandom(32)

    with pytest.raises(InvalidMessageError):
        decrypt_message(wrong_key, message)


def test_wrong_sender(key, message):
    """Un expéditeur inattendu doit être refusé"""

    with pytest.raises(InvalidMessageError):
        decrypt_message(
            key,
            message,
            expected_sender="mallory"
        )


def test_wrong_recipient(key, message):
    """Un destinataire inattendu doit être refusé"""

    with pytest.raises(InvalidMessageError):
        decrypt_message(
            key,
            message,
            expected_recipient="mallory"
        )


def test_invalid_key_size(message):
    """Une clef de mauvaise taille doit être refusée"""

    with pytest.raises(ValueError):
        decrypt_message(b"invalid", message)


def test_message_replay(key):
    """Un message déjà reçu doit être refusé"""

    guard = ReplayGuard()

    message = encrypt_message(
        key,
        "Message secret",
        "alice",
        "bob",
        0
    )

    # Première réception : acceptée.
    plaintext = decrypt_message(
        key,
        message,
        replay_guard=guard
    )

    assert plaintext == "Message secret"

    # Deuxième réception : rejetée.
    with pytest.raises(ReplayError):
        decrypt_message(
            key,
            message,
            replay_guard=guard
        )