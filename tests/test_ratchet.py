"""

- chaque message utilise une clef différente
- la clef de chaîne courante ne permet pas de déchiffrer les messages précédents
"""

import os
import pytest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherchat.ratchet import (
    derive_initial_chain_key,
    next_chain_step,
    SymmetricRatchet,
    RatchetError
)


def test_initial_chain_key():
    """La clef initiale doit être correctement dérivée"""

    root_key = os.urandom(32)

    chain_key = derive_initial_chain_key(root_key)

    assert isinstance(chain_key, bytes)
    assert len(chain_key) == 32


def test_initial_chain_key_deterministic():
    """La même racine et le même contexte produisent la même clef"""

    root_key = os.urandom(32)

    key1 = derive_initial_chain_key(root_key, "alice->bob")
    key2 = derive_initial_chain_key(root_key, "alice->bob")

    assert key1 == key2


def test_initial_chain_key_different_directions():
    """Deux directions doivent avoir des clefs distinctes"""

    root_key = os.urandom(32)

    alice_to_bob = derive_initial_chain_key(
        root_key,
        "alice->bob"
    )

    bob_to_alice = derive_initial_chain_key(
        root_key,
        "bob->alice"
    )

    assert alice_to_bob != bob_to_alice


def test_chain_step():
    """Une étape produit deux clefs de 32 octets"""

    chain_key = os.urandom(32)

    message_key, next_chain_key = next_chain_step(chain_key)

    assert len(message_key) == 32
    assert len(next_chain_key) == 32

    assert message_key != next_chain_key


def test_chain_advancement():
    """La clef de chaîne doit changer après chaque message"""

    initial_key = os.urandom(32)

    ratchet = SymmetricRatchet(initial_key)

    old_chain_key = ratchet.get_current_chain_key()

    number, message_key = ratchet.next_message_key()

    new_chain_key = ratchet.get_current_chain_key()

    assert number == 0
    assert len(message_key) == 32
    assert old_chain_key != new_chain_key


def test_message_keys_are_different():
    """Chaque message doit utiliser une clef différente"""

    ratchet = SymmetricRatchet(os.urandom(32))

    _, key1 = ratchet.next_message_key()
    _, key2 = ratchet.next_message_key()
    _, key3 = ratchet.next_message_key()

    assert key1 != key2
    assert key2 != key3
    assert key1 != key3


def test_message_numbers():
    """Les numéros de messages doivent être incrémentés"""

    ratchet = SymmetricRatchet(os.urandom(32))

    number1, _ = ratchet.next_message_key()
    number2, _ = ratchet.next_message_key()
    number3, _ = ratchet.next_message_key()

    assert number1 == 0
    assert number2 == 1
    assert number3 == 2


def test_forward_secrecy():
    """
    La clef de chaîne actuelle ne permet pas de retrouver une ancienne clef de message par l'opération du cliquet
    Les clefs sont ici conserver pour les phrases de tests
    """

    initial_key = os.urandom(32)

    ratchet = SymmetricRatchet(initial_key)

    # Production de plusieurs clefs
    _, key1 = ratchet.next_message_key()
    _, key2 = ratchet.next_message_key()
    _, key3 = ratchet.next_message_key()

    # On récupère la clef de chaîne actuelle
    current_chain_key = ratchet.get_current_chain_key()

    # Vérification : aucune ancienne clef n'est égale
    # à la clef de chaîne actuelle.
    assert current_chain_key != key1
    assert current_chain_key != key2
    assert current_chain_key != key3

    # Les clfs de message précédentes ne sont pas directement récupérables par une étape du cliquet appliquée à la clef courante
    recovered_key, _ = next_chain_step(current_chain_key)

    assert recovered_key != key1
    assert recovered_key != key2
    assert recovered_key != key3


def test_forward_secrecy_decryption():
    """
    Un message chiffré avec une ancienne clef de message ne peut pas être déchiffré avec la clef de chaîne actuelle
    """

    ratchet = SymmetricRatchet(os.urandom(32))

    _, old_message_key = ratchet.next_message_key()

    plaintext = b"Ancien message secret"

    nonce = os.urandom(12)

    ciphertext = AESGCM(old_message_key).encrypt(
        nonce,
        plaintext,
        None
    )

    # Plusieurs avancées du cliquet
    ratchet.next_message_key()
    ratchet.next_message_key()

    current_chain_key = ratchet.get_current_chain_key()

    # La clef courante ne permet pas de déchiffrer le message chiffré avec l'ancienne clef
    with pytest.raises(InvalidTag):
        AESGCM(current_chain_key).decrypt(
            nonce,
            ciphertext,
            None
        )


def test_destroy_ratchet():
    """Le cliquet doit être inutilisable après destruction"""

    ratchet = SymmetricRatchet(os.urandom(32))

    ratchet.destroy()

    with pytest.raises(RatchetError):
        ratchet.next_message_key()

    with pytest.raises(RatchetError):
        ratchet.get_current_chain_key()


def test_invalid_initial_key():
    """Une clef initiale invalide doit être refusée"""

    with pytest.raises(ValueError):
        SymmetricRatchet(b"bad")


def test_invalid_root_key():
    """Une clef racine invalide doit être refusée"""

    with pytest.raises(ValueError):
        derive_initial_chain_key(b"bad")
