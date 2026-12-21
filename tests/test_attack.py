"""Tests de l'attaque MITM par substitution de la prekey de Bob."""

import pytest

from cipherchat.client import Client
from cipherchat.directory import Directory, MaliciousDirectory, UnknownUser
from cipherchat.identity import Identity
from cipherchat.session import InvalidPrekeySignature
from attack.mitm import demonstrate_mitm


def test_directory_publish_and_retrieve_bundle():
    directory = Directory()
    bob = Identity.generate()
    directory.publish("bob", bob.public_bundle())
    assert directory.get_bundle("bob") == bob.public_bundle()


def test_unknown_user_is_rejected():
    with pytest.raises(UnknownUser):
        Directory().get_bundle("inconnu")


def test_client_publishes_and_starts_valid_session():
    directory = Directory()
    alice = Client("alice", Identity.generate(), directory)
    bob = Client("bob", Identity.generate(), directory)
    alice.publish()
    bob.publish()
    start = alice.start_session("bob")
    bob_root = bob.accept_session(start.ephemeral_public)
    assert start.root_key == bob_root


def test_malicious_directory_substitution_is_detected():
    directory = MaliciousDirectory()
    bob_identity = Identity.generate()
    mallory_identity = Identity.generate()
    bob = Client("bob", bob_identity, directory)
    bob.publish()
    directory.substitute_prekey("bob", mallory_identity.prekey_public)

    alice = Client("alice", Identity.generate(), directory)
    with pytest.raises(InvalidPrekeySignature):
        alice.start_session("bob")


def test_vulnerable_client_allows_mitm_but_protected_client_rejects_it():
    result = demonstrate_mitm()
    assert result.vulnerable_client_compromised is True
    assert result.mallory_knows_alice_key is True
    assert result.bob_has_same_key_as_alice is False
    assert result.protected_client_rejected is True
