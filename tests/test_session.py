"""Tests de l'étape 2 : accord de clef, prekey mal signée, homme du milieu."""

from dataclasses import replace

import pytest

from cipherchat.identity import Identity
from cipherchat.session import (
    IdentityMismatch,
    InvalidPrekeySignature,
    ReplayedFirstMessage,
    SessionError,
    accept_session,
    derive_root_key,
    dh,
    initiate_session,
)


@pytest.fixture
def bob():
    return Identity.generate()


@pytest.fixture
def mallory():
    return Identity.generate()


def test_same_root_key(bob):
    root_key, ephemeral_public = initiate_session(bob.public_bundle())
    assert len(root_key) == 32
    assert accept_session(bob, ephemeral_public) == root_key


def test_new_ephemeral_each_session(bob):
    first = initiate_session(bob.public_bundle())
    second = initiate_session(bob.public_bundle())
    assert first.ephemeral_public != second.ephemeral_public
    assert first.root_key != second.root_key


def test_substituted_prekey_rejected(bob, mallory):
    # l'annuaire remplace la prekey de Bob par celle de Mallory
    bundle = replace(bob.public_bundle(), prekey=mallory.prekey_public)
    with pytest.raises(InvalidPrekeySignature):
        initiate_session(bundle)


def test_without_verification_mallory_gets_root_key(bob, mallory):
    bundle = replace(bob.public_bundle(), prekey=mallory.prekey_public)
    root_key, ephemeral_public = initiate_session(bundle, verify_prekey=False)
    # Mallory a la prekey privée, le reste est public
    shared_secret = dh(mallory.prekey, ephemeral_public)
    stolen = derive_root_key(
        shared_secret, bob.identity_public, ephemeral_public, mallory.prekey_public
    )
    assert stolen == root_key
    assert accept_session(bob, ephemeral_public) != root_key


def test_expected_identity(bob, mallory):
    initiate_session(bob.public_bundle(), expected_identity=bob.identity_public)
    # paquet complet de Mallory : la signature est valide, seule l'identité attendue le détecte
    with pytest.raises(IdentityMismatch):
        initiate_session(mallory.public_bundle(), expected_identity=bob.identity_public)


def test_replayed_first_message_rejected(bob):
    start = initiate_session(bob.public_bundle())
    accept_session(bob, start.ephemeral_public)
    with pytest.raises(ReplayedFirstMessage):
        accept_session(bob, start.ephemeral_public)


def test_low_order_ephemeral_rejected(bob):
    with pytest.raises(SessionError):
        accept_session(bob, bytes(32))
