"""Tests de l'étape 1 : clefs, signature de la prekey, paquet publié."""

import json

import pytest

from cipherchat.identity import Identity, PublicBundle, is_valid_prekey_signature


@pytest.fixture
def bob():
    return Identity.generate()


@pytest.fixture
def mallory():
    return Identity.generate()


def test_key_sizes(bob):
    bundle = bob.public_bundle()
    assert len(bundle.identity) == 32
    assert len(bundle.prekey) == 32
    assert len(bundle.signature) == 64


def test_signature_valid(bob):
    assert is_valid_prekey_signature(bob.identity_public, bob.prekey_public, bob.prekey_signature)


def test_signature_invalid_for_other_identity(bob, mallory):
    assert not is_valid_prekey_signature(
        mallory.identity_public, bob.prekey_public, bob.prekey_signature
    )


def test_signature_invalid_for_other_prekey(bob, mallory):
    # cas de l'attaque : prekey de Mallory avec la signature de Bob
    assert not is_valid_prekey_signature(
        bob.identity_public, mallory.prekey_public, bob.prekey_signature
    )


def test_modified_signature_invalid(bob):
    signature = bytearray(bob.prekey_signature)
    signature[0] ^= 1
    assert not is_valid_prekey_signature(bob.identity_public, bob.prekey_public, bytes(signature))


def test_bundle_bytes_roundtrip(bob):
    bundle = bob.public_bundle()
    data = bundle.to_bytes()
    assert len(data) == 128
    assert PublicBundle.from_bytes(data) == bundle


def test_bundle_json_roundtrip(bob):
    bundle = bob.public_bundle()
    text = json.dumps(bundle.to_dict())
    assert PublicBundle.from_dict(json.loads(text)) == bundle


def test_bundle_wrong_size_rejected(bob):
    data = bob.public_bundle().to_bytes()
    with pytest.raises(ValueError):
        PublicBundle.from_bytes(data[:-1])


def test_bundle_contains_no_private_key(bob):
    data = bob.public_bundle().to_bytes()
    assert bob.identity_key.private_bytes_raw() not in data
    assert bob.prekey.private_bytes_raw() not in data
