"""Étape 1 : identités.

Clef d'identité Ed25519 (signature seulement) et prekey X25519 signée par
cette identité. Seules les clefs publiques (PublicBundle) vont sur l'annuaire.
"""

import base64
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

KEY_SIZE = 32
SIGNATURE_SIZE = 64
PREKEY_SIGNATURE_CONTEXT = b"CipherChat v1 prekey"  # préfixe ajouté à la prekey signée


def sign_prekey(identity_key: Ed25519PrivateKey, prekey_public: bytes) -> bytes:
    return identity_key.sign(PREKEY_SIGNATURE_CONTEXT + prekey_public)


def is_valid_prekey_signature(
    identity_public: bytes, prekey_public: bytes, signature: bytes
) -> bool:
    try:
        public_key = Ed25519PublicKey.from_public_bytes(identity_public)
        public_key.verify(signature, PREKEY_SIGNATURE_CONTEXT + prekey_public)
        return True
    except (InvalidSignature, ValueError):
        return False


@dataclass(frozen=True)
class PublicBundle:
    """Clefs publiques d'un utilisateur, telles que publiées sur l'annuaire."""

    identity: bytes
    prekey: bytes
    signature: bytes

    def __post_init__(self):
        sizes = (len(self.identity), len(self.prekey), len(self.signature))
        if sizes != (KEY_SIZE, KEY_SIZE, SIGNATURE_SIZE):
            raise ValueError("paquet de clefs mal formé")

    def to_bytes(self) -> bytes:
        return self.identity + self.prekey + self.signature

    @classmethod
    def from_bytes(cls, data: bytes) -> "PublicBundle":
        return cls(data[:KEY_SIZE], data[KEY_SIZE : 2 * KEY_SIZE], data[2 * KEY_SIZE :])

    def to_dict(self) -> dict[str, str]:
        return {name: base64.b64encode(value).decode() for name, value in vars(self).items()}

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> "PublicBundle":
        return cls(**{name: base64.b64decode(value) for name, value in data.items()})


class Identity:
    """Clefs privées d'un utilisateur, qui restent côté client."""

    def __init__(self, identity_key: Ed25519PrivateKey, prekey: X25519PrivateKey):
        self.identity_key = identity_key
        self.prekey = prekey
        self.prekey_signature = sign_prekey(identity_key, self.prekey_public)
        self.accepted_ephemerals = set()  # pour refuser un premier message rejoué

    @classmethod
    def generate(cls) -> "Identity":
        return cls(Ed25519PrivateKey.generate(), X25519PrivateKey.generate())

    @property
    def identity_public(self) -> bytes:
        return self.identity_key.public_key().public_bytes_raw()

    @property
    def prekey_public(self) -> bytes:
        return self.prekey.public_key().public_bytes_raw()

    def public_bundle(self) -> PublicBundle:
        return PublicBundle(self.identity_public, self.prekey_public, self.prekey_signature)
