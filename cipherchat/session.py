"""Étape 2 : ouverture de session (X3DH simplifié).

Alice vérifie la prekey de Bob, génère une clef éphémère EK et calcule
DH(EK, prekey). Bob reçoit EK avec le premier message et calcule
DH(prekey, EK). Les deux en tirent la même clef racine par HKDF.
"""

from typing import NamedTuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cipherchat.identity import Identity, PublicBundle, is_valid_prekey_signature

ROOT_KEY_SIZE = 32
ROOT_KEY_INFO = b"CipherChat v1 root key"


class SessionError(Exception):
    """Ouverture de session refusée."""


class InvalidPrekeySignature(SessionError):
    """Prekey non signée par l'identité du paquet."""


class IdentityMismatch(SessionError):
    """Identité différente de celle attendue."""


class ReplayedFirstMessage(SessionError):
    """Clef éphémère déjà reçue."""


class SessionStart(NamedTuple):
    root_key: bytes
    ephemeral_public: bytes  # à envoyer avec le premier message


def verify_bundle(bundle: PublicBundle) -> None:
    if not is_valid_prekey_signature(bundle.identity, bundle.prekey, bundle.signature):
        raise InvalidPrekeySignature("signature de la prekey invalide")


def dh(private_key: X25519PrivateKey, peer_public: bytes) -> bytes:
    try:
        return private_key.exchange(X25519PublicKey.from_public_bytes(peer_public))
    except ValueError as exc:  # mauvaise taille ou point d'ordre faible
        raise SessionError("clef publique X25519 invalide") from exc


def derive_root_key(
    shared_secret: bytes, identity_public: bytes, ephemeral_public: bytes, prekey_public: bytes
) -> bytes:
    # les clefs publiques de la session entrent dans info
    info = ROOT_KEY_INFO + identity_public + ephemeral_public + prekey_public
    hkdf = HKDF(algorithm=hashes.SHA256(), length=ROOT_KEY_SIZE, salt=None, info=info)
    return hkdf.derive(shared_secret)


def initiate_session(
    bundle: PublicBundle, verify_prekey: bool = True, expected_identity: bytes | None = None
) -> SessionStart:
    """Côté Alice. Avec verify_prekey=False, le client est vulnérable à l'attaque."""
    if expected_identity is not None and bundle.identity != expected_identity:
        raise IdentityMismatch("clef d'identité inattendue")
    if verify_prekey:
        verify_bundle(bundle)
    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes_raw()
    shared_secret = dh(ephemeral, bundle.prekey)
    root_key = derive_root_key(shared_secret, bundle.identity, ephemeral_public, bundle.prekey)
    return SessionStart(root_key, ephemeral_public)


def accept_session(identity: Identity, ephemeral_public: bytes) -> bytes:
    """Côté Bob : recalcule la clef racine avec la clef éphémère reçue."""
    if ephemeral_public in identity.accepted_ephemerals:
        raise ReplayedFirstMessage("premier message rejoué")
    shared_secret = dh(identity.prekey, ephemeral_public)
    root_key = derive_root_key(
        shared_secret, identity.identity_public, ephemeral_public, identity.prekey_public
    )
    identity.accepted_ephemerals.add(ephemeral_public)
    return root_key
