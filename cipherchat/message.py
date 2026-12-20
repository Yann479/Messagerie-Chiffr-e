"""
- Chiffrement et déchiffrement AES-256-GCM
- format de l'en-tête (expéditeur, destinataire, numéro de message)
- Protection contre les rejeux
"""

import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Paramètres cryptographiques
KEY_SIZE = 32       # AES-256
NONCE_SIZE = 12     # 96 bits pour GCM


class MessageError(Exception):
    """Erreur générale liée à un message"""


class InvalidMessageError(MessageError):
    """Message invalide ou modifié"""


class ReplayError(MessageError):
    """Message déjà reçu -> rejeu détecté"""


class ReplayGuard:
    """
    Mémorise les numéros de messages déjà reçus

    La vérification est faite par couple (expéditeur, destinataire)
    Un numéro ne peut donc pas être accepté deux fois pour une même conversation
    """

    def __init__(self):
        self._seen = {}

    def check(self, sender, recipient, message_number):
        """Vérifie qu'un message n'a pas déjà été reçu"""

        conversation = (sender, recipient)

        if message_number in self._seen.get(conversation, set()):
            raise ReplayError(
                f"Message {message_number} déjà reçu."
            )

    def mark(self, sender, recipient, message_number):
        """Enregistre un message comme reçu"""

        conversation = (sender, recipient)

        if conversation not in self._seen:
            self._seen[conversation] = set()

        self._seen[conversation].add(message_number)


def _validate_key(key):
    """Vérifie la taille de la clef AES."""

    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValueError("La clef AES doit faire exactement 32 octets.")


def _build_aad(sender, recipient, message_number):
    """
    Construit l'en-tête authentifié

    L'en-tête reste visible mais toute modification entraîne un échec du déchiffrement.
    """

    header = {
        "sender": sender,
        "recipient": recipient,
        "message_number": message_number
    }

    return json.dumps(
        header,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")


def encrypt_message(
    key,
    plaintext,
    sender,
    recipient,
    message_number
):
    """
    Chiffre un message avec AES-256-GCM

    Args:
        key: clef de message de 32 octets
        plaintext: texte à chiffrer
        sender: identifiant de l'expéditeur
        recipient: identifiant du destinataire
        message_number: numéro du message

    Returns:
        Un dictionnaire contenant l'en-tête, le nonce et le texte chiffré.
    """

    _validate_key(key)

    if not isinstance(plaintext, str):
        raise TypeError("Le message doit être une chaîne de caractères")

    if not isinstance(sender, str) or not sender:
        raise ValueError("Expéditeur invalide")

    if not isinstance(recipient, str) or not recipient:
        raise ValueError("Destinataire invalide")

    if (
        isinstance(message_number, bool)
        or not isinstance(message_number, int)
        or message_number < 0
    ):
        raise ValueError("Numéro de message invalide")

    # Génération d'un nonce unique pour chaque chiffrement
    nonce = os.urandom(NONCE_SIZE)

    # Construction de l'en-tête authentifié
    aad = _build_aad(
        sender,
        recipient,
        message_number
    )

    # Chiffrement AES-256-GCM
    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        aad
    )

    # Format sérialisable en JSON
    return {
        "sender": sender,
        "recipient": recipient,
        "message_number": message_number,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii")
    }


def decrypt_message(
    key,
    envelope,
    replay_guard=None,
    expected_sender=None,
    expected_recipient=None
):
    """
    Déchiffre un message et vérifie son authenticité

    Args:
        key: clef de message de 32 octets
        envelope: dictionnaire retourné par encrypt_message
        replay_guard: instance facultative de ReplayGuard
        expected_sender: expéditeur attendu
        expected_recipient: destinataire attendu

    Returns:
        Texte initial en clair

    Raises:
        InvalidMessageError: message modifié ou invalide
        ReplayError: message déjà reçu
    """

    _validate_key(key)

    try:
        if not isinstance(envelope, dict):
            raise ValueError("Format invalide.")

        sender = envelope["sender"]
        recipient = envelope["recipient"]
        message_number = envelope["message_number"]

        if (
            not isinstance(sender, str)
            or not sender
            or not isinstance(recipient, str)
            or not recipient
        ):
            raise ValueError("En-tête invalide.")

        if (
            isinstance(message_number, bool)
            or not isinstance(message_number, int)
            or message_number < 0
        ):
            raise ValueError("Numéro de message invalide")

        if expected_sender is not None and sender != expected_sender:
            raise ValueError("Expéditeur inattendu")

        if expected_recipient is not None and recipient != expected_recipient:
            raise ValueError("Destinataire inattendu")

        nonce = base64.b64decode(
            envelope["nonce"],
            validate=True
        )

        ciphertext = base64.b64decode(
            envelope["ciphertext"],
            validate=True
        )

        if len(nonce) != NONCE_SIZE:
            raise ValueError("Taille de nonce invalide")

        if len(ciphertext) < 16:
            raise ValueError("Chiffré trop court")

        # Vérification du rejeu avant déchiffrement
        if replay_guard is not None:
            replay_guard.check(
                sender,
                recipient,
                message_number
            )

        aad = _build_aad(
            sender,
            recipient,
            message_number
        )

        aesgcm = AESGCM(key)

        plaintext = aesgcm.decrypt(
            nonce,
            ciphertext,
            aad
        )

        result = plaintext.decode("utf-8")

        # Le message est enregistré uniquement après une authentification et un déchiffrement réussis
        if replay_guard is not None:
            replay_guard.mark(
                sender,
                recipient,
                message_number
            )

        return result

    except ReplayError:
        raise

    except (InvalidTag, ValueError, KeyError, TypeError, UnicodeDecodeError) as error:
        raise InvalidMessageError(
            "Message invalide, modifié ou impossible à déchiffrer"
        ) from error
